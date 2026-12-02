//! Step 6: upload the signed app to /PublicStaging over AFC and install it with
//! installation_proxy, as `DeviceConnection.installSignedApp` does.
//!
//! The upload is checked file by file before installing: installd accepts a
//! bundle with a sealed file missing and installs it without a word, and the
//! app then fails to open.

use std::path::{Path, PathBuf};

use idevice::afc::opcode::AfcFopenMode;
use idevice::afc::AfcClient;
use idevice::installation_proxy::InstallationProxyClient;
use idevice::RsdService;

use crate::fail::{chain, Fail, Result};
use crate::tunnel::Connection;
use crate::ui;

const STAGING: &str = "/PublicStaging";

/// One file or folder of the bundle, relative to its root.
#[derive(Debug, PartialEq)]
pub struct Entry {
    pub relative: String,
    pub is_dir: bool,
    pub size: u64,
}

/// Returns what went up, as "51.0 MB, 412 files".
pub async fn install(connection: &mut Connection, app_dir: &Path) -> Result<String> {
    install_inner(connection, app_dir).await.map_err(|mut failure| {
        if !failure.raw.starts_with("kit.install:") { failure.raw = format!("kit.install: {}", failure.raw); }
        failure
    })
}

async fn install_inner(connection: &mut Connection, app_dir: &Path) -> Result<String> {
    let bundle_name = app_dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            Fail::new(
                "The signed app has no folder name.",
                app_dir.display().to_string(),
            )
        })?;
    let remote_root = format!("{STAGING}/{bundle_name}");
    let entries = bundle_entries(app_dir).map_err(|e| {
        Fail::new(
            format!("Couldn't read {}.", app_dir.display()),
            e.to_string(),
        )
    })?;
    let total: u64 = entries.iter().map(|e| e.size).sum();
    let files = entries.iter().filter(|e| !e.is_dir).count();
    let size = format!("{:.1} MB, {files} files", total as f64 / 1_048_576.0);
    ui::status(&format!(
        "uploading {files} files ({:.1} MB)",
        total as f64 / 1_048_576.0
    ));

    let mut afc = AfcClient::connect_rsd(&mut connection.adapter, &mut connection.handshake)
        .await
        .map_err(|e| Fail::new("Couldn't open AFC on this iPhone.", chain(&e)))?;
    // Left from an earlier run, it would mix old files into this upload.
    let _ = afc.remove_all(remote_root.clone()).await;
    let _ = afc.mk_dir(STAGING).await;
    afc.mk_dir(remote_root.clone()).await.map_err(|e| {
        Fail::new(
            format!("Couldn't create {remote_root} on this iPhone."),
            chain(&e),
        )
    })?;

    let started = std::time::Instant::now();
    let mut sent: u64 = 0;
    for entry in &entries {
        let remote = format!("{remote_root}/{}", entry.relative);
        if entry.is_dir {
            afc.mk_dir(remote.clone())
                .await
                .map_err(|e| Fail::new(format!("Couldn't create {remote}."), chain(&e)))?;
            continue;
        }
        let bytes = std::fs::read(app_dir.join(&entry.relative))
            .map_err(|e| Fail::new(format!("Couldn't read {}.", entry.relative), e.to_string()))?;
        let mut file = afc
            .open(remote.clone(), AfcFopenMode::WrOnly)
            .await
            .map_err(|e| {
                Fail::new(
                    format!("Couldn't create {remote} on this iPhone."),
                    chain(&e),
                )
            })?;
        file.write_entire(&bytes).await.map_err(|e| {
            Fail::new(
                format!("The upload of {} broke off.", entry.relative),
                chain(&e),
            )
        })?;
        file.close().await.map_err(|e| {
            Fail::new(
                format!("The upload of {} broke off.", entry.relative),
                chain(&e),
            )
        })?;
        sent += entry.size;
        ui::progress("uploaded", sent, total);
    }
    ui::progress("uploaded", total, total);
    ui::progress_end();
    ui::detail(&format!(
        "upload took {:.1} s",
        started.elapsed().as_secs_f64()
    ));

    // Every file, at its size: an incomplete bundle installs "fine".
    ui::status("checking every file arrived whole");
    let mut missing = Vec::new();
    for entry in entries.iter().filter(|e| !e.is_dir) {
        let remote = format!("{remote_root}/{}", entry.relative);
        match afc.get_file_info(remote).await {
            Ok(info) if info.size as u64 == entry.size => {}
            Ok(info) => missing.push(format!(
                "{} ({} of {} bytes)",
                entry.relative, info.size, entry.size
            )),
            Err(_) => missing.push(entry.relative.clone()),
        }
    }
    if !missing.is_empty() {
        return Err(Fail::new(
            format!(
                "{} files didn't arrive whole on the iPhone. Run siboot again.",
                missing.len()
            ),
            missing.join(", "),
        ));
    }
    ui::ok("upload checked: every file arrived whole");

    let mut proxy =
        InstallationProxyClient::connect_rsd(&mut connection.adapter, &mut connection.handshake)
            .await
            .map_err(|e| {
                Fail::new(
                    "Couldn't reach installation_proxy on this iPhone.",
                    chain(&e),
                )
            })?;
    // Without PackageType Developer, installd never reads the embedded profile
    // and rejects the bundle with 0xe8008015.
    let mut options = plist::Dictionary::new();
    options.insert("PackageType".into(), "Developer".into());
    ui::status("installing");
    let installed = proxy
        .install_with_callback(
            remote_root.clone(),
            Some(plist::Value::Dictionary(options)),
            |(percent, _): (u64, ())| async move {
                ui::percent("installed", percent);
            },
            (),
        )
        .await;
    ui::progress_end();
    if let Err(e) = installed {
        return Err(installation_failure(&e));
    }
    let _ = afc.remove_all(remote_root).await;
    Ok(size)
}

fn installation_failure(e: &idevice::IdeviceError) -> Fail {
        let socket_kind = match e {
            idevice::IdeviceError::Socket(e) => match e.kind() {
                std::io::ErrorKind::UnexpectedEof => 1,
                std::io::ErrorKind::TimedOut => 2,
                std::io::ErrorKind::ConnectionReset => 3,
                _ => 4,
            },
            _ => 0,
        };
        let raw = format!("kit.install: idevice-code={} socket-kind={socket_kind} {}", e.code(), chain(&e));
        let advice = if matches!(e,
            idevice::IdeviceError::InstallationProxy(idevice::installation_proxy::InstallationProxyError::OperationFailed(_))
            | idevice::IdeviceError::ApplicationVerificationFailed(_)) {
            install_advice(&raw)
        } else { "Communication with the iOS installer failed before installation could be confirmed.".into() };
        Fail::new(advice, raw)
}

fn install_advice(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    // `Engine.isAppLimitError`'s two phrasings.
    if lower.contains("maximum number of installed apps")
        || lower.contains("maximum number of apps for free development profiles")
    {
        "This iPhone already has 3 apps signed with a free Apple Account. Delete one, then run siboot again.".into()
    } else if lower.contains("0xe8008015") || lower.contains("provisioning") {
        "installd refused the provisioning profile. Run siboot again; if it keeps failing, the \
         profile may not include this iPhone."
            .into()
    } else {
        "iOS refused to install the signed app.".into()
    }
}

/// Every folder and file under `root`, each folder before what's in it, in a
/// stable order.
pub fn bundle_entries(root: &Path) -> std::io::Result<Vec<Entry>> {
    let mut out = Vec::new();
    walk(root, root, &mut out)?;
    Ok(out)
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<Entry>) -> std::io::Result<()> {
    let mut children: Vec<PathBuf> = std::fs::read_dir(dir)?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<_>>()?;
    children.sort();
    for path in children {
        let relative = path
            .strip_prefix(root)
            .map_err(|e| std::io::Error::other(e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        // Follows symlinks: AFC uploads their contents as plain files.
        let meta = std::fs::metadata(&path)?;
        if meta.is_dir() {
            out.push(Entry {
                relative,
                is_dir: true,
                size: 0,
            });
            walk(root, &path, out)?;
        } else {
            out.push(Entry {
                relative,
                is_dir: false,
                size: meta.len(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn socket_failure_is_not_reported_as_an_ios_rejection() {
        let failure = installation_failure(&idevice::IdeviceError::Socket(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)));
        assert!(!failure.advice.contains("refused"));
        let diagnostic = crate::failure_diagnostics::capture(&failure.raw, &failure.advice);
        assert_eq!((diagnostic.phase, diagnostic.reason, diagnostic.installer_device_code, diagnostic.installer_socket_kind), (13, 1, Some(1), Some(1)));
    }

    #[tokio::test]
    async fn installer_reply_preserves_detail_even_when_private_description_has_no_code() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for detail in [plist::Value::Integer(0xe8008017u64.into()),
                       plist::Value::Integer((-402620393i64).into())] {
        let (host, mut device) = tokio::io::duplex(16384);
        let server = tokio::spawn(async move {
            let mut length = [0u8; 4];
            device.read_exact(&mut length).await.unwrap();
            let mut bytes = vec![0; u32::from_be_bytes(length) as usize];
            device.read_exact(&mut bytes).await.unwrap();
            let command: plist::Value = plist::from_bytes(&bytes).unwrap();
            let command = command.as_dictionary().unwrap();
            assert_eq!(command.get("Command").and_then(|v| v.as_string()), Some("Install"));
            let mut response = plist::Dictionary::new();
            response.insert("Error".into(), "BundleInspectionFailed".into());
            response.insert("ErrorDescription".into(), "private@example.test /private/path token=secret".into());
            response.insert("ErrorDetail".into(), detail);
            let mut bytes = Vec::new();
            plist::Value::Dictionary(response).to_writer_xml(&mut bytes).unwrap();
            device.write_all(&(bytes.len() as u32).to_be_bytes()).await.unwrap();
            device.write_all(&bytes).await.unwrap();
        });
        let mut proxy = InstallationProxyClient::new(idevice::Idevice::new(Box::new(host), "fixture"));
        let failure = proxy.install("/PublicStaging/Fixture.app", None).await.unwrap_err();
        let diagnostic = crate::failure_diagnostics::capture(&format!("kit.install: {}", chain(&failure)), "");
        assert_eq!(diagnostic.installer_code, Some(0xe8008017));
        assert_eq!(diagnostic.installer_error, Some(4));
        let encoded = serde_json::to_string(&diagnostic).unwrap();
        for secret in ["private", "path", "token", "secret", "@"] { assert!(!encoded.contains(secret)); }
        server.await.unwrap();
        }
    }

    #[test]
    fn folders_come_before_their_files_and_sizes_add_up() {
        let root =
            std::env::temp_dir().join(format!("siboot-bundle-{}/Demo.app", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("Frameworks/Core.framework")).unwrap();
        std::fs::write(root.join("Info.plist"), b"1234").unwrap();
        std::fs::write(root.join("Demo"), vec![0u8; 100]).unwrap();
        std::fs::write(root.join("Frameworks/Core.framework/Core"), vec![0u8; 10]).unwrap();
        let entries = bundle_entries(&root).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(
            names,
            [
                "Demo",
                "Frameworks",
                "Frameworks/Core.framework",
                "Frameworks/Core.framework/Core",
                "Info.plist"
            ]
        );
        assert_eq!(entries.iter().map(|e| e.size).sum::<u64>(), 114);
        let framework = names
            .iter()
            .position(|n| *n == "Frameworks/Core.framework")
            .unwrap();
        let inside = names
            .iter()
            .position(|n| *n == "Frameworks/Core.framework/Core")
            .unwrap();
        assert!(framework < inside);
    }

    #[test]
    fn install_refusals_get_advice() {
        assert!(
            install_advice("ApplicationVerificationFailed: 0xe8008015 profile")
                .contains("provisioning profile")
        );
        assert!(
            install_advice("This device has reached the maximum number of installed apps")
                .contains("3 apps")
        );
        assert!(install_advice("something else").contains("refused"));
    }
}
