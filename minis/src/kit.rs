//! Direct, bounded iApps Kit bootstrap. No credentials are written to receipts.
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use apple_codesign_quick::ProvisioningProfile;
use isideload::sideload::application::Application;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{account, fail::{Fail, Result}, sign::Signed, Args};

pub const BUNDLE_ID: &str = "ir.iapps.kit";
pub const HANDOFF_PATH: &str = "/Library/Application Support/iapps-kit-bootstrap.json";
pub const PAIRING_PATH: &str = "/Documents/PairingFile_RemoteRP.plist";

fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() }

/// Protocol 2: the host passes the public descriptor from the verified siboot
/// channel. Never accept a user-supplied IPA, unpinned "latest" or arbitrary URL.
#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    schema: u32,
    published: bool,
    #[serde(rename = "bundleID")]
    bundle_id: String,
    pub url: String,
    pub bytes: u64,
    pub sha256: String,
}

impl Release {
    pub fn parse(raw: &str) -> std::result::Result<Self, String> {
        const BAD: &str = "Invalid iApps Kit release descriptor";
        if raw.len() > 4096 { return Err(BAD.into()); }
        let release: Self = serde_json::from_str(raw).map_err(|_| BAD)?;
        let tag = release.url.strip_prefix("https://github.com/hsklia/iAppsKit/releases/download/")
            .and_then(|path| path.strip_suffix("/IAppsKit.ipa")).ok_or(BAD)?;
        if release.schema != 1 || !release.published || release.bundle_id != BUNDLE_ID
            || !(1..=100_000_000).contains(&release.bytes)
            || release.sha256.len() != 64
            || !release.sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || matches!(tag, "" | "." | ".." | "latest") || tag.len() > 128
            || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        { return Err(BAD.into()); }
        Ok(release)
    }

    pub fn matches(&self, path: &Path) -> bool {
        let Ok(mut input) = std::fs::File::open(path) else { return false };
        if !input.metadata().is_ok_and(|m| m.is_file() && m.len() == self.bytes) { return false; }
        let mut hash = Sha256::new();
        let mut chunk = [0; 65536];
        loop {
            match input.read(&mut chunk) {
                Ok(0) => return hex::encode(hash.finalize()) == self.sha256,
                Ok(n) => hash.update(&chunk[..n]),
                Err(_) => return false,
            }
        }
    }
}

pub fn valid_request(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok_and(|v| v.to_string() == id)
}

/// Validate before asking Apple for credentials. Stamp the hardware identifier
/// before code signing so Kit does not keep SideStore's Xcode placeholder.
pub fn prepare(ipa: &Path, args: &Args, device_id: &str) -> Result<PathBuf> {
    if !args.kit_release.as_ref().is_some_and(|release| release.matches(ipa)) {
        return Err(Fail::known("The iApps Kit package does not match the authorized release."));
    }
    let mut app = Application::new(ipa.to_path_buf()).map_err(|_| Fail::known("The iApps Kit package is invalid."))?;
    let info = &mut app.bundle.app_info;
    validate_info(info)?;
    if device_id.is_empty() || device_id.len() > 128 {
        return Err(Fail::known("The device identifier is unavailable."));
    }
    // ditto may add AppleDouble files with bundle-like names. iOS's installer
    // tries to inspect these as bundles. Remove only verified metadata from the
    // extracted, authorized input BEFORE the signer seals any resources.
    remove_packaging_metadata(&app.bundle.bundle_dir).map_err(|e| {
        Fail::new("Cannot prepare the app's packaging metadata.", format!("kit.sign.bundle: {e}"))
    })?;
    info.insert("ALTDeviceID".into(), device_id.into());
    app.bundle.write_info().map_err(|_| Fail::known("Cannot prepare the iApps Kit device identity."))?;
    Ok(app.bundle.bundle_dir)
}

fn validate_info(info: &plist::Dictionary) -> Result<()> {
    if info.get("CFBundleIdentifier").and_then(|v| v.as_string()) != Some(BUNDLE_ID)
        || info.get("IAppsKitBootstrapProtocol").and_then(|v| v.as_unsigned_integer()) != Some(1) {
        return Err(Fail::known("This package is not the supported iApps Kit build."));
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    pub schema: u32,
    pub request_id: String,
    pub source_sha256: String,
    pub bundle_id: String,
    pub team_id: String,
    pub expires_at: u64,
    pub installed_at: u64,
    pub pairing_transferred: bool,
    pub account_transferred: bool,
}

pub async fn inspect(signed: &Signed, args: &Args, session: &mut account::Session) -> Result<Receipt> {
    let team = session.sideloader.get_team().await.map_err(|_| Fail::known("Cannot verify the signing team."))?;
    if signed.bundle_id != format!("{BUNDLE_ID}.{}", team.team_id) {
        return Err(Fail::known("The signed application is not iApps Kit for this team."));
    }
    let mut paths = vec![signed.app_dir.join("embedded.mobileprovision")];
    collect_profiles(&signed.app_dir, &mut paths, 0)?;
    let mut expiry = u64::MAX;
    for path in paths {
        let data = std::fs::read(path).map_err(|_| Fail::known("A signed provisioning profile is missing."))?;
        let profile = ProvisioningProfile::parse(&data).map_err(|_| Fail::known("A signed provisioning profile is invalid."))?;
        if profile.team_id() != team.team_id { return Err(Fail::known("A profile belongs to a different team.")); }
        let date = profile.plist().get("ExpirationDate").and_then(|v| v.as_date())
            .ok_or_else(|| Fail::known("A provisioning profile has no expiry."))?;
        let timestamp: SystemTime = date.into();
        expiry = expiry.min(timestamp.duration_since(UNIX_EPOCH).map_err(|_| Fail::known("A profile has expired."))?.as_secs());
    }
    if expiry <= now() { return Err(Fail::known("Apple returned an expired profile.")); }
    Ok(Receipt { schema: 1, request_id: args.kit_request.clone().unwrap_or_default(),
        source_sha256: args.kit_release.as_ref().ok_or_else(|| Fail::known("Kit release missing."))?.sha256.clone(), bundle_id: signed.bundle_id.clone(),
        team_id: team.team_id, expires_at: expiry, installed_at: 0,
        pairing_transferred: false, account_transferred: false })
}

fn collect_profiles(root: &Path, paths: &mut Vec<PathBuf>, depth: usize) -> Result<()> {
    if depth > 8 || paths.len() > 256 { return Err(Fail::known("The app has too many nested extensions.")); }
    for container in ["PlugIns", "Extensions", "Watch", "AppClips"] {
        let dir = root.join(container);
        if !dir.exists() { continue; }
        for entry in std::fs::read_dir(dir).map_err(|_| Fail::known("Cannot inspect app extensions."))? {
            let path = entry.map_err(|_| Fail::known("Cannot inspect app extensions."))?.path();
            if matches!(path.extension().and_then(|v| v.to_str()), Some("appex" | "app")) {
                let metadata = std::fs::symlink_metadata(&path).map_err(|_| Fail::known("Cannot inspect app extensions."))?;
                // ditto ZIPs can carry regular AppleDouble sidecars whose names
                // also end in .appex/.app. They are metadata, not nested bundles.
                // Never skip a directory or follow a link under this exception.
                if metadata.is_file() && apple_double_sidecar(&path) { continue; }
                if !metadata.is_dir() {
                    return Err(Fail::known("An app extension is not a directory."));
                }
                paths.push(path.join("embedded.mobileprovision"));
                collect_profiles(&path, paths, depth + 1)?;
            }
        }
    }
    Ok(())
}

fn apple_double_sidecar(path: &Path) -> bool {
    if !path.file_name().and_then(|name| name.to_str()).is_some_and(|name| name.starts_with("._")) { return false; }
    let mut header = [0u8; 8];
    std::fs::File::open(path).and_then(|mut file| file.read_exact(&mut header)).is_ok()
        && header == [0, 5, 22, 7, 0, 2, 0, 0]
}

fn remove_packaging_metadata(root: &Path) -> std::io::Result<usize> {
    let mut pending = vec![root.to_path_buf()];
    let mut removed = 0;
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            let metadata = std::fs::symlink_metadata(&path)?;
            if metadata.is_dir() { pending.push(path); }
            else if metadata.is_file() && apple_double_sidecar(&path) {
                std::fs::remove_file(path)?;
                removed += 1;
            }
        }
    }
    Ok(removed)
}

/// Called only after installation_proxy success AND verified hand-off writes.
pub fn complete(args: &Args, mut receipt: Receipt) -> Result<()> {
    receipt.installed_at = now(); receipt.pairing_transferred = true; receipt.account_transferred = true;
    let bytes = serde_json::to_vec(&receipt).map_err(|_| Fail::known("Cannot encode the bootstrap result."))?;
    let path = args.kit_receipt.as_ref().ok_or_else(|| Fail::known("Missing bootstrap result path."))?;
    let candidate = path.with_extension("candidate");
    std::fs::write(&candidate, bytes).map_err(|_| Fail::known("Cannot save the bootstrap result."))?;
    std::fs::rename(candidate, path).map_err(|_| Fail::known("Cannot commit the bootstrap result."))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receipt_serialization_matches_the_shared_native_contract_fixture() {
        let receipt = Receipt { schema: 1,
            request_id: "a0c24723-6005-421e-98d2-aa4d21acb6b0".into(), source_sha256: "a".repeat(64),
            bundle_id: "ir.iapps.kit.ABCDE12345".into(), team_id: "ABCDE12345".into(),
            installed_at: 1_800_000_000, expires_at: 1_800_086_400,
            pairing_transferred: true, account_transferred: true };
        let fixture: serde_json::Value = serde_json::from_slice(include_bytes!("../tests/fixtures/bootstrap-receipt.json")).unwrap();
        assert_eq!(serde_json::to_value(receipt).unwrap(), fixture);
    }
    #[test]
    fn authorized_archive_is_clean_before_it_is_handed_to_the_signer() {
        let folder = std::env::temp_dir().join(format!("kit-preparation-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        let input = folder.join("fixture.zip");
        let bytes = include_bytes!("../tests/fixtures/kit-packaging-metadata.zip");
        std::fs::write(&input, bytes).unwrap();
        let crate::Parsed::Run(mut args) = crate::parse_args(Vec::<String>::new()).unwrap() else { panic!() };
        let mut release = Release::parse(include_str!("../../channels/kit-release.json")).unwrap();
        release.sha256 = hex::encode(Sha256::digest(bytes));
        release.bytes = bytes.len() as u64;
        args.kit_release = Some(release);
        let output = prepare(&input, &args, "PUBLIC-FIXTURE-DEVICE").unwrap();
        assert!(!output.join("PlugIns/._Widget.appex").exists(), "packaging metadata must be removed BEFORE code signing");
        assert!(!output.join("Resources/._asset.txt").exists());
        assert!(output.join("PlugIns/Widget.appex/Info.plist").is_file());
        assert_eq!(std::fs::read(output.join("Resources/._ordinary.txt")).unwrap(), b"ordinary application data");
        let info: plist::Dictionary = plist::from_file(output.join("Info.plist")).unwrap();
        assert_eq!(info.get("ALTDeviceID").and_then(|v|v.as_string()), Some("PUBLIC-FIXTURE-DEVICE"));
        assert_eq!(std::fs::read(&input).unwrap(), bytes, "hash-pinned source ZIP must remain immutable");
        std::fs::remove_dir_all(&folder).unwrap();
        std::fs::remove_dir_all(output.parent().unwrap().parent().unwrap()).unwrap();
    }
    #[test]
    fn packaging_cleanup_preserves_directories_ordinary_files_and_links() {
        let root = profile_tree();
        let outside = root.with_extension("external");
        let header = [0, 5, 22, 7, 0, 2, 0, 0];
        std::fs::write(&outside, header).unwrap();
        std::fs::write(root.join("PlugIns/._Widget.appex"), header).unwrap();
        std::fs::write(root.join("PlugIns/._ordinary"), b"application content").unwrap();
        std::fs::create_dir(root.join("PlugIns/._Real.appex")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("PlugIns/._link")).unwrap();
        assert_eq!(remove_packaging_metadata(&root).unwrap(), 1);
        assert_eq!(remove_packaging_metadata(&root).unwrap(), 0);
        assert!(root.join("PlugIns/._Real.appex").is_dir());
        assert!(std::fs::symlink_metadata(root.join("PlugIns/._link")).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read(&outside).unwrap(), header);
        assert_eq!(std::fs::read(root.join("PlugIns/._ordinary")).unwrap(), b"application content");
        std::fs::remove_dir_all(root).unwrap(); std::fs::remove_file(outside).unwrap();
    }
    fn profile_tree() -> PathBuf {
        let root = std::env::temp_dir().join(format!("kit-profile-tree-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("PlugIns/Widget.appex")).unwrap();
        root
    }
    #[test] fn apple_double_sidecar_is_not_an_app_extension() {
        let root = profile_tree();
        let sidecar = root.join("PlugIns/._Widget.appex");
        let mut bytes = vec![0u8; 26];
        bytes[..8].copy_from_slice(&[0, 5, 22, 7, 0, 2, 0, 0]);
        std::fs::write(sidecar, bytes).unwrap();
        let mut paths = vec![root.join("embedded.mobileprovision")];
        let result = collect_profiles(&root, &mut paths, 0);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(result.is_ok(), "AppleDouble metadata must not reject a signed widget");
        assert_eq!(paths.len(), 2);
        assert!(paths.contains(&root.join("PlugIns/Widget.appex/embedded.mobileprovision")));
    }
    #[test] fn regular_or_forged_extension_candidates_still_fail() {
        for (name, bytes) in [("._Widget.appex", b"not an AppleDouble".as_slice()),
                              ("Other.appex", &[0, 5, 22, 7, 0, 2, 0, 0][..])] {
            let root = profile_tree();
            std::fs::write(root.join("PlugIns").join(name), bytes).unwrap();
            assert!(collect_profiles(&root, &mut Vec::new(), 0).is_err());
            std::fs::remove_dir_all(root).unwrap();
        }
    }
    #[test] fn hidden_real_extensions_are_validated_and_links_are_rejected() {
        let root = profile_tree();
        std::fs::create_dir(root.join("PlugIns/._Real.appex")).unwrap();
        let mut paths = Vec::new();
        collect_profiles(&root, &mut paths, 0).unwrap();
        assert!(paths.contains(&root.join("PlugIns/._Real.appex/embedded.mobileprovision")));
        std::os::unix::fs::symlink(root.join("PlugIns/Widget.appex"), root.join("PlugIns/._Link.appex")).unwrap();
        assert!(collect_profiles(&root, &mut Vec::new(), 0).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test] fn rejects_unrelated_apps_before_any_credentials_are_requested() {
        let mut info = plist::Dictionary::new();
        info.insert("CFBundleIdentifier".into(), "com.example.app".into());
        info.insert("IAppsKitBootstrapProtocol".into(), 1u64.into());
        assert!(validate_info(&info).is_err());
        info.insert("CFBundleIdentifier".into(), BUNDLE_ID.into());
        assert!(validate_info(&info).is_ok());
        info.remove("IAppsKitBootstrapProtocol");
        assert!(validate_info(&info).is_err());
    }
    #[test] fn request_binding_rejects_ambiguous_ids_and_hashes() {
        let id = "a0c24723-6005-421e-98d2-aa4d21acb6b0";
        assert!(valid_request(id));
        assert!(!valid_request(&id.to_uppercase()));
        let data: serde_json::Value = serde_json::from_str(include_str!("../../channels/kit-release.json")).unwrap();
        for (key, invalid) in [
            ("sha256", serde_json::json!("A".repeat(64))),
            ("sha256", serde_json::json!("bad")),
            ("bytes", serde_json::json!(100_000_001)),
            ("bytes", serde_json::json!(0)),
            ("schema", serde_json::json!(2)),
            ("bundleID", serde_json::json!("another.app")),
            ("published", serde_json::json!(false)),
            ("url", serde_json::json!("https://github.com/hsklia/iAppsKit/releases/download/../IAppsKit.ipa")),
            ("url", serde_json::json!("https://example.com/IAppsKit.ipa")),
        ] {
            let mut edited = data.clone();
            edited[key] = invalid;
            assert!(Release::parse(&edited.to_string()).is_err());
        }
        let raw = data.to_string();
        let args = vec!["--iapps-kit", "--kit-request", id, "--kit-receipt", "result.json", "--kit-release", &raw];
        assert!(crate::parse_args(args.iter().map(|s| s.to_string())).is_ok());
        for extra in [["--ipa","other.ipa"],["--kit-release",&raw],["--kit-sha256","other"]] {
            assert!(crate::parse_args(args.iter().copied().chain(extra).map(String::from)).is_err());
        }
    }
    #[test] fn public_receipt_has_no_account_or_pairing_material() {
        let value = Receipt { schema: 1, request_id: "id".into(), source_sha256: "hash".into(),
            bundle_id: "ir.iapps.kit.TEAM".into(), team_id: "TEAM".into(), expires_at: 1,
            installed_at: 1, pairing_transferred: true, account_transferred: true };
        let text = serde_json::to_string(&value).unwrap();
        for secret in ["password", "token", "privateKey", "udid", "email", "certificateData"] {
            assert!(!text.contains(secret));
        }
    }
}
