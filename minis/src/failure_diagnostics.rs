//! Bounded, allowlisted failure evidence for the native helper. Never serialize
//! the error text: it can contain Apple identities, device IDs and URL secrets.
use serde::Serialize;

#[derive(Debug, Serialize, PartialEq)]
pub struct Diagnostic {
    pub schema: u8,
    pub phase: u8,
    pub reason: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_error: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_code: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installer_code: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installer_error: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installer_device_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installer_socket_kind: Option<u8>,
}

/// This wire table is shared with HarborCore's EngineFailureDiagnostic.
/// Phase: 0 unknown, 1 anisette, 2 device, 3 certificate, 4 archive,
/// 5 App IDs, 6 app group, 7 group entitlement, 8 profile, 9 bundle,
/// 10 local signing, 11 result inspection, 12 team, 13 device installation.
/// Reason: 0 unknown, 1 network, 2 timeout, 3 TLS, 4 HTTP, 5 Apple,
/// 6 App ID quota, 7 filesystem, 8 invalid input, 9 cryptography, 10 decode.
pub fn capture(raw: &str, advice: &str) -> Diagnostic {
    let text = raw.to_ascii_lowercase();
    let phase = [
        (13, "kit.install:"),
        (7, "kit.sign.group_entitlement"), (6, "kit.sign.app_group"),
        (5, "kit.sign.app_ids"), (8, "kit.sign.profile"),
        (4, "kit.sign.archive"), (9, "kit.sign.bundle"),
        (11, "kit.sign.inspect"), (12, "kit.sign.team"),
        (1, "failed to get anisette headers"), (2, "device registration failed"),
        (3, "failed to retrieve certificate identity"),
        (9, "failed to modify app bundle"), (10, "failed to sign app"),
        (5, "main app id"),
    ].into_iter().find_map(|(phase, marker)| text.contains(marker).then_some(phase)).unwrap_or(0);
    let provider_code = number_after(&text, "developer error ")
        .or_else(|| number_after(&text, "auth error "))
        .filter(|code| *code != 0);
    let http_status = ["http status client error (", "http status server error (", "http error: ",
        "developer services error ", "developer services request returned "]
        .into_iter().find_map(|marker| number_after(&text, marker))
        .filter(|code| (100..=599).contains(code)).map(|code| code as u16);
    let os_error = number_after(&text, "os error ")
        .filter(|code| (1..=4095).contains(code)).map(|code| code as u16);
    let has = |markers: &[&str]| markers.iter().any(|marker| text.contains(marker));
    let reason = if provider_code == Some(9401) || has(&["not enough available app ids", "maximum number of app ids"]) { 6 }
        else if has(&["certificate verify failed", "invalid certificate", "tls", "ssl"]) { 3 }
        else if has(&["timed out", "timeout"]) { 2 }
        else if http_status.is_some() { 4 }
        else if provider_code.is_some() { 5 }
        else if has(&["dns", "connection refused", "connection reset", "network is unreachable", "error sending request", "failed to lookup address"]) { 1 }
        else if os_error.is_some() || has(&["no such file", "permission denied", "read-only file system", "no space left"]) { 7 }
        else if has(&["invalid bundle", "invalid archive", "invalid zip"]) { 8 }
        else if has(&["private key", "crypto", "pkcs", "signature"]) { 9 }
        else if has(&["failed to parse", "plist parse", "deserialize", "decode"]) { 10 }
        else { 0 };
    // Known validation failures have no raw text. Use only fixed matching,
    // never the advice itself, which is not a diagnostic wire field.
    let reason = if reason == 0 && advice.starts_with("A signed provisioning profile") { 8 } else { reason };
    let check_code = [
        "Cannot verify the signing team.",
        "The signed application is not iApps Kit for this team.",
        "A signed provisioning profile is missing.",
        "A signed provisioning profile is invalid.",
        "A profile belongs to a different team.",
        "A provisioning profile has no expiry.",
        "A profile has expired.",
        "Apple returned an expired profile.",
        "The app has too many nested extensions.",
        "Cannot inspect app extensions.",
        "An app extension is not a directory.",
        "The signed app has no readable Info.plist.",
        "The signed app has no bundle identifier.",
    ].iter().position(|known| *known == advice).map(|index| index as u8 + 1);
    // Installer text may contain private paths/identities. Keep only its bounded
    // MobileInstallation code and a fixed error category, only in install context.
    let installer_code = (phase == 13).then(|| installation_code(&text)).flatten();
    let installer_device_code = (phase == 13).then(|| number_after(&text, "idevice-code=")).flatten()
        .filter(|v| matches!(*v, 1..=36 | 100..=108 | 110 | 200..=207)).map(|v| v as u16);
    let installer_socket_kind = (installer_device_code == Some(1)).then(|| number_after(&text, "socket-kind=")).flatten()
        .filter(|v| (1..=4).contains(v)).map(|v| v as u8);
    let reason = match (installer_device_code, installer_socket_kind) {
        (Some(1), Some(2)) => 2,
        (Some(1), _) => 1,
        (Some(5..=8), _) => 10,
        _ => reason,
    };
    let installer_error = if phase == 13 {
        if has(&["apiinternalerror"]) && has(&["._altwidgetextension.appex"]) { Some(4) } else { [
            (1, &["maximum number of installed apps", "maximum number of apps for free development profiles"][..]),
            (2, &["0xe8008015", "provisioning"][..]),
            (3, &["entitlement"][..]),
            (4, &["bundleinspectionfailed", "could not inspect", "failed to load info.plist"][..]),
            (5, &["application verification failed", "applicationverificationfailed", "failed to verify code signature"][..]),
            (6, &["missingpackagepath"][..]),
            (7, &["no space left", "not enough disk space"][..]),
            (8, &["minimumosversion", "incompatibleosversion"][..]),
        ].into_iter().find_map(|(code, markers)| has(markers).then_some(code)) }
    } else { None };
    Diagnostic { schema: 1, phase, reason, provider_code, http_status, os_error, check_code, installer_code, installer_error, installer_device_code, installer_socket_kind }
}

fn installation_code(text: &str) -> Option<u32> {
    text.match_indices("0xe800").find_map(|(index, _)| {
        let tail = &text[index + 2..];
        let token: String = tail.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
        (token.len() == 8).then(|| u32::from_str_radix(&token, 16).ok()).flatten()
    })
}

fn number_after(text: &str, marker: &str) -> Option<i32> {
    let tail = text.split_once(marker)?.1;
    let token: String = tail.chars().take_while(|c| c.is_ascii_digit() || *c == '-').collect();
    if token.is_empty() || token.trim_start_matches('-').len() > 6 { return None; }
    token.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keeps_the_actual_developer_code_and_operation_without_raw_material() {
        let raw = "kit.sign.app_group: Developer error 35: account=private@example.org password=secret token=private-token udid=00008103-PRIVATE https://proxy.test/?key=secret";
        let result = capture(raw, "Signing failed.");
        assert_eq!((result.phase, result.reason, result.provider_code), (6, 5, Some(35)));
        let json = serde_json::to_string(&result).unwrap();
        for forbidden in ["private", "secret", "password", "token", "udid", "https", "@"] { assert!(!json.contains(forbidden), "{json}"); }
    }
    #[test]
    fn keeps_http_and_os_causes_with_their_operation() {
        let result = capture("Failed to retrieve certificate identity: HTTP status client error (403 Forbidden) for url (https://example.org/secret)", "");
        assert_eq!((result.phase, result.reason, result.http_status), (3, 4, Some(403)));
        let result = capture("kit.sign.archive: No such file or directory (os error 2)", "");
        assert_eq!((result.phase, result.reason, result.os_error), (4, 7, Some(2)));
    }
    #[test]
    fn recognizes_quota_without_a_developer_response_code() {
        let result = capture("kit.sign.app_ids: Not enough available app IDs. 1 are required, but only 0 are available.", "");
        assert_eq!((result.phase, result.reason), (5, 6));
    }
    #[test]
    fn never_treats_security_codes_ids_or_generic_numbers_as_provider_codes() {
        let result = capture("securityCode=123456 code=9401 token=12345 request=7460", "");
        assert_eq!(result.provider_code, None);
        assert_eq!(capture("Developer error 1234567: bad", "").provider_code, None);
        assert_eq!(capture("Developer error 0: success", "").provider_code, None);
    }
    #[test]
    fn retains_no_unrecognized_error_text() {
        let result = capture("some new failure includes PRIVATE KEY and email@private.example", "unknown advice with a password");
        let json = serde_json::to_string(&result).unwrap();
        assert!(!json.contains("private")); assert!(!json.contains("password"));
    }
    #[test]
    fn exact_known_inspection_guards_get_codes_without_retaining_advice() {
        let result = capture("kit.sign.inspect: ", "An app extension is not a directory.");
        assert_eq!(result.check_code, Some(11));
        assert_eq!(result.phase, 11);
        assert_eq!(capture("kit.sign.inspect", "new unknown text email@private.test").check_code, None);
    }
    #[test]
    fn installation_refusal_retains_only_bounded_codes_and_fixed_category() {
        let raw = "kit.install: BundleInspectionFailed: Failed to load Info.plist path=/private/person@example.test token=secret 0xe8008017";
        let diagnostic = capture(raw, "iOS refused to install the signed app.");
        assert_eq!(diagnostic.phase, 13);
        assert_eq!(diagnostic.installer_code, Some(0xe8008017));
        assert_eq!(diagnostic.installer_error, Some(4));
        let json = serde_json::to_string(&diagnostic).unwrap();
        for secret in ["private", "person", "token", "secret", "Info.plist"] { assert!(!json.contains(secret)); }
        assert_eq!(capture("kit.sign.profile: 0xe8008015", "").installer_code, None);
        assert_eq!(capture("kit.install: 0xe800801700", "").installer_code, None);
        assert_eq!(capture("kit.install: 0xe800801", "").installer_code, None);
        assert_eq!(capture("kit.install: 0xdeadbeef", "").installer_code, None);
        assert_eq!(capture("kit.install: arbitrary private failure", "").installer_error, None);
    }
    #[test]
    fn typed_installation_classes_separate_socket_eof_from_service_rejection() {
        let socket = capture("kit.install: idevice-code=1 socket-kind=1 device socket io failed: early eof private@example.test", "");
        assert_eq!((socket.installer_device_code, socket.installer_socket_kind, socket.reason), (Some(1), Some(1), 1));
        let service = capture("kit.install: idevice-code=107 socket-kind=0 APIInternalError: ._AltWidgetExtension.appex private token", "");
        assert_eq!((service.installer_device_code, service.installer_socket_kind, service.installer_error), (Some(107), None, Some(4)));
        assert_eq!(capture("kit.install: idevice-code=1234567 socket-kind=1", "").installer_device_code, None);
        assert_eq!(capture("kit.sign.profile: idevice-code=107", "").installer_device_code, None);
    }
}
