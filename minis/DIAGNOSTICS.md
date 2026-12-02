# Native failure diagnostics, protocol 1

The `--iapps-kit` route never exports the general transcript or raw library error.
Earlier builds sent an empty `cause` and disabled `report::after_failure`, which
also prevented the native helper from diagnosing signing failures. The failure
event now has a bounded `diagnostic` object while `cause` remains empty.

```json
{"t":"failure","advice":"Signing failed.","cause":"","diagnostic":{"schema":1,"phase":8,"reason":5,"provider_code":35}}
```

The example is a fixture, not a diagnosis of a physical account. Values come from
fixed operation contexts, known error patterns, and explicitly labelled numeric
provider/HTTP/OS error codes. There is no arbitrary string field. Never add the
raw cause, request/response body, URL, account, device identifier, OTP, password,
certificate, private key, pairing record, or token to this object or a log.

| Phase | Operation |
| --- | --- |
| 0 | Unknown |
| 1 | Anisette headers |
| 2 | Device registration |
| 3 | Certificate identity |
| 4 | Application archive |
| 5 | App IDs |
| 6 | App group registration |
| 7 | Group entitlement/assignment |
| 8 | Provisioning profile |
| 9 | Bundle preparation |
| 10 | Local code signing |
| 11 | Signed-result inspection |
| 12 | Developer team |

Reasons: 0 unknown, 1 network, 2 timeout, 3 TLS, 4 HTTP, 5 Apple,
6 App ID quota, 7 filesystem, 8 invalid input, 9 cryptography, 10 decode.
Optional `provider_code` is nonzero and at most six decimal digits; `http_status`
is 100–599; `os_error` is 1–4095. Generic `code`, security codes and identifiers
are not provider codes. Unknown text is discarded, rather than passed through a
best-effort redactor.

`patches/signing-diagnostics.patch` adds error contexts only; it does not change
requests, entitlements, certificate/revocation policy, or signing behavior.
`scripts/prepare-iappskit.py` applies both dependency patches idempotently to the
pinned SideInstaller. A release manifest advertises `failureDiagnosticProtocol: 1`.
The helper must reject older bootstrap packages before account operations, so
retesting cannot silently repeat the old empty-diagnostic behavior.

Optional `check_code` identifies a fixed inspection guard (1–13): team lookup,
bundle/team binding, profile missing, profile parse, profile team mismatch,
expiry missing, invalid expiry, expired profile, nesting limit, extension I/O,
non-directory extension candidate, signed Info.plist read, or missing bundle ID.
It is matched from exact engine-owned advice strings, never arbitrary input.
An older helper may ignore this optional field without losing the basic phase.

## AppleDouble sidecars

The physical `.2` run finished signing and stopped at phase 11. Offline inspection
of that exact output showed a regular `._AltWidgetExtension.appex` file: a macOS
AppleDouble sidecar with magic `0x00051607`, version `0x00020000`. The old collector
mistook its `.appex` suffix for a nested bundle and rejected the regular file.
The actual main/widget profiles and bundle binding were valid.

`.3` skips a candidate only when lstat identifies a regular file, its name starts
with `._`, and its first eight bytes match that AppleDouble header. Real bundle
directories (including hidden ones) still require profiles. Links, ordinary
files masquerading as extensions and forged metadata candidates remain rejected.
The input IPA, signing requests, profiles and sealed files are not rewritten by
inspection. A synthetic sidecar regression failed on the old collector and passed
with this exception; the full engine suite passed (150 tests, 1 ignored).

Validation uses `cargo test --release --locked --target aarch64-unknown-linux-musl`
and native decoder/persistence tests, with public fixtures and loopback services.
These tests do not prove the cause of a past physical signing failure. A new
operator-triggered attempt must produce the phase/reason/codes before that cause
can be reported.
