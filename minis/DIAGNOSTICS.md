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
| 13 | Device installation |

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

## Device installer failures (.4)

The physical `.3` attempt passed result inspection and reached step 6, but the
old diagnostic mapper returned phase/reason zero for an installation rejection.
Its generic advice still named SideInstaller. No exact installer cause can be
recovered from that discarded response; a process-filtered live OS trace did not
produce Kit-specific evidence either.

Install refusals now have the fixed `kit.install:` context (phase 13). The pinned
dependency's completion reader retains the response's `ErrorDetail` in memory
before converting it into an error. Signed 32-bit and unsigned representations
of MobileInstallation codes are normalized; the native wire keeps only numeric
`installer_code` in `0xe8000000`–`0xe800ffff`. The response body, ErrorDescription,
paths and identities are never diagnostic wire fields or persisted transcript.

Optional `installer_error` is a fixed category: 1 free-app limit, 2 provisioning,
3 entitlement, 4 bundle inspection, 5 verification, 6 package path missing,
7 disk space, 8 OS compatibility. Unknown categories/codes are omitted. The
helper displays installation evidence at step 6 as well as signing evidence at
step 5. A duplex service fixture exercises the actual patched completion reader
with both signed and unsigned ErrorDetail and a private dummy description.
The generic refusal names the signed app, not a separately installed intermediary.
This update diagnoses installation; it does not claim to fix the unresolved
physical refusal or change signing material, app permissions or account policy.

## Verified packaging failure and pre-sign cleanup (.5)

The `.4` attempt reached phase 13 with no recognized numeric MobileInstallation
code. An operator-only installation replay reused the retained signed Kit and
existing pairing entirely on the iPad: no Apple login, registration, signing,
profile generation, account export or bundle copy to the Mac. It reported the
dependency's typed service-error category 107, the allowlisted service class
`APIInternalError`, and a true fixed predicate for the exact AppleDouble widget
sidecar in the service's private error. This establishes an installer response,
not a socket EOF or an inferred signing failure.

`.5` removes verified regular AppleDouble `._` files recursively from the
authorized extracted input in `kit::prepare`, before Info.plist preparation and
code signing. The hash-pinned source ZIP is immutable. It never edits a sealed
output as a way to make it install. Ordinary files, real directories and symlinks
are retained; symlinks are never traversed. The actual ZIP-to-prepare regression
failed before cleanup and passed afterward. Its public synthetic fixture contains
only text plists, dummy executable text and metadata, never a profile or account.

All installer failures receive phase 13. Optional `installer_device_code` is the
pinned dependency's numeric error category (1–36, 100–108, 110, 200–207), separate
from Apple's 32-bit code. Optional `installer_socket_kind` applies only to device
code 1: 1 unexpected EOF, 2 timeout, 3 connection reset, 4 other I/O. Transport
failure is no longer described as an iOS rejection. Only an actual installer
service error is called a refusal. The helper bounds and persists these fields.

The local diagnostic replay's resource and launch hook must not be in a normal
Release. A new physical full setup must verify signing, installation and private
handover after cleanup; unit tests alone cannot establish that acceptance.

## Receipt contract acceptance

The next physical `.5` setup completed installation and handover and exited 0.
The helper's post-install receipt reader then rejected `requestId` because it
expected Swift's `requestID` spelling. The native decoder fix preserves all
request/source/team/expiry/handover validation; it does not require re-signing or
reinstalling the successful Kit. The public `tests/fixtures/bootstrap-receipt.json`
contains anonymized values and the actual serde key spellings. A producer test
compares the real `Receipt` serializer with this fixture, and the native repository
keeps byte-identical fixture content for its decoder regression. This addition
changes tests/documentation only; the `.5` runtime artifact is unchanged.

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
