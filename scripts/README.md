# iApps Kit bootstrap fork

The upstream siboot flow remains available. The helper uses `--iapps-kit` to
install Kit directly; it does not install SideInstaller. In this mode the Bonjour
TXT display name is `iApps`, so Settings shows **Pair with iApps**. Other modes
keep their original name. The host identity and saved pairing file are reused.

Pinned base: `FrizzleM/siboot@8e13dd2e13ad888de45bb866d65c200538d106d1`
SideInstaller library: `58c5ea59b1fb7bd33c573e51a523dd0aca142bad`

Initialize submodules and run `python3 scripts/prepare-iappskit.py` before building.
The versioned patch + adapter are the source of truth for dependency changes;
the script is idempotent and refuses an incompatible dirty dependency.
On Alpine with Rust and build-base/cmake/perl/clang/linux-headers installed:

```sh
cd minis
cargo test --locked --jobs 4 --target aarch64-unknown-linux-musl
cargo build --release --locked --jobs 4 --target aarch64-unknown-linux-musl
```

## Signed test channel

The host verifies the Ed25519 signature of `channels/meloharbor-kit-network.json`. It
passes the signed package's `kitRelease` JSON as one literal argument. The fork
checks the pinned GitHub release URL, byte count and SHA-256. Only an intact Kit
cache entry for this release can be reused. Failed transfers leave the prior
file untouched and fail the operation.

Run the public metadata through the native adapter as a single argument:

```sh
siboot --web --plain --iapps-kit --kit-request LOWERCASE_UUID \
  --kit-release "$VERIFIED_KIT_RELEASE_JSON" --kit-receipt /opt/kit/exchange/kit-result.json
```

To change only the Kit release, update `channels/kit-release.json` with the
immutable tag, length and lowercase SHA-256 of the approved `IAppsKit.ipa`.
Use the existing released `siboot-aarch64` for the current Cargo version.
Run from the repository root with both public assets available locally:

```sh
python3 scripts/kit-channel.py --engine siboot-aarch64 --ipa IAppsKit.ipa --out package.json
```

Check the engine digest against its release, then sign the generated package
using the companion release signer. Verify the envelope with the host's pinned
public key before publishing it to `channels/meloharbor-kit-network.json` alongside
the descriptor. Editing the descriptor alone has no effect on devices.
For rollback sign a new package referencing the prior verified Kit asset. This
does not roll back installed apps. Leave `channels/meloharbor-test.json` for
protocol-1 hosts. Changes to the host adapter or hand-off schema require their
own compatibility review.

The network channel declares `appleTransportProtocol: 2`. The companion verifies
public routing data from `hsklia/meloharbor-network-policy` independently from this
engine. For an active Apple proxy the host passes the exact Anisette names as
`HARBOR_ANISETTE_HOSTS` in the guest environment. The transport checks the same
TCP 443 boundary for HTTPS and secure WebSockets. Empty means Apple only. Older
callers without the variable use the previous eight hosts. This list does not
select a sign-in service or override the Kit descriptor. Preserve the existing
`channels/meloharbor-kit-v2.json` for older hosts.

The digest, bundle ID `ir.iapps.kit` and protocol marker are checked before Apple
login. Device ID is stamped before signing. The chosen team must match the signed
bundle and every profile. After installation acknowledgement, House Arrest writes
Remote Pairing to `Documents/PairingFile_RemoteRP.plist` and an account hand-off to
`Library/Application Support/iapps-kit-bootstrap.json`. It includes the existing
certificate/key, Xcode token and matching anisette identity/server; **no Apple
password**. Payloads are bounded and read back before atomic rename. The public
receipt is committed only after both hand-offs succeed. No secret material goes
in receipts, links or raw support reports. Library tracing / raw failure reports
are disabled in Kit mode.

MeloHarbor supplies `HARBOR_APPLE_PROXY` only in the process environment. The adapter
routes Apple and exact reviewed anisette HTTPS / secure websockets through the
authenticated loopback CONNECT listener. TLS validation stays end to end; ordinary
network traffic and pairing stay direct. Never print the proxy environment,
account storage, pairing data or private hand-off.

Failed hand-off does not uninstall the app or erase data. Recover with the same
Apple account. Real-device installation, account restore, self-refresh and expiry
recovery are physical acceptance requirements, not Rust unit tests. Retain all
upstream licenses and credit. Releases must include corresponding source,
pinned submodule sources, patches and adapter.
