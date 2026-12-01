# iApps Kit bootstrap fork

The upstream siboot flow remains available. The helper uses `--iapps-kit` to
install Kit directly; it does not install SideInstaller.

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

Run in the interpreter with native Minis capability adapters:

```sh
siboot --web --plain --ipa /opt/kit/exchange/selected.ipa --iapps-kit \
  --kit-request LOWERCASE_UUID --kit-sha256 LOWERCASE_SHA256 \
  --kit-receipt /opt/kit/exchange/kit-result.json
```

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
