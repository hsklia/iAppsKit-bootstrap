#!/usr/bin/env python3
"""Build the unsigned protocol-2 channel payload using verified release files."""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import re
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ASSETS = "https://github.com/hsklia/iAppsKit-bootstrap/releases/download"
ROOTFS = {
    "url": f"{ASSETS}/v0.22.1-iapps.1/rootfs.tar.gz",
    "bytes": 3851686,
    "sha256": "f31202c4070c4ef7de9e157e1bd01cb4da3a2150035d74ea5372c5e86f1efac1",
}


def measured(path):
    if not path.is_file() or not 0 < path.stat().st_size <= 100_000_000:
        raise SystemExit("Unexpected artifact size")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)
    return {"bytes": path.stat().st_size, "sha256": digest.hexdigest()}


def kit_release(ipa):
    release = json.loads((ROOT / "channels/kit-release.json").read_text())
    url = release.get("url", "")
    allowed = r"https://github\.com/hsklia/iAppsKit/releases/download/(?!\.{1,2}/|latest/)[A-Za-z0-9._-]{1,128}/IAppsKit\.ipa"
    expected = {"schema": 1, "published": True, "bundleID": "ir.iapps.kit", "url": url, **measured(ipa)}
    if not re.fullmatch(allowed, url) or json.dumps(release, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise SystemExit("Kit descriptor or artifact does not match the authorized release")
    with zipfile.ZipFile(ipa) as archive:
        entries = [i for i in archive.infolist() if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", i.filename)]
        if len(entries) != 1 or entries[0].file_size > 1024 * 1024:
            raise SystemExit("Unexpected Kit bundle layout")
        info = plistlib.loads(archive.read(entries[0]))
        if info.get("CFBundleIdentifier") != release["bundleID"] or info.get("IAppsKitBootstrapProtocol") != 1:
            raise SystemExit("Incompatible Kit bundle or hand-off protocol")
    return release


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", required=True, type=Path)
    parser.add_argument("--ipa", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    cargo = (ROOT / "minis/Cargo.toml").read_text()
    version = re.search(r'^version = "([0-9A-Za-z._-]+)"$', cargo, re.MULTILINE).group(1)
    package = {
        "schema": 1, "version": f"siboot-{version}", "minimumHost": 2,
        "bootstrapProtocol": 2, "appleTransportProtocol": 2, "failureDiagnosticProtocol": 1,
        "engine": {"url": f"{ASSETS}/v{version}/siboot-aarch64", **measured(args.engine)},
        "rootfs": ROOTFS, "kitRelease": kit_release(args.ipa),
    }
    with args.out.open("x") as stream:
        json.dump(package, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
