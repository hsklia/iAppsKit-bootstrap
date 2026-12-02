#!/usr/bin/env python3
"""Apply the small, versioned Apple-transport adapter to the pinned dependency."""
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
dependency = root / 'SideInstaller'
for name in ('apple-network.patch', 'signing-diagnostics.patch', 'installation-diagnostics.patch'):
    patch = root / 'patches' / name
    check = lambda reverse=False: subprocess.run(['git', 'apply', '--check', *(['--reverse'] if reverse else []), str(patch)], cwd=dependency, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    if check():
        subprocess.run(['git', 'apply', str(patch)], cwd=dependency, check=True)
    elif not check(True):
        raise SystemExit('Apple dependency does not match its pinned adapter: ' + name)
source = root / 'minis/support/apple_transport.rs'
target = dependency / 'rust-core/vendor/isideload/src/harbor_transport.rs'
if target.exists() and target.read_bytes() != source.read_bytes():
    raise SystemExit('Refusing to overwrite a modified Apple transport adapter')
target.write_bytes(source.read_bytes())
