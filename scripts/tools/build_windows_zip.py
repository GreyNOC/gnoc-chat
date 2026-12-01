#!/usr/bin/env python3
"""Build the native Windows package: dist/gnoc-chat-<version>-windows.zip.

One zip, both ways in: the CLI (`gnoc` command) and the desktop window (`gnoc gui`), installed together by
install-windows.cmd. The layout is what gnoc_update._unpack_zip accepts: one top-level folder gnoc-chat-<version>,
forward slashes, no links, no absolute or `..` paths, and install-windows.ps1 at its root.

    python scripts/tools/build_windows_zip.py [--out DIR]
    python scripts/tools/build_windows_zip.py --folder DIR    the same files copied into DIR (the bundled build's app\\)

The files are the ones git tracks (so a stray local file never ships), minus CI-only folders. Signing and the
release manifest are the release builder's job; this makes the package it signs.
"""
import os
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SKIP_PREFIXES = (".github/", "ci/")
SKIP_NAMES = {".gitignore", ".gitleaks.toml", ".gitleaksignore", "Install gnoc chat.command"}


def tracked_files():
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    for name in out.decode("utf-8").split("\0"):
        if not name or name.startswith(SKIP_PREFIXES) or name in SKIP_NAMES:
            continue
        path = os.path.join(ROOT, *name.split("/"))
        if os.path.islink(path) or not os.path.isfile(path):
            continue   # the package holds no links (the updater refuses them)
        yield name, path


def build(out_dir):
    with open(os.path.join(ROOT, "VERSION")) as f:
        version = f.read().strip()
    prefix = f"gnoc-chat-{version}"
    os.makedirs(out_dir, exist_ok=True)
    dest = os.path.join(out_dir, f"{prefix}-windows.zip")
    names = sorted(tracked_files())
    if not any(n == "install-windows.ps1" for n, _ in names):
        sys.exit("install-windows.ps1 is not tracked: the package would not install")
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name, path in names:
            zf.write(path, f"{prefix}/{name}")
    return dest, len(names)


def copy_to(folder):
    import shutil
    n = 0
    for name, path in tracked_files():
        dest = os.path.join(folder, *name.split("/"))
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copy2(path, dest)
        n += 1
    return n


def main(argv):
    if "--folder" in argv:
        folder = os.path.abspath(argv[argv.index("--folder") + 1])
        print(f"{folder}  ({copy_to(folder)} files)")
        return 0
    out_dir = os.path.join(ROOT, "dist")
    if "--out" in argv:
        out_dir = os.path.abspath(argv[argv.index("--out") + 1])
    dest, n = build(out_dir)
    print(f"{dest}  ({n} files, {os.path.getsize(dest) // 1024} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
