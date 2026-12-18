#!/usr/bin/env python3
"""Download an official Xray binary and verify its GitHub SHA-256 digest."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import tempfile
import urllib.error
import urllib.request
import zipfile


def download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "xraytester"})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def asset_name() -> str:
    system, machine = platform.system(), platform.machine().lower()
    if system == "Darwin":
        return {"arm64": "Xray-macos-arm64-v8a.zip", "x86_64": "Xray-macos-64.zip"}.get(machine, "")
    if system == "Linux":
        return {"aarch64": "Xray-linux-arm64-v8a.zip", "arm64": "Xray-linux-arm64-v8a.zip",
                "x86_64": "Xray-linux-64.zip", "amd64": "Xray-linux-64.zip"}.get(machine, "")
    if system == "Windows":
        return {"amd64": "Xray-windows-64.zip", "arm64": "Xray-windows-arm64-v8a.zip"}.get(machine, "")
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="latest", help="Release tag, e.g. v26.11.9; default: latest")
    parser.add_argument("--destination", type=Path, default=Path(__file__).resolve().parent.parent / "bin")
    args = parser.parse_args()
    name = asset_name()
    if not name:
        parser.error(f"Unsupported platform: {platform.system()} {platform.machine()}; install Xray manually")
    release_path = "latest" if args.version == "latest" else "tags/" + args.version
    try:
        metadata = json.loads(download("https://api.github.com/repos/XTLS/Xray-core/releases/" + release_path))
        asset = next((item for item in metadata["assets"] if item["name"] == name), None)
        if asset is None:
            raise ValueError(f"Release {metadata['tag_name']} has no {name}")
        digest = asset.get("digest") or ""
        if not digest.startswith("sha256:") or len(digest) != 71:
            raise ValueError("Release does not provide a SHA-256 digest; install a verified binary manually")
        print(f"Downloading Xray {metadata['tag_name']}: {name}", flush=True)
        archive = download(asset["browser_download_url"])
        if hashlib.sha256(archive).hexdigest() != digest[7:]:
            raise ValueError("SHA-256 mismatch; binary was not installed")
        executable = "xray.exe" if os.name == "nt" else "xray"
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            binary = bundle.read(executable)
        args.destination.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(dir=args.destination, prefix=".xray-")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(binary)
            os.chmod(temporary, 0o755)
            target = args.destination / executable
            os.replace(temporary, target)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        print(f"Installed {target} (SHA-256 verified)")
        return 0
    except (OSError, ValueError, KeyError, zipfile.BadZipFile, urllib.error.URLError) as exc:
        print(f"Installation failed: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
