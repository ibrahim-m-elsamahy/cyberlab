#!/usr/bin/env python3
"""Sign CyberLab update.json with the offline ECDSA P-256 update key.

The private key must stay outside this public repository. Set
CYBERLAB_UPDATE_SIGNING_KEY to its path. The Android app embeds only the
public key and verifies this signature plus every file SHA-256 before
installing a web sync update.
"""
import base64
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
WEB_FILES = [
    "index.html", "css/styles.css", "js/logic.js",
    "js/app.js", "icon.svg", "manifest.json",
]


def canonical(version, files):
    lines = [version] + [f"{path}:{files[path]}" for path in sorted(files)]
    return ("\n".join(lines) + "\n").encode()


def main():
    key = os.environ.get("CYBERLAB_UPDATE_SIGNING_KEY", "")
    if not key or not pathlib.Path(key).is_file():
        raise SystemExit(
            "Set CYBERLAB_UPDATE_SIGNING_KEY to the private key path "
            "(outside the repo).")
    update_path = ROOT / "update.json"
    update = json.loads(update_path.read_text(encoding="utf-8"))
    version = str(update["version"])
    files = {}
    for rel in WEB_FILES:
        data = (ROOT / rel).read_bytes()
        files[rel] = hashlib.sha256(data).hexdigest()
    payload = canonical(version, files)
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(payload)
        tmp_path = tmp.name
    try:
        signature = subprocess.check_output(
            ["openssl", "dgst", "-sha256", "-sign", key, tmp_path])
    finally:
        os.unlink(tmp_path)
    update["files"] = files
    update["signature"] = base64.b64encode(signature).decode()
    update_path.write_text(
        json.dumps(update, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")
    print(f"Signed CyberLab web {version} ({len(files)} files)")


if __name__ == "__main__":
    main()
