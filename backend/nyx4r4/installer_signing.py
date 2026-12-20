"""Detached signatures for private enrollment scripts, separate from TLS keys."""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile


def _openssl(*args: str, data: bytes = b"") -> bytes:
    return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=True, timeout=15).stdout


def sign(directory: Path, script: str) -> dict[str, str]:
    directory.mkdir(mode=0o700, exist_ok=True)
    key = directory / "installer.pem"
    if not key.exists():
        # Publish a complete key atomically even across multiple workers.
        with tempfile.NamedTemporaryFile(dir=directory) as temp:
            temp.write(_openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"))
            temp.flush()
            try:
                os.link(temp.name, key)
            except FileExistsError:
                pass
    if key.is_symlink() or key.stat().st_mode & 0o077:
        raise PermissionError("installer key must be private")
    public = _openssl("pkey", "-in", str(key), "-pubout")
    signature = _openssl("dgst", "-sha256", "-sign", str(key), data=script.encode())
    return {"public_key": public.decode("ascii"), "signature": base64.b64encode(signature).decode(),
            "signing_key_sha256": hashlib.sha256(public).hexdigest()}
