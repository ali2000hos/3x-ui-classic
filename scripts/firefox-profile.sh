#!/bin/sh
# Local operator tool. The panel never runs this script or prompts for an account password.
set -eu
umask 077
exec python3 -I - "$@" <<'PY'
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
import tarfile
import tempfile

parser = argparse.ArgumentParser(description="Export one private Arman refresh token for Core Manager.")
src = parser.add_mutually_exclusive_group(required=True)
src.add_argument("--archive", type=Path, help="Arman v1.0.24 Linux core .tar.gz for interactive sign-in")
src.add_argument("--from-file", type=Path, help="existing Arman credentials.json (offline)")
parser.add_argument("output", type=Path, help="new private JSON file")
args = parser.parse_args()
if os.path.lexists(args.output):
    parser.error("Choose a new output file.")

def read_token(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
        raise ValueError()
    token = json.loads(path.read_bytes())["refresh_token"]
    if not isinstance(token, str) or not re.fullmatch(r"[a-zA-Z0-9._~+/-]{16,4094}={0,2}", token):
        raise ValueError()
    return token

def login():
    arch = {"aarch64": "arm64", "x86_64": "amd64", "armv7l": "armv7"}.get(platform.machine())
    pins = {
        "amd64": "7ce513a05d0da563f4037ab2d97eb1698a50b9b5ba413278a1e402c37eac9f42",
        "arm64": "ae92ad6fc552595249a4ab1ddb45388730fd65d28df90d38c138454cb0dbf1b3",
        "armv7": "1b640d1bd57f1824c2c4003ef57aa83519ef06d5e50171c4f1daf227e16472ab",
    }
    if platform.system() != "Linux" or not arch:
        parser.error("Interactive sign-in requires Linux amd64, arm64 or armv7.")
    with args.archive.open("rb") as src:
        data = src.read(16 << 20)
        if src.read(1) or hashlib.sha256(data).hexdigest() != pins[arch]:
            parser.error("Expected the pinned Arman v1.0.24 Linux core archive for this CPU.")
    with tempfile.TemporaryDirectory(dir="/dev/shm", prefix="arman-") as home, tempfile.TemporaryDirectory() as work:
        core = Path(work) / "core"
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            core.write_bytes(archive.extractfile("arman-vpn-core-linux-" + arch + "/arman-vpn-core").read())
        core.chmod(0o700)
        config = {"version":2, "dashboard":{"enabled":False}, "network":{"api_relay_enabled":False,"shared_relay_enabled":False}}
        (Path(home)/"config.json").write_text(json.dumps(config))
        with open("/dev/tty","r+b",buffering=0) as tty:
            tty.write(b"Unofficial Arman CLI. Only proceed on a trusted machine. Email verification only.\n")
            subprocess.run([core, "-data-dir", home, "-add-account"], stdin=tty, stdout=tty, stderr=tty,
                           cwd=home, env={"HOME":home, "TMPDIR":home, "PATH":"/usr/bin:/bin"}, check=True)
        path, = (Path(home)/"accounts").glob("*/credentials.json")
        return read_token(path)

def cancel(*_):
    raise KeyboardInterrupt

signal.signal(signal.SIGTERM, cancel)
signal.signal(signal.SIGHUP, cancel)
try:
    token = read_token(args.from_file) if args.from_file else login()
    with args.output.open("x", encoding="utf-8") as dst:
        json.dump({"refresh_token": token}, dst)
except (KeyboardInterrupt, OSError, TypeError, KeyError, ValueError, subprocess.SubprocessError, tarfile.TarError):
    raise SystemExit("Arman profile could not be exported. Check permissions, input and sign-in support.")
PY
