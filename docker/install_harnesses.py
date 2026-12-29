"""Fetch locked CLI archives or install them from a verified local cache."""

import hashlib
import json
import platform
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

from downloads import checksum, download

fetch = len(sys.argv) > 1 and sys.argv[1] == "--download"
root = Path(__file__).parent / "npm" if fetch else Path("/opt/aibb/harnesses")
cache = Path(__file__).parent / ".downloads" if fetch else Path("/opt/aibb/downloads")
packages = json.loads((root / "package-lock.json").read_text())["packages"]
architecture = {"x86_64": "x64", "aarch64": "arm64", "arm64": "arm64"}[platform.machine()]
names = [
    "@openai/codex",
    f"@openai/codex-linux-{architecture}",
    "opencode-ai",
    "opencode-linux-x64-baseline" if architecture == "x64" else "opencode-linux-arm64",
]


cache.mkdir(parents=True, exist_ok=True)
for name in names:
    metadata = packages["node_modules/" + name]
    expected = metadata["integrity"].removeprefix("sha512-")
    filename = hashlib.sha256(metadata["integrity"].encode()).hexdigest() + ".tgz"
    archive = cache / filename
    print("Checking locked package", name, metadata["version"], flush=True)
    if not archive.exists() or checksum(archive) != expected:
        if not fetch:
            raise ValueError("Run `uv run --locked aibb images` to fetch verified CLI archives.")
        temporary = archive.with_suffix(".partial")
        for attempt in range(3):
            try:
                download(metadata["resolved"], temporary)
                if checksum(temporary) != expected:
                    raise ValueError("Locked package checksum does not match.")
                temporary.replace(archive)
                break
            except Exception:
                if attempt == 2:
                    raise
            finally:
                temporary.unlink(missing_ok=True)
    if fetch:
        continue
    with tempfile.TemporaryDirectory() as temporary:
        with tarfile.open(archive) as source:
            source.extractall(temporary, filter="data")
        destination = root / "node_modules" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(Path(temporary) / "package"), destination)
if not fetch:
    Path("/usr/local/bin/opencode").symlink_to(root / "node_modules" / names[-1] / "bin/opencode")
