"""Atomic artifacts, bounded archives, and source identity."""

from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
import tempfile
from pathlib import Path
from typing import Any

EXCLUDED = {".git", ".codex", ".opencode", "node_modules", ".venv", "__pycache__", ".env"}
MAX_ARCHIVE_BYTES = 100 * 1024 * 1024
MAX_ARCHIVE_FILES = 20_000


def attempt_directory(directory: Path, mode: str, attempt: int, role: str | None = None) -> Path:
    folder = f"{mode}-{role}" if role else mode
    return directory / folder / f"attempt-{attempt:03d}"


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n"
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def read_json(path: Path) -> Any:
    return json.loads(path.read_text())


def pack_tree(path: Path) -> bytes:
    if path.is_symlink():
        raise ValueError("Source root cannot be a symlink.")
    stream = io.BytesIO()
    total = count = 0
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for child in sorted(path.rglob("*")):
            relative = child.relative_to(path)
            if any(p in EXCLUDED or p.startswith(".env.") for p in relative.parts):
                continue
            if child.is_symlink():
                raise ValueError(f"Source archives cannot contain symlinks: {relative}")
            if child.is_file() or child.is_dir():
                total += child.stat().st_size if child.is_file() else 0
                count += 1
                if total > MAX_ARCHIVE_BYTES or count > MAX_ARCHIVE_FILES:
                    raise ValueError("Exported files exceed the archive limit.")
                archive.add(child, arcname=str(relative), recursive=False)
    return stream.getvalue()


def unpack_tree(data: bytes, destination: Path) -> None:
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("Compressed archive exceeds the archive limit.")
    if destination.is_symlink():
        raise ValueError("Archive destination cannot be a symlink.")
    destination.mkdir(parents=True, exist_ok=True)
    # Validate into a private directory before changing the destination.
    with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
        staging = Path(temporary)
        directory_modes = _unpack(data, staging)
        sources = sorted(staging.rglob("*"))
        for source in sources:
            relative = source.relative_to(staging)
            target = destination / relative
            for parent in [target, *target.parents]:
                if parent == destination.parent:
                    break
                if parent.is_symlink():
                    raise ValueError(f"Archive destination contains a symlink: {relative}")
            if target.exists() and target.is_dir() != source.is_dir():
                raise ValueError(f"Archive destination has a conflicting entry: {relative}")
        for source in sources:
            target = destination / source.relative_to(staging)
            if source.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                os.replace(source, target)
        # Apply directory permissions after their contents have been written.
        for relative, mode in reversed(sorted(directory_modes.items())):
            (destination / relative).chmod(mode)


def _unpack(data: bytes, destination: Path) -> dict[Path, int]:
    total = count = 0
    names: set[str] = set()
    directory_modes: dict[Path, int] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            total += member.size
            count += 1
            if total > MAX_ARCHIVE_BYTES or count > MAX_ARCHIVE_FILES:
                raise ValueError("Exported files exceed the archive limit.")
            relative = Path(member.name)
            if (
                relative.is_absolute()
                or ".." in relative.parts
                or not relative.parts
                or not (member.isfile() or member.isdir())
                or member.size < 0
                or (member.isdir() and member.size != 0)
                or str(relative) in names
            ):
                raise ValueError(f"Unsafe archive entry: {member.name}")
            names.add(str(relative))
            target = destination / relative
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                directory_modes[relative] = member.mode & 0o777
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            source = archive.extractfile(member)
            if source is None:
                raise ValueError("Unreadable archive entry.")
            target.write_bytes(source.read())
            target.chmod(member.mode & 0o777)
    return directory_modes


def tree_hash(path: Path) -> str:
    digest = hashlib.sha256()
    for child in sorted(path.rglob("*")):
        relative = child.relative_to(path)
        if any(p in EXCLUDED or p.startswith(".env.") for p in relative.parts):
            continue
        if child.is_symlink():
            raise ValueError("Snapshots cannot contain symlinks.")
        if child.is_file() or child.is_dir():
            digest.update(b"directory\0" if child.is_dir() else b"file\0")
            digest.update(str(relative).encode() + b"\0")
            digest.update(str(child.stat().st_mode & 0o777).encode() + b"\0")
        if child.is_file():
            content = child.read_bytes()
            digest.update(str(len(content)).encode() + b"\0")
            digest.update(content)
    return digest.hexdigest()


MAX_WORKSPACE_BYTES = 512 * 1024 * 1024
MAX_WORKSPACE_FILES = 50_000


def safe_link(relative: Path, target: str) -> bool:
    """A saved link may point only into the saved folders or at installed programs."""
    import posixpath

    resolved = posixpath.normpath(posixpath.join("/workspace", str(relative.parent), target))
    return resolved in ("/workspace/app", "/workspace/env") or resolved.startswith(
        ("/workspace/app/", "/workspace/env/", "/usr/bin/", "/usr/local/bin/", "/opt/")
    )


def workspace_archive(path: Path) -> bytes:
    """Save source and installed dependencies without transient agent files."""
    stream = io.BytesIO()
    total = count = 0
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name in ("app", "env"):
            root = path / name
            if root.is_symlink():
                raise ValueError("Workspace source directories cannot be symlinks.")
            if not root.exists():
                continue
            for child in [root, *sorted(root.rglob("*"))]:
                relative = child.relative_to(path)
                if ".git" in relative.parts or "__pycache__" in relative.parts:
                    continue
                info = archive.gettarinfo(str(child), arcname=str(relative))
                if info.issym() and not safe_link(relative, info.linkname):
                    # A link out of the saved folders would not work in the snapshot, so it is
                    # left out. Bun's download cache, moved into env, holds such links.
                    continue
                if info.islnk():
                    # Package managers such as Bun hard-link installed files to their
                    # cache, so each link is saved as an ordinary copy of its file.
                    info.type, info.linkname, info.size = tarfile.REGTYPE, "", child.stat().st_size
                if not (info.isfile() or info.isdir() or info.issym()):
                    raise ValueError(
                        "Workspace snapshots require files, directories, or safe symlinks."
                    )
                total += info.size
                count += 1
                if total > MAX_WORKSPACE_BYTES or count > MAX_WORKSPACE_FILES:
                    raise ValueError("Workspace snapshot exceeds its size or file limit.")
                if not info.isfile():
                    archive.addfile(info)
                else:
                    with child.open("rb") as contents:
                        archive.addfile(info, contents)
    return stream.getvalue()


def build_context(data: bytes, base_image: str) -> bytes:
    """Validate the full workspace and create a fixed Docker COPY-only context."""
    if not re_image(base_image):
        raise ValueError("Snapshot base must be an immutable Docker image identifier.")
    if len(data) > MAX_WORKSPACE_BYTES:
        raise ValueError("Workspace archive exceeds its compressed limit.")
    result = io.BytesIO()
    names: set[str] = set()
    links: set[str] = set()
    total = count = 0
    with (
        tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as source,
        tarfile.open(
            fileobj=result,
            mode="w",
        ) as target,
    ):
        for member in source:
            path = Path(member.name)
            count += 1
            total += member.size
            if count > MAX_WORKSPACE_FILES or total > MAX_WORKSPACE_BYTES:
                raise ValueError("Workspace archive exceeds its size or file limit.")
            if (
                path.is_absolute()
                or ".." in path.parts
                or not path.parts
                or path.parts[0] not in ("app", "env")
                or str(path) in names
                or not (member.isfile() or member.isdir() or member.issym())
                or (len(path.parts) == 1 and not member.isdir())
                or member.size < 0
                or (not member.isfile() and member.size != 0)
            ):
                raise ValueError("Unsafe workspace archive entry.")
            names.add(str(path))
            if member.issym():
                if not safe_link(path, member.linkname):
                    raise ValueError("Unsafe workspace symlink.")
                links.add(str(path))
            info = tarfile.TarInfo("workspace/" + str(path))
            info.type, info.linkname = member.type, member.linkname
            info.size, info.mode = member.size, member.mode & 0o777
            target.addfile(info, source.extractfile(member) if member.isfile() else None)
        if any(str(parent) in links for name in names for parent in Path(name).parents):
            raise ValueError("Workspace archive contains files beneath a symlink.")
        # COPY merges directories, so every snapshot gets its own empty destination.
        # Trusted links select it without executing anything from the application.
        workspace = "/opt/aibb/snapshots/" + hashlib.sha256(data).hexdigest()
        for name in ("app", "env"):
            if name not in names:
                info = tarfile.TarInfo("workspace/" + name)
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                target.addfile(info)
            info = tarfile.TarInfo("links/" + name)
            info.type, info.mode = tarfile.SYMTYPE, 0o777
            info.linkname = f"{workspace}/{name}"
            target.addfile(info)
        dockerfile = (
            f"FROM aibb-base:{base_image.removeprefix('sha256:')}\n"
            f"COPY workspace/ {workspace}/\n"
            "COPY links/ /workspace/\n"
            f"ENV AIBB_WORKSPACE={workspace}\n"
            "LABEL aibb.snapshot=true\n"
        ).encode()
        info = tarfile.TarInfo("Dockerfile")
        info.size, info.mode = len(dockerfile), 0o644
        target.addfile(info, io.BytesIO(dockerfile))
    return result.getvalue()


def re_image(value: str) -> bool:
    import re

    return re.fullmatch(r"sha256:[a-f0-9]{64}", value) is not None
