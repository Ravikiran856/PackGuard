"""Hardened archive extraction with zip-slip, symlink, bomb, count, depth, and timeout limits."""

from __future__ import annotations

import os
import stat
import tarfile
import time
import zipfile
from pathlib import Path

ARCHIVE_EXTENSIONS = (".zip", ".whl", ".tar.gz", ".tgz")


class UnsafeArchiveError(ValueError):
    """Raised when an archive violates safety limits or contains malicious entries."""


def _ensure_within(root: Path, target: Path) -> None:
    root_resolved = root.resolve()
    target_resolved = target.resolve()
    try:
        target_resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise UnsafeArchiveError(f"Path traversal (zip-slip) blocked: {target}") from exc


def _check_deadline(start: float, max_seconds: float) -> None:
    if max_seconds <= 0 or (time.monotonic() - start) > max_seconds:
        raise UnsafeArchiveError(f"Archive extraction exceeded time limit ({max_seconds:.1f}s)")


def safe_extract_archive(
    archive_path: str,
    extract_dir: str,
    *,
    max_total_bytes: int = 100 * 1024 * 1024,
    max_file_bytes: int = 20 * 1024 * 1024,
    max_files: int = 5000,
    max_depth: int = 1,
    max_seconds: float = 15.0,
    max_compression_ratio: float = 100.0,
    unpack_nested: bool = False,
    _depth: int = 0,
    _start_time: float | None = None,
) -> int:
    """
    Safely extract `.zip`, `.whl`, `.tar.gz`, or `.tgz` into `extract_dir`.

    Enforces:
      - Path traversal / zip-slip protection
      - Symlink / hardlink / special device rejection
      - Maximum file count (`max_files`)
      - Maximum per-file uncompressed size (`max_file_bytes`)
      - Maximum total extracted bytes (`max_total_bytes`) & compression ratio
      - Maximum nesting depth (`max_depth`)
      - Maximum extraction duration (`max_seconds`)

    Returns total extracted bytes.
    """
    start = _start_time if _start_time is not None else time.monotonic()
    _check_deadline(start, max_seconds)

    if _depth > max_depth:
        raise UnsafeArchiveError(f"Nested archive depth exceeded limit (max_depth={max_depth})")

    dest_root = Path(extract_dir).resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    lower = archive_path.lower()

    total_bytes = 0
    file_count = 0

    if lower.endswith((".tar.gz", ".tgz")):
        with tarfile.open(archive_path, "r:gz") as tar:
            for member in tar:
                _check_deadline(start, max_seconds)
                if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
                    raise UnsafeArchiveError(f"Unsafe tar entry (symlink/link/special): {member.name}")

                rel_name = member.name.lstrip("/\\")
                if not rel_name or rel_name in (".", "./"):
                    continue
                target = (dest_root / rel_name).resolve()
                _ensure_within(dest_root, target)

                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue

                if not member.isreg():
                    continue

                file_count += 1
                if file_count > max_files:
                    raise UnsafeArchiveError(f"Archive file count exceeded limit ({max_files})")
                if member.size > max_file_bytes:
                    raise UnsafeArchiveError(f"Archive entry too large ({member.size} > {max_file_bytes}): {member.name}")
                if total_bytes + member.size > max_total_bytes:
                    raise UnsafeArchiveError(f"Archive total uncompressed size exceeded limit ({max_total_bytes})")

                target.parent.mkdir(parents=True, exist_ok=True)
                src = tar.extractfile(member)
                if src is None:
                    continue
                written = 0
                with src, open(target, "wb") as dst:
                    while True:
                        _check_deadline(start, max_seconds)
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > max_file_bytes:
                            raise UnsafeArchiveError(f"Archive entry exceeded max_file_bytes: {member.name}")
                        if total_bytes + written > max_total_bytes:
                            raise UnsafeArchiveError("Archive total uncompressed size exceeded limit")
                        dst.write(chunk)
                total_bytes += written

                if unpack_nested and rel_name.lower().endswith(ARCHIVE_EXTENSIONS):
                    nested_dir = target.parent / f"_nested_{target.stem}"
                    total_bytes += safe_extract_archive(
                        str(target),
                        str(nested_dir),
                        max_total_bytes=max_total_bytes - total_bytes,
                        max_file_bytes=max_file_bytes,
                        max_files=max_files - file_count,
                        max_depth=max_depth,
                        max_seconds=max_seconds,
                        max_compression_ratio=max_compression_ratio,
                        unpack_nested=True,
                        _depth=_depth + 1,
                        _start_time=start,
                    )
        return total_bytes

    if lower.endswith((".whl", ".zip")):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                _check_deadline(start, max_seconds)
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == stat.S_IFLNK:
                    raise UnsafeArchiveError(f"Unsafe zip symlink entry: {info.filename}")

                rel_name = info.filename.lstrip("/\\")
                if not rel_name:
                    continue
                target = (dest_root / rel_name).resolve()
                _ensure_within(dest_root, target)

                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue

                file_count += 1
                if file_count > max_files:
                    raise UnsafeArchiveError(f"Archive file count exceeded limit ({max_files})")
                if info.file_size > max_file_bytes:
                    raise UnsafeArchiveError(f"Archive entry too large ({info.file_size} > {max_file_bytes}): {info.filename}")
                if info.compress_size > 0 and info.file_size > 1024 * 1024:
                    ratio = info.file_size / info.compress_size
                    if ratio > max_compression_ratio:
                        raise UnsafeArchiveError(
                            f"Suspected decompression bomb (ratio={ratio:.1f}x > {max_compression_ratio}x): {info.filename}"
                        )
                if total_bytes + info.file_size > max_total_bytes:
                    raise UnsafeArchiveError(f"Archive total uncompressed size exceeded limit ({max_total_bytes})")

                target.parent.mkdir(parents=True, exist_ok=True)
                written = 0
                with zf.open(info, "r") as src, open(target, "wb") as dst:
                    while True:
                        _check_deadline(start, max_seconds)
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > max_file_bytes:
                            raise UnsafeArchiveError(f"Archive entry exceeded max_file_bytes: {info.filename}")
                        if total_bytes + written > max_total_bytes:
                            raise UnsafeArchiveError("Archive total uncompressed size exceeded limit")
                        dst.write(chunk)
                total_bytes += written

                if unpack_nested and rel_name.lower().endswith(ARCHIVE_EXTENSIONS):
                    nested_dir = target.parent / f"_nested_{target.stem}"
                    total_bytes += safe_extract_archive(
                        str(target),
                        str(nested_dir),
                        max_total_bytes=max_total_bytes - total_bytes,
                        max_file_bytes=max_file_bytes,
                        max_files=max_files - file_count,
                        max_depth=max_depth,
                        max_seconds=max_seconds,
                        max_compression_ratio=max_compression_ratio,
                        unpack_nested=True,
                        _depth=_depth + 1,
                        _start_time=start,
                    )
        return total_bytes

    raise UnsafeArchiveError(f"Unsupported archive format: {os.path.basename(archive_path)}")
