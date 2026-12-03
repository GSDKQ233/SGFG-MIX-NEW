#!/usr/bin/env python3
"""Prepare the exact OMHY source snapshot (Python 3.9+, no pip or admin needed)."""
import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import sys
import tarfile
import tempfile
from urllib.request import urlopen

COMMIT = "a532ac9acb19b06ff6e7d729686841f7d314ac0b"  # v1.4.0
URL = f"https://codeload.github.com/zjl88858/oh-my-hysteria/tar.gz/{COMMIT}"
PREFIX = f"oh-my-hysteria-{COMMIT}"
# Hash sorted lines "<file SHA256>  <relative POSIX path>\n" from this Git tree.
# Hash actual unpacked bytes rather than GitHub's changing gzip representation.
MANIFEST = "ae89f2b2f0460f4a16dbae005967b74f21f6f54da577483f3336f97aaf2223cc"
FILE_COUNT = 808
LIMIT = 64 * 1024 * 1024
TREES = ("core/", "extras/", "third_party/quic-go/", "third_party/geodesic/", "third_party/tquic/")
TOP = {"VERSION", "LICENSE.md", "LICENSE-THIRD-PARTY.md"}
ROOT = Path(__file__).resolve().parents[1]


def linked(path):
    return path.is_symlink() or bool(getattr(path.lstat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def unsafe_segment(part):
    # Windows device names also apply with file extensions (e.g. NUL.go).
    device = part.split(".", 1)[0].upper()
    reserved = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    return (not part or part in (".", "..") or part.endswith((".", " "))
            or any(ord(ch) < 32 or ch in '<>:"/\\|?*' for ch in part)
            or device in reserved or (len(device) == 4 and device[:3] in ("COM", "LPT") and device[3] in "0123456789¹²³"))


def hash_snapshot(root):
    if linked(root) or not root.is_dir():
        raise ValueError("expected a real snapshot directory")
    files = []
    for directory, dirs, names in os.walk(root, followlinks=False):
        for name in dirs + names:
            path = Path(directory, name)
            if linked(path) or (name in names and not path.is_file()):
                raise ValueError("symlinks and special files are not valid snapshot content")
        files.extend(Path(directory, name) for name in names)
    if len(files) != FILE_COUNT:
        raise ValueError(f"wrong snapshot file count: {len(files)} (expected {FILE_COUNT})")
    if sum(p.stat().st_size for p in files) > LIMIT:
        raise ValueError("snapshot larger than expected")
    aggregate = hashlib.sha256()
    for p in sorted(files, key=lambda p: p.relative_to(root).as_posix()):
        digest = hashlib.sha256()
        with p.open("rb") as src:
            for block in iter(lambda: src.read(1024 * 1024), b""):
                digest.update(block)
        aggregate.update(digest.hexdigest().encode() + b"  " + p.relative_to(root).as_posix().encode("utf-8") + b"\n")
    if aggregate.hexdigest() != MANIFEST:
        raise ValueError("OMHY source SHA-256 manifest mismatch; refusing to build")


def unpack(stream, root):
    # Never call extractall(): data paths, duplicate entries and file types are
    # untrusted until their content has passed the independent manifest check.
    total = entries = 0
    seen = set()
    with tarfile.open(fileobj=stream, mode="r|gz") as archive:
        for member in archive:
            entries += 1
            total += member.size
            if entries > 5000 or total > LIMIT:
                raise ValueError("archive larger than expected")
            parts = member.name.rstrip("/").split("/")
            if parts[0] != PREFIX or any(unsafe_segment(part) for part in parts):
                raise ValueError("unexpected archive path")
            name = "/".join(parts[1:])
            if member.isdir():
                continue
            if not member.isreg():
                raise ValueError("unexpected non-regular member")
            if name not in TOP and not name.startswith(TREES):
                continue  # no app CLI, go.work or executable tooling needed
            if name.casefold() in seen or len(seen) >= FILE_COUNT:
                raise ValueError("duplicate or unexpected archive member")
            seen.add(name.casefold())
            out = root.joinpath(*PurePosixPath(name).parts)
            out.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as src, out.open("xb") as dst:
                shutil.copyfileobj(src, dst)
    hash_snapshot(root)


def prepare(destination, archive=None, verify_only=False):
    if destination.parent.exists() and linked(destination.parent):
        raise ValueError("refusing to follow a linked third_party directory")
    if destination.exists() or destination.is_symlink():
        hash_snapshot(destination)  # never replace an existing or edited checkout
        return
    if verify_only:
        raise ValueError("snapshot missing; run bootstrap without --verify-only first")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".omhy-", dir=destination.parent) as temp:
        work = Path(temp)
        staged = work / "snapshot"
        staged.mkdir()
        if archive is None:
            archive = work / "source.tar.gz"
            with urlopen(URL, timeout=60) as src, archive.open("xb") as dst:
                downloaded = 0
                for block in iter(lambda: src.read(1024 * 1024), b""):
                    downloaded += len(block)
                    if downloaded > LIMIT:
                        raise ValueError("compressed archive larger than expected")
                    dst.write(block)
        with Path(archive).open("rb") as src:
            unpack(src, staged)
        try:
            staged.rename(destination)  # same filesystem; no partial source exposed
        except OSError:
            if not destination.is_dir():
                raise
            hash_snapshot(destination)  # concurrent valid bootstrap, or a hard failure


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--archive", type=Path, help="use an offline tar.gz with the exact commit prefix and bytes")
    group.add_argument("--verify-only", action="store_true", help="verify existing source; never download")
    args = parser.parse_args()
    try:
        prepare(ROOT / "third_party" / "oh-my-hysteria", args.archive, args.verify_only)
    except (OSError, ValueError, tarfile.TarError, EOFError) as error:
        print(f"OMHY bootstrap failed: {error}", file=sys.stderr)
        return 1
    print(f"Verified OMHY v1.4.0 {COMMIT} ({FILE_COUNT} files, manifest SHA-256 {MANIFEST})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
