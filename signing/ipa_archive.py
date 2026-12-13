"""Restricted IPA archive handling for the private signing worker."""
import os
import plistlib
import shutil
import stat
import zipfile
from pathlib import Path

MAX_ARCHIVE = 512 * 1024**2
MAX_EXPANDED = 2 * 1024**3
MAX_ENTRIES = 50000

def extract_ipa(source, destination):
    source, destination = Path(source), Path(destination)
    if source.stat().st_size > MAX_ARCHIVE:
        raise ValueError("Archive too large")
    destination.mkdir(mode=0o700, exist_ok=False)
    try:
        with zipfile.ZipFile(source) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ENTRIES or sum(e.file_size for e in entries) > MAX_EXPANDED:
                raise ValueError("Archive limits exceeded")
            seen = set()
            for entry in entries:
                name = entry.filename.rstrip("/")
                parts = name.split("/")
                mode = entry.external_attr >> 16
                kind = stat.S_IFMT(mode)
                if (not name or "\\" in name or any(p in ("", ".", "..") for p in parts)
                        or ":" in name or name.casefold() in seen
                        or kind not in (0, stat.S_IFREG, stat.S_IFDIR)
                        or entry.flag_bits & 1):
                    raise ValueError("Unsafe archive entry")
                seen.add(name.casefold())
                target = destination.joinpath(*parts)
                if entry.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with archive.open(entry) as src, target.open("xb") as dst:
                        shutil.copyfileobj(src, dst, 1024 * 1024)
                    target.chmod(0o700 if mode & 0o111 else 0o600)
        apps = list((destination / "Payload").glob("*.app"))
        if len(apps) != 1 or not apps[0].is_dir():
            raise ValueError("Expected exactly one application")
        if (apps[0] / "Info.plist").stat().st_size > 1024**2:
            raise ValueError("Oversized bundle metadata")
        with (apps[0] / "Info.plist").open("rb") as f:
            info = plistlib.load(f)
        executable = info.get("CFBundleExecutable")
        if not isinstance(executable, str) or not executable or "/" in executable or "\\" in executable or executable in (".", ".."):
            raise ValueError("Invalid executable name")
        binary = apps[0] / executable
        if not binary.is_file():
            raise ValueError("Missing executable")
        binary.chmod(0o700)
        return apps[0]
    except Exception:
        shutil.rmtree(destination)
        raise

def package_ipa(root, output):
    root, output = Path(root), Path(output)
    created = False
    try:
        with output.open("xb") as handle:
            created = True
            with zipfile.ZipFile(handle, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
                for path in sorted(root.rglob("*")):
                    if path.is_symlink() or not (path.is_dir() or path.is_file()):
                        raise ValueError("Unsafe output entry")
                    archive.write(path, path.relative_to(root).as_posix())
        with zipfile.ZipFile(output) as archive:
            if archive.testzip() is not None:
                raise ValueError("Corrupt output")
        if output.stat().st_size > MAX_ARCHIVE:
            raise ValueError("Output too large")
    except Exception:
        if created:
            output.unlink(missing_ok=True)
        raise
