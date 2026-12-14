"""Bounded R2 range reads for previews. Signing still validates the full archive."""

import base64
import io
import os
import plistlib
import re
import tempfile
import zipfile
from pathlib import Path
from storage import BUCKET, MAX_BYTES, validate_key, download_artifact
from app_icons import icon_names, describe, original_png


class RemoteZip(io.RawIOBase):
    def __init__(self, client, key):
        validate_key(key)
        self.client = client
        self.args = dict(Bucket=BUCKET, Key=key)
        head = client.head_object(**self.args)
        self.size = head["ContentLength"]
        if not 0 < self.size <= MAX_BYTES:
            raise ValueError()
        self.args["IfMatch"] = head["ETag"]
        self.position = self.start = 0
        self.cache = b""
        self.budget = 24 * 1024**2

    def tell(self):
        return self.position

    def seek(self, offset, whence=os.SEEK_SET):
        pos = (0, self.position, self.size)[whence] + offset
        if pos < 0:
            raise OSError()
        self.position = pos
        return pos

    def seekable(self):
        return True

    def read(self, n=-1):
        pos = self.position
        end = min(self.size, pos + n) if n >= 0 else self.size
        if end <= pos:
            return b""
        if pos < self.start or end > self.start + len(self.cache):
            start = max(0, pos - 65536)
            stop = min(self.size, end + 65536)
            self.budget -= stop - start
            if self.budget < 0:
                raise ValueError()
            obj = self.client.get_object(**self.args, Range=f"bytes={start}-{stop-1}")
            body = obj["Body"]
            try:
                data = body.read(stop - start + 1)
                if len(data) != stop - start:
                    raise OSError()
            finally:
                body.close()
            self.start, self.cache = start, data
        self.position = end
        return self.cache[pos - self.start : end - self.start]


class PreviewError(ValueError):
    """A bounded public error code without object paths or exception text."""


def preview(client, key):
    validate_key(key)
    try:
        return inspect_zip(RemoteZip(client, key))
    except PreviewError:
        raise
    except Exception:
        # Some S3-compatible servers reject a conditional range or return
        # incomplete ranges. Download once to a temporary file without unpacking.
        pass
    with tempfile.TemporaryDirectory() as tmp:
        try:
            source = download_artifact(key, Path(tmp) / "input.ipa", client)
        except Exception:
            raise PreviewError("read") from None
        try:
            return inspect_zip(source)
        except PreviewError:
            raise
        except zipfile.BadZipFile:
            raise PreviewError("zip") from None
        except Exception:
            raise PreviewError("metadata") from None


def inspect_zip(source):
    with zipfile.ZipFile(source) as z, tempfile.TemporaryDirectory() as d:
        app = Path(d)
        entries = [
            e
            for e in z.infolist()
            if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", e.filename)
        ]
        if len(entries) != 1:
            raise PreviewError("layout")
        entry = entries[0]
        if max(entry.file_size, entry.compress_size) > 1024**2:
            raise PreviewError("size")
        raw = z.read(entry)
        try:
            info = plistlib.loads(raw)
            if not isinstance(info, dict):
                raise ValueError()
        except Exception:
            raise PreviewError("plist") from None
        meta = describe(info, app)
        for field in ("name", "version", "bundle"):
            if not isinstance(meta[field], (str, int, float)):
                meta[field] = ""
        if not meta["name"]:
            meta["name"] = entry.filename.split("/")[1][:-4]
        meta.pop("resources")
        meta["icon"] = None
        try:
            prefix = entry.filename[: -len("Info.plist")]
            names = icon_names(info)
            for e in sorted(z.infolist(), key=lambda x: x.file_size, reverse=True):
                name = e.filename.removeprefix(prefix)
                if (
                    not e.filename.startswith(prefix)
                    or max(e.file_size, e.compress_size) > 1024**2
                ):
                    continue
                if any(
                    re.fullmatch(
                        re.escape(n) + r"(?:@[123]x)?(?:~ipad|~iphone)?\.png", name
                    )
                    for n in names
                ):
                    (app / name).write_bytes(z.read(e))
                    data = original_png(app, {"resources": [name]})
                    if data:
                        meta["icon"] = (
                            "data:image/png;base64," + base64.b64encode(data).decode()
                        )
                        break
        except Exception:
            pass  # Optional icon must not hide valid metadata.
        return meta
