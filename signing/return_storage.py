"""Signed artifact return via private R2 S3 multipart transfer."""

import tempfile
from app_icons import inspect_app, original_png
from ipa_archive import extract_ipa
import zipfile
import plistlib
import re
import uuid
from pathlib import Path

MAX_BYTES = 512 * 1024**2


def bundle_metadata(source):
    with zipfile.ZipFile(source) as archive:
        entries = [
            n
            for n in archive.namelist()
            if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n)
        ]
        if len(entries) != 1 or archive.getinfo(entries[0]).file_size > 1024 * 1024:
            raise ValueError("Invalid bundle metadata")
        info = plistlib.loads(archive.read(entries[0]))
        bundle, version = info.get("CFBundleIdentifier"), info.get("CFBundleVersion")
        if not isinstance(bundle, str) or not re.fullmatch(
            r"[A-Za-z0-9.-]{1,255}", bundle
        ):
            raise ValueError("Invalid bundle identifier")
        if not isinstance(version, str) or not re.fullmatch(
            r"[0-9]+(?:\.[0-9]+){0,3}", version
        ):
            raise ValueError("Invalid bundle version")
        return {"bundle": bundle, "version": version}


def return_signed_ipa(source, client=None):
    source = Path(source)
    size = source.stat().st_size
    if not source.is_file() or not 0 < size <= MAX_BYTES:
        raise ValueError("Invalid signed artifact size")
    if client is None:
        from storage import r2_client

        client = r2_client()
    bucket = "xtool112"
    key = "signed/" + str(uuid.uuid4()) + ".ipa"
    try:
        metadata = bundle_metadata(source)
        with zipfile.ZipFile(source) as archive:
            has_png = any(n.endswith(".png") for n in archive.namelist())
        if has_png:
            with tempfile.TemporaryDirectory() as root:
                app = extract_ipa(source, Path(root) / "app")
                meta = inspect_app(app)
                icon = original_png(app, meta)
                if icon:
                    client.put_object(
                        Bucket=bucket,
                        Key=key + ".png",
                        Body=icon,
                        ContentType="image/png",
                    )
                    metadata["icon"] = "png"
        client.upload_file(
            str(source),
            bucket,
            key,
            ExtraArgs={"ContentType": "application/octet-stream", "Metadata": metadata},
        )
        if client.head_object(Bucket=bucket, Key=key)["ContentLength"] != size:
            raise RuntimeError("Signed artifact size mismatch")
        return key
    except Exception:
        try:
            client.delete_object(Bucket=bucket, Key=key)
            if metadata.get("icon"):
                client.delete_object(Bucket=bucket, Key=key + ".png")
        except Exception:
            pass
        raise
