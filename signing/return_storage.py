"""Signed artifact return via private R2 S3 multipart transfer."""
import os
import zipfile
import plistlib
import re
import uuid
from pathlib import Path

MAX_BYTES = 512 * 1024**2

def bundle_metadata(source):
    with zipfile.ZipFile(source) as archive:
        entries = [n for n in archive.namelist() if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n)]
        if len(entries) != 1 or archive.getinfo(entries[0]).file_size > 1024*1024:
            raise ValueError("Invalid bundle metadata")
        info = plistlib.loads(archive.read(entries[0]))
        bundle, version = info.get("CFBundleIdentifier"), info.get("CFBundleVersion")
        if not isinstance(bundle,str) or not re.fullmatch(r"[A-Za-z0-9.-]{1,255}",bundle):
            raise ValueError("Invalid bundle identifier")
        if not isinstance(version,str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,3}",version):
            raise ValueError("Invalid bundle version")
        return {"bundle":bundle,"version":version}

def return_signed_ipa(source, client=None):
    source = Path(source)
    size = source.stat().st_size
    if not source.is_file() or not 0 < size <= MAX_BYTES:
        raise ValueError("Invalid signed artifact size")
    if client is None:
        import boto3
        from botocore.config import Config
        client = boto3.client("s3",
            endpoint_url="https://3f06e212924ca5f493f4929284435c2c.r2.cloudflarestorage.com",
            aws_access_key_id=os.environ["R2_ACCESS_KEY_ID"],
            aws_secret_access_key=os.environ["R2_SECRET_ACCESS_KEY"],
            region_name="auto", config=Config(signature_version="s3v4"))
    bucket = "xtool112"
    key = "signed/" + str(uuid.uuid4()) + ".ipa"
    try:
        client.upload_file(str(source), bucket, key,
            ExtraArgs={"ContentType":"application/octet-stream","Metadata":bundle_metadata(source)})
        if client.head_object(Bucket=bucket, Key=key)["ContentLength"] != size:
            raise RuntimeError("Signed artifact size mismatch")
        return key
    except Exception:
        try:
            client.delete_object(Bucket=bucket, Key=key)
        except Exception:
            pass
        raise
