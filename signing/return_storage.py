"""Signed artifact return via private R2 S3 multipart transfer."""
import os
import uuid
from pathlib import Path

MAX_BYTES = 512 * 1024**2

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
            ExtraArgs={"ContentType":"application/octet-stream"})
        if client.head_object(Bucket=bucket, Key=key)["ContentLength"] != size:
            raise RuntimeError("Signed artifact size mismatch")
        return key
    except Exception:
        try:
            client.delete_object(Bucket=bucket, Key=key)
        except Exception:
            pass
        raise
