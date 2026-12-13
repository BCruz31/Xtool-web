"""Private direct R2 input transfer for the native signing runtime."""
import os
import re
from pathlib import Path

MAX_BYTES = 512 * 1024**2
BUCKET = "xtool112"

def r2_client():
    import boto3
    from botocore.config import Config
    return boto3.client("s3",
        endpoint_url="https://3f06e212924ca5f493f4929284435c2c.r2.cloudflarestorage.com",
        aws_access_key_id=os.environ["R2_ACCESS_KEY_ID"],
        aws_secret_access_key=os.environ["R2_SECRET_ACCESS_KEY"],
        region_name="auto", config=Config(signature_version="s3v4",
            connect_timeout=5, read_timeout=30, retries={"max_attempts":1}))

def validate_key(key):
    if not re.fullmatch(r"imports/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\.ipa", key):
        raise ValueError("Invalid artifact key")

def download_artifact(key, destination, client=None):
    validate_key(key)
    client = client if client is not None else r2_client()
    destination = Path(destination)
    created = False
    response = client.get_object(Bucket=BUCKET, Key=key)
    body = response["Body"]
    try:
        length = response["ContentLength"]
        if not 0 < length <= MAX_BYTES:
            raise ValueError("Invalid artifact size")
        with destination.open("xb") as output:
            created = True
            total = 0
            while chunk := body.read(1024 * 1024):
                total += len(chunk)
                if total > length:
                    raise ValueError("Artifact size mismatch")
                output.write(chunk)
            if total != length:
                raise ValueError("Incomplete artifact")
        return destination
    except Exception:
        if created:
            destination.unlink(missing_ok=True)
        raise
    finally:
        body.close()
