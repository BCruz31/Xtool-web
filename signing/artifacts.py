"""Owner-only R2 operations. Upload capabilities are bound to a login."""

import base64
import hmac
import json
import plistlib
import re
import time
import uuid
from storage import BUCKET, MAX_BYTES

PART = 8 * 1024**2


def inventory(client, cursor):
    options = {"Bucket": BUCKET, "Prefix": "imports/", "MaxKeys": 100}
    if cursor:
        options["ContinuationToken"] = cursor
    page = client.list_objects_v2(**options)
    return {
        "artifacts": [
            {
                "key": obj["Key"],
                "uploaded": obj["LastModified"].isoformat(),
                "bytes": obj["Size"],
            }
            for obj in page.get("Contents", [])
            if re.fullmatch(
                r"imports/[\da-fA-F]{8}(?:-[\da-fA-F]{4}){3}-[\da-fA-F]{12}\.ipa",
                obj["Key"],
            )
            and 0 < obj["Size"] <= MAX_BYTES
        ],
        "cursor": page.get("NextContinuationToken"),
    }


def upload(client, login, action, headers, body):
    def mac(payload):
        return hmac.digest(login.encode(), payload.encode(), "sha256").hex()

    if action == "start":
        size = json.loads(body)["size"]
        if type(size) is not int or not 4 <= size <= MAX_BYTES:
            raise ValueError()
        key = f"imports/{uuid.uuid4()}.ipa"
        result = client.create_multipart_upload(
            Bucket=BUCKET, Key=key, ContentType="application/octet-stream"
        )
        payload = base64.urlsafe_b64encode(
            json.dumps([key, result["UploadId"], size, time.time() + 7200]).encode()
        ).decode()
        return {"session": payload + "." + mac(payload), "partSize": PART}

    payload, signature = headers["X-Upload-Session"].split(".")
    if not hmac.compare_digest(signature, mac(payload)):
        raise ValueError()
    key, uid, size, expires = json.loads(base64.urlsafe_b64decode(payload))
    if expires < time.time():
        raise ValueError()
    args = dict(Bucket=BUCKET, Key=key, UploadId=uid)
    count = (size + PART - 1) // PART
    if action == "abort":
        client.abort_multipart_upload(**args)
        return {"aborted": True}
    if action == "part":
        number = int(headers["X-Part"])
        if not 1 <= number <= count or len(body) != min(
            PART, size - (number - 1) * PART
        ):
            raise ValueError()
        if number == 1 and not body.startswith(b"PK\x03\x04"):
            raise ValueError()
        result = client.upload_part(**args, PartNumber=number, Body=body)
        return {"PartNumber": number, "ETag": result["ETag"]}
    parts = json.loads(body)["parts"]
    if len(parts) != count or any(
        p["PartNumber"] != i or set(p) != {"PartNumber", "ETag"}
        for i, p in enumerate(parts, 1)
    ):
        raise ValueError()
    client.complete_multipart_upload(**args, MultipartUpload={"Parts": parts})
    return {"key": key}


def delivery(client, key):
    if not re.fullmatch(r"signed/[a-f0-9-]{36}\.ipa", key):
        raise ValueError()

    def link(path):
        return client.generate_presigned_url(
            "get_object", Params={"Bucket": BUCKET, "Key": path}, ExpiresIn=600
        )

    meta = client.head_object(Bucket=BUCKET, Key=key)["Metadata"]
    url = link(key)
    assets = [{"kind": "software-package", "url": url}]
    if meta.get("icon") == "png":
        assets.append(
            {"kind": "display-image", "url": link(key + ".png"), "needs-shine": False}
        )
    manifest = plistlib.dumps(
        {
            "items": [
                {
                    "assets": assets,
                    "metadata": {
                        "bundle-identifier": meta["bundle"],
                        "bundle-version": meta["version"],
                        "kind": "software",
                        "title": meta["bundle"],
                    },
                }
            ]
        }
    )
    return url, manifest
