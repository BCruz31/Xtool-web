import time
import base64
import datetime
import http.client
import json
import io
import os
import plistlib
import threading
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlsplit, parse_qs
from http.server import ThreadingHTTPServer
import owner_auth as auth
from render_server import make_handler, storage_probe
from test_identity_vault import FakeR2
from artifacts import inventory, upload, delivery


class OwnerTests(unittest.TestCase):
    def test_expiry_and_id(self):
        sessions = auth.Sessions()
        with patch("owner_auth.time.monotonic", return_value=10):
            s = sessions.begin()
            key = sessions.login({"id": auth.OWNER_ID})
        with patch("owner_auth.time.monotonic", return_value=610):
            self.assertFalse(sessions.consume(s))
            self.assertTrue(sessions.valid(key))
        with patch("owner_auth.time.monotonic", return_value=28810):
            self.assertFalse(sessions.valid(key))
        for invalid in (1, str(auth.OWNER_ID), float(auth.OWNER_ID)):
            with self.assertRaises(PermissionError):
                sessions.login({"id": invalid})

    @patch.dict(os.environ, GITHUB_CLIENT_ID="fixture")
    @patch("owner_auth.github_profile")
    def test_http(self, profile):
        profile.return_value = {"id": auth.OWNER_ID}
        service = Mock()
        service.action.return_value = dict(
            done=True, stage="complete", key="signed/" + "a" * 36 + ".ipa"
        )
        server = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(service, "z" * 32, lambda: None)
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def call(path, cookie="", post=False, data=None, **headers):
            with_client = http.client.HTTPConnection(
                "127.0.0.1", server.server_port, timeout=3
            )
            with_client.request(
                "POST" if post else "GET",
                path,
                json.dumps(data or {}).encode() if post else None,
                {"Cookie": cookie, **headers},
            )
            r = with_client.getresponse()
            body = r.read()
            with_client.close()
            return r, body

        self.assertIn(b"Sign in with GitHub", call("/")[1])
        self.assertEqual(call("/signing/inventory", post=True)[0].status, 401)

        def begin():
            r, _ = call("/auth/github")
            q = parse_qs(urlsplit(r.getheader("Location")).query)
            self.assertNotIn("scope", q)
            return (
                "/auth/github/callback?code=fixture&state=" + q["state"][0],
                r.getheader("Set-Cookie").split(";")[0],
            )

        path, cookie = begin()
        self.assertEqual(call(path)[0].getheader("Location"), "/?failed")
        profile.assert_not_called()
        r, _ = call(path, cookie)
        self.assertEqual(r.getheader("Location"), "/")
        session = r.getheader("Set-Cookie")
        for flag in ("Secure", "HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=28800"):
            self.assertIn(flag, session)
        self.assertEqual(call(path, cookie)[0].getheader("Location"), "/?failed")
        profile.assert_called_once()
        session = session.split(";")[0]
        self.assertIn(b"Apple Account", call("/", session)[1])
        headers = {"X-XTool-CSRF": "1", "Origin": auth.ORIGIN}
        for h in (
            {},
            {"Origin": auth.ORIGIN},
            {**headers, "Origin": "https://example.com"},
        ):
            self.assertEqual(call("/signing/ready", session, True, **h)[0].status, 403)
        self.assertEqual(
            call("/signing/ready", session, True, **headers)[0].status, 200
        )
        path = "/device/xtool.mobileconfig"
        self.assertEqual(call(path)[0].status, 303)
        self.assertEqual(call("/device/begin", session, True)[0].status, 403)
        path = json.loads(call("/device/begin", session, True, **headers)[1])["profile"]
        self.assertEqual(
            call(path.replace(path.split("/")[2], "a" * 43))[0].status, 410
        )
        with patch(
            "device_profile.time.monotonic", return_value=time.monotonic() + 121
        ):
            self.assertEqual(call(path)[0].status, 410)
        self.assertEqual(call(path, session)[0].status, 200)
        r, mobileconfig = call(path)
        self.assertEqual(r.status, 200)
        self.assertEqual(
            r.getheader("Content-Type"), "application/x-apple-aspen-config"
        )
        payload = plistlib.loads(mobileconfig)["PayloadContent"]
        callback = urlsplit(payload["URL"]).path
        self.assertEqual(call(callback, post=True)[0].status, 415)
        self.assertEqual(call("/device/receive/" + "0" * 64, post=True)[0].status, 410)
        with patch("render_server.response_fields", return_value="a" * 40) as parse:
            redirect = call(callback, post=True)[0]
            self.assertEqual(redirect.status, 301)
            fragment = urlsplit(redirect.getheader("Location")).fragment
            self.assertRegex(fragment, r"^device-return=[A-Za-z0-9_-]{43}$")
            data = {"receipt": fragment.split("=")[1]}
            self.assertEqual(
                call("/device/result", "", True, data, **headers)[0].status, 401
            )
            self.assertEqual(call("/device/result", session, True, data)[0].status, 403)
            self.assertEqual(
                json.loads(call("/device/result", session, True, data, **headers)[1])[
                    "udid"
                ],
                "a" * 40,
            )
            parse.assert_called_once_with(b"{}", payload["Challenge"])
            self.assertEqual(call(path)[0].status, 410)
            self.assertEqual(call(callback, post=True)[0].status, 410)
        self.assertEqual(
            json.loads(call("/device/result", session, True, **headers)[1])["udid"],
            "a" * 40,
        )
        with patch("render_server.r2_client") as factory:
            client = factory.return_value
            client.head_object.return_value = {
                "Metadata": {"bundle": "org.app", "version": "1", "icon": "png"}
            }
            client.get_object.return_value = {
                "ContentLength": 3,
                "Body": io.BytesIO(b"ipa"),
            }
            links = json.loads(call("/signing/links", session, True, **headers)[1])
            manifest = urlsplit(links["manifest"]).path
            download = urlsplit(links["download"]).path
            self.assertEqual(call(download)[1], b"ipa")
            self.assertIn(links["download"].encode(), call(manifest)[1])
            self.assertEqual(call(download + "x")[0].status, 404)
            with patch("render_server.time.monotonic", return_value=10**12):
                self.assertEqual(call(download)[0].status, 404)
                self.assertEqual(call(manifest)[0].status, 404)
        self.assertIn(
            "Max-Age=0",
            call("/logout", session, True, **headers)[0].getheader("Set-Cookie"),
        )
        self.assertEqual(
            call("/signing/ready", session, True, **headers)[0].status, 401
        )
        profile.return_value = {"id": 1, "login": "BCruz31"}
        self.assertEqual(call(*begin())[0].getheader("Location"), "/?failed")

    def test_storage(self):
        class Store(FakeR2):
            def get_object(self, **kw):
                obj = super().get_object(**kw)
                obj["ContentLength"] = len(obj["Body"].getvalue())
                return obj

            def delete_object(self, Bucket, Key):
                del self.objects[Bucket, Key]

        store = Store()
        store.put_object(Bucket="xtool112", Key="imports/legacy", Body=b"existing")
        with patch("render_server.r2_client", return_value=store), patch.dict(
            os.environ, SIGNING_VAULT_KEY=base64.b64encode(b"k" * 32).decode()
        ):
            self.assertEqual(set(storage_probe().values()), {"passed"})
        self.assertEqual(list(store.objects.values()), [b"existing"])

    def test_inventory_upload_links(self):
        client = Mock()
        key = "imports/12345678-1234-1234-1234-123456789abc.ipa"
        client.list_objects_v2.side_effect = [
            {"NextContinuationToken": "next"},
            {
                "Contents": [
                    {"Key": key, "Size": 100, "LastModified": datetime.datetime.now()},
                    {"Key": "signed/other.ipa"},
                ]
            },
        ]
        page = inventory(client, inventory(client, None)["cursor"])
        self.assertEqual(
            client.list_objects_v2.call_args.kwargs["ContinuationToken"], "next"
        )
        self.assertEqual(page["artifacts"][0]["key"], key)
        client.create_multipart_upload.return_value = {"UploadId": "abc"}
        client.upload_part.return_value = {"ETag": "abc"}
        s = upload(client, "login", "start", {}, b'{"size":4}')
        h = {"X-Upload-Session": s["session"], "X-Part": "1"}
        with self.assertRaises(ValueError):
            upload(client, "other", "part", h, b"PK\x03\x04")
        part = upload(client, "login", "part", h, b"PK\x03\x04")
        upload(client, "login", "complete", h, json.dumps({"parts": [part]}))
        client.complete_multipart_upload.assert_called_once()
        client.head_object.return_value = {
            "Metadata": {"bundle": "org.app", "version": "1", "icon": "png"}
        }
        link = Mock(
            side_effect=[
                "https://example.com/app",
                "https://example.com/icon",
            ]
        )
        url, body = delivery(client, key.replace("imports", "signed"), link)
        assets = plistlib.loads(body)["items"][0]["assets"]
        self.assertEqual(assets[0]["url"], url)
        self.assertEqual(assets[1]["kind"], "display-image")
