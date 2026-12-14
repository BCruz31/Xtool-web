import json
import threading
import time
import unittest
import urllib.request
import urllib.error
from http.server import ThreadingHTTPServer
from api import Service, handler


class ApiTests(unittest.TestCase):
    def test_device_selection(self):
        for answer, expected in [
            ({"index": 0}, "index:0"),
            ({"udid": "a" * 40}, "a" * 40),
        ]:
            waiting = threading.Event()
            received = []

            def sign(binary, source, output, credentials, event, code, **kwargs):
                self.assertEqual(credentials["udid"], "")
                event(
                    "device_required", devices=["My phone"] if "index" in answer else []
                )
                waiting.set()
                received.append(code())

            service = Service("mock", lambda *_: None, sign, lambda _: "signed")
            job = {
                "id": service.start(
                    dict(
                        consent=True,
                        key="imports/" + "a" * 36 + ".ipa",
                        appleID="test",
                        password="test",
                        deviceName="iPhone",
                    )
                )
            }
            self.assertTrue(waiting.wait(2))
            for bad in [
                {"index": 1},
                {"index": -1},
                {"index": False},
                {"udid": "bad\nvalue"},
            ]:
                with self.assertRaises(ValueError):
                    service.action("device", {**job, **bad})
            service.action("device", {**job, **answer})
            with self.assertRaises(ValueError):
                service.action("device", {**job, **answer})
            for _ in range(100):
                if service.action("status", job)["done"]:
                    break
                time.sleep(0.01)
            self.assertEqual(received, [expected])
            self.assertEqual(service.action("status", job)["devices"], [])

    def test_authenticated_session(self):
        def download(key, path):
            path.write_bytes(b"input")

        def sign(binary, source, output, credentials, event, code, **kwargs):
            event("two_factor_required")
            if code() != "123456":
                raise RuntimeError()
            output.write_bytes(b"signed")

        service = Service("mock", download, sign, lambda p: "signed/mock.ipa")
        token = "x" * 32
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler(service, token))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def call(action, data, auth=True):
            req = urllib.request.Request(
                "http://127.0.0.1:" + str(server.server_port) + "/signing/" + action,
                data=json.dumps(data).encode(),
                headers={"Authorization": "Bearer " + (token if auth else "wrong")},
            )
            with urllib.request.urlopen(req, timeout=3) as res:
                return json.load(res)

        with self.assertRaises(urllib.error.HTTPError) as err:
            call("status", {}, False)
        self.assertEqual(err.exception.code, 401)
        job = call(
            "start",
            {
                "consent": True,
                "key": "imports/" + "a" * 36 + ".ipa",
                "appleID": "test",
                "password": "test",
                "udid": "test",
                "deviceName": "test",
            },
        )
        for _ in range(100):
            if call("status", job)["stage"] == "two_factor_required":
                break
            time.sleep(0.01)
        call("2fa", {**job, "code": "123456"})
        for _ in range(100):
            result = call("status", job)
            if result["done"]:
                break
            time.sleep(0.01)
        self.assertEqual(result["stage"], "complete")
        self.assertEqual(result["key"], "signed/mock.ipa")

    def test_personal_team_and_cancel(self):
        waiting = threading.Event()

        def sign(binary, source, output, credentials, event, code, **kwargs):
            event("team_required", ["FREE1", "FREE2"])
            if code() != "FREE2":
                raise ValueError()
            event("two_factor_required")
            waiting.set()
            if code() is None:
                raise RuntimeError()

        service = Service("mock", lambda key, path: None, sign, lambda p: self.fail())
        job = {
            "id": service.start(
                dict(
                    consent=True,
                    key="imports/" + "a" * 36 + ".ipa",
                    appleID="fixture",
                    password="fixture",
                    udid="fixture",
                    deviceName="fixture",
                )
            )
        }
        for _ in range(100):
            if service.action("status", job)["teams"]:
                break
            time.sleep(0.01)
        with self.assertRaises(ValueError):
            service.action("team", {**job, "teamID": "OTHER"})
        service.action("team", {**job, "teamID": "FREE2"})
        self.assertTrue(waiting.wait(2))
        service.action("cancel", job)
        for _ in range(100):
            if service.action("status", job)["done"]:
                break
            time.sleep(0.01)
        self.assertEqual(service.action("status", job)["stage"], "canceled")
