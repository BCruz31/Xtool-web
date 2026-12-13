import unittest
import threading
import urllib.request
import urllib.error
from http.server import ThreadingHTTPServer
from render_server import make_handler, Service

class ReadinessTest(unittest.TestCase):
    def test_auth_and_storage(self):
        calls=[]
        def probe():
            calls.append(True)
            if len(calls)>1: raise RuntimeError()
        token="test-token-"*4
        server=ThreadingHTTPServer(("127.0.0.1",0),make_handler(Service("unused"),token,probe))
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            url="http://127.0.0.1:"+str(server.server_port)+"/signing/ready"
            def request(secret):
                req=urllib.request.Request(url,data=b"{}",headers={"Authorization":"Bearer "+secret})
                try:
                    with urllib.request.urlopen(req) as res: return res.status
                except urllib.error.HTTPError as e: return e.code
            self.assertEqual(request("wrong"),401)
            self.assertEqual(calls,[])
            self.assertEqual(request(token),200)
            self.assertEqual(request(token),503)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_diagnostic_stages(self):
        import json
        token = "test-token-" * 4
        checks = dict(r2_write="passed", worker_retrieval="failed",
                      r2_delete="passed", vault_configuration="failed")
        server = ThreadingHTTPServer(("127.0.0.1", 0),
            make_handler(Service("unused"), token, lambda: checks.copy()))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = "http://127.0.0.1:" + str(server.server_port) + "/signing/ready"
            def request(secret):
                req = urllib.request.Request(url, data=b"{}", headers={"Authorization": "Bearer " + secret})
                try:
                    with urllib.request.urlopen(req) as res:
                        return res.status, json.load(res)
                except urllib.error.HTTPError as e:
                    with e:
                        return e.code, json.load(e)
            status, body = request("wrong")
            self.assertEqual(status, 401)
            self.assertNotIn("checks", body)
            status, body = request(token)
            self.assertEqual(status, 503)
            self.assertEqual(body["checks"], checks)
            checks["worker_retrieval"] = "passed"
            status, body = request(token)
            self.assertEqual(status, 503)
            self.assertEqual(body["storage"], "passed")
            checks["vault_configuration"] = "passed"
            self.assertEqual(request(token)[0], 200)
            for stage in ("r2_write", "worker_retrieval", "r2_delete"):
                checks[stage] = "failed"
                self.assertEqual(request(token)[0], 503)
                checks[stage] = "passed"
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
