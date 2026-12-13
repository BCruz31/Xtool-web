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
