import json
import threading
import time
import unittest
import urllib.request
import urllib.error
from http.server import ThreadingHTTPServer
from api import Service, handler

class ApiTests(unittest.TestCase):
    def test_authenticated_session(self):
        def download(key,path): path.write_bytes(b"input")
        def sign(binary,source,output,credentials,event,code,**kwargs):
            event("two_factor_required")
            if code() != "123456": raise RuntimeError()
            output.write_bytes(b"signed")
        service=Service("mock",download,sign,lambda p:"signed/mock.ipa")
        token="x"*32
        server=ThreadingHTTPServer(("127.0.0.1",0),handler(service,token))
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        def call(action,data,auth=True):
            req=urllib.request.Request("http://127.0.0.1:"+str(server.server_port)+"/signing/"+action,
                data=json.dumps(data).encode(),headers={"Authorization":"Bearer "+(token if auth else "wrong")})
            with urllib.request.urlopen(req,timeout=3) as res: return json.load(res)
        with self.assertRaises(urllib.error.HTTPError) as err: call("status",{},False)
        self.assertEqual(err.exception.code,401)
        job=call("start",{"consent":True,"key":"imports/"+"a"*36+".ipa","appleID":"test","password":"test","udid":"test","deviceName":"test"})
        for _ in range(100):
            if call("status",job)["stage"]=="two_factor_required": break
            time.sleep(.01)
        call("2fa",{**job,"code":"123456"})
        for _ in range(100):
            result=call("status",job)
            if result["done"]: break
            time.sleep(.01)
        self.assertEqual(result["stage"],"complete")
        self.assertEqual(result["key"],"signed/mock.ipa")
