"""Integration tests (stdlib only). Run from repository: python membership/test_membership.py."""
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlencode
import server

class MembershipTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.old_db,self.old_root=server.DB,server.ROOT
        server.DB=Path(self.tmp.name)/"db.sqlite"
        server.ROOT=Path(self.tmp.name)/"content"
        server.ROOT.mkdir()
        self.cookie=""
        original=Path(os.environ.get("VL_TEST_INDEX",Path(__file__).resolve().parent.parent/"index.html"))
        shutil.copyfile(original,server.ROOT/"index.html")
        (server.ROOT/"vocab.json").write_text('{"schema":1,"version":"test","words":[]}')
        (server.ROOT/"index 4.html").write_text("test audio fallback")
        self.seq=0
    def tearDown(self):
        server.DB,server.ROOT=self.old_db,self.old_root
        self.tmp.cleanup()
    def request(self,path,method="GET",data=None,origin=server.ORIGIN,cookie=None):
        self.seq+=1
        raw=b"" if data is None else (json.dumps(data).encode() if path=="/api/progress" else urlencode(data).encode())
        env={"PATH_INFO":path,"REQUEST_METHOD":method,"CONTENT_LENGTH":str(len(raw)),
             "wsgi.input":io.BytesIO(raw),"HTTP_ORIGIN":origin,"HTTP_COOKIE":self.cookie if cookie is None else cookie,"REMOTE_ADDR":f"test-client-{self.seq}"}
        result={}
        def start(status,headers):result.update(status=int(status.split()[0]),headers=dict(headers))
        result["body"]=b"".join(server.application(env,start))
        if cookie is None and "Set-Cookie" in result["headers"]:self.cookie=result["headers"]["Set-Cookie"].split(";")[0]
        return result
    def invite(self,value):
        with server.db() as c:c.execute("INSERT INTO invites VALUES(?,?,NULL)",(server.hash_token(value),server.now()+server.DAY))
        return value
    def register(self,name="learner_one",invite="example_invite"):
        return self.request("/signup","POST",{"username":name,"password":"test-only-long-password","invite":self.invite(invite)})
    def test_invitation_access_flow(self):
        self.assertEqual(self.request("/learn")["status"],303)
        self.assertEqual(self.request("/vocab.json")["status"],401)
        self.assertEqual(self.request("/admin")["status"],403)
        self.assertEqual(self.request("/index 4.html")["status"],401)
        self.assertEqual(self.request("/index.html")["status"],404)
        self.assertEqual(self.request("/signup","POST",{"username":"learner_one","password":"test-only-long-password","invite":"bad"})["status"],400)
        result=self.register()
        self.assertEqual(result["status"],303)
        self.assertIn("HttpOnly",result["headers"]["Set-Cookie"])
        with server.db() as c:
            u=c.execute("SELECT * FROM users").fetchone()
            self.assertEqual(u["access_end"]-u["created"],30*server.DAY)
            self.assertEqual(u["trial_end"],0)
            self.assertNotEqual(u["digest"],"test-only-long-password")
        self.assertIn("学习权限已开通",self.request("/")["body"].decode())
        app=self.request("/learn")
        self.assertEqual(app["status"],200)
        self.assertIn("正在同步",app["body"].decode())
        self.assertNotIn("localStorage.getItem('vl500')",app["body"].decode())
        self.assertEqual(self.request("/vocab.json")["status"],200)
        self.assertEqual(self.request("/index 4.html")["status"],200)
        self.assertEqual(self.request("/vocab.json")["headers"]["Cache-Control"],"no-store, private")
        state={"start":1730000000000,"records":{},"days":{"1":[0,1]},"auto":True}
        self.assertEqual(self.request("/api/progress","POST",{"revision":0,"state":state},origin="https://my-evil-site.example")["status"],403)
        self.assertEqual(self.request("/api/progress","POST",{"revision":0,"state":state})["status"],200)
        self.assertEqual(self.request("/api/progress","POST",{"revision":0,"state":state})["status"],409)
        self.assertEqual(json.loads(self.request("/progress-export")["body"]),state)
        old_cookie=self.cookie
        self.assertEqual(self.request("/logout","POST")["status"],303)
        self.assertEqual(self.request("/vocab.json",cookie=old_cookie)["status"],401)
        self.assertEqual(self.request("/login","POST",{"username":"learner_one","password":"test-only-long-password"})["status"],303)
        self.assertEqual(json.loads(self.request("/progress-export")["body"]),state)
        learner_cookie=self.cookie
        self.cookie=""  # simulate a separate browser/device
        self.assertEqual(self.register("learner_two","invite_two")["status"],303)
        self.assertEqual(json.loads(self.request("/progress-export")["body"]),{})
        self.cookie=learner_cookie
        with server.db() as c:c.execute("UPDATE users SET access_end=? WHERE username=?",(server.now()-1,"learner_one"))
        self.assertIn("学习权限已到期",self.request("/")["body"].decode())
        self.assertEqual(self.request("/learn")["status"],303)
        self.assertEqual(self.request("/vocab.json")["status"],403)
        self.assertEqual(self.request("/api/status")["status"],403)
        self.assertEqual(self.request("/api/progress","POST",{"revision":1,"state":state})["status"],403)
        self.assertEqual(json.loads(self.request("/progress-export")["body"]),state)
        self.assertEqual(self.request("/redeem","POST",{"invite":"example_invite"})["status"],400)
        self.assertEqual(self.request("/redeem","POST",{"invite":"invalid"})["status"],400)
        self.assertEqual(self.request("/redeem","POST",{"invite":self.invite("renewal_invite")})["status"],303)
        self.assertEqual(self.request("/redeem","POST",{"invite":"renewal_invite"})["status"],400)
        self.assertEqual(self.request("/learn")["status"],200)
        self.assertEqual(json.loads(self.request("/progress-export")["body"]),state)
        self.assertEqual(self.request("/signup","POST",{"username":"learner_three","password":"test-only-long-password","invite":"example_invite"})["status"],400)
        self.assertEqual(self.request("/admin")["status"],403)
        with server.db() as c:
            uid=c.execute("SELECT id FROM users WHERE username='learner_one'").fetchone()["id"]
            c.execute("INSERT INTO admins VALUES (?)",(uid,))
        self.assertEqual(self.request("/admin")["status"],200)
        admin_response=self.request("/admin/invite","POST")
        self.assertEqual(admin_response["status"],200)
        self.assertIn("新邀请码（只显示一次）",admin_response["body"].decode())
        self.assertEqual(self.request("/admin/invite","POST",origin="https://another.example")["status"],403)
        self.assertEqual(self.request("/admin/revoke","POST",{"id":uid})["status"],303)
        self.assertEqual(self.request("/vocab.json")["status"],403)
        self.assertEqual(self.request("/redeem","POST",{"invite":self.invite("after_revoke")})["status"],303)
        # Save a generated learning page for optional JavaScript syntax checking.
        sample=self.request("/learn")["body"].decode()
        out=os.environ.get("VL_CHECK_PAGE")
        if out:Path(out).write_text(sample)

if __name__=="__main__": unittest.main(verbosity=2)
