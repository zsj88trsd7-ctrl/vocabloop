"""VocabLoop invite-only learning access; WSGI application, SQLite persistence.
Local demo only via python server.py serve. For public hosting use a reviewed HTTPS WSGI deployment.
No payment collection or billing. A one-time invite grants 30 days of learning access.
"""
import argparse
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs
from wsgiref.simple_server import make_server

DAY = 86400
USERNAME = re.compile(r"[a-zA-Z0-9_]{3,32}\Z")
COOKIE = "vocabloop_session"
MAX_BODY = 2 * 1024 * 1024
ROOT = Path(os.environ.get("VL_CONTENT_DIR", Path(__file__).resolve().parent.parent))
DB = Path(os.environ.get("VL_DB", Path.home() / ".vocabloop" / "members.sqlite3"))
ORIGIN = os.environ.get("VL_ORIGIN", "http://127.0.0.1:8080")
LOCAL = ORIGIN == "http://127.0.0.1:8080"
CSS = """
*{box-sizing:border-box}body{margin:0;background:#fff0f5;color:#63364d;font:16px system-ui;min-height:100vh}
.wrap{max-width:460px;margin:auto;padding:28px 20px}h1{margin:0;color:#b64e7c;font-size:27px}
h2{margin:8px 0 16px}p{line-height:1.6}small,.muted{color:#896478}section{background:white;border:1px solid #f1dce6;border-radius:22px;padding:24px;margin:18px 0}
label{display:block;font-size:14px;font-weight:600;margin:15px 0 6px}input{width:100%;border:1px solid #dfbdcd;border-radius:12px;padding:13px;font:inherit}
button,.button{display:block;text-decoration:none;text-align:center;width:100%;background:#b64e7c;color:white;border:0;border-radius:13px;padding:14px;cursor:pointer;font:600 16px system-ui;margin:16px 0 0}a{color:#ab3e72}
.secondary{background:#f1d0df;color:#63364d}.price{font-size:37px;color:#b64e7c;font-weight:750}.price small{font-size:14px;font-weight:400}.notice{padding:12px;background:#fff5f9;border-radius:12px;color:#713650}
ul{padding-left:21px;line-height:1.9}.error{color:#9a2e40;background:#fff0f1;padding:12px;border-radius:10px}
"""
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE COLLATE NOCASE NOT NULL,
  salt TEXT NOT NULL, digest TEXT NOT NULL, created INTEGER NOT NULL, trial_end INTEGER NOT NULL,
  access_end INTEGER NOT NULL DEFAULT 0, progress TEXT, revision INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS invites(digest TEXT PRIMARY KEY,expires INTEGER NOT NULL,used_by INTEGER REFERENCES users(id));
CREATE TABLE IF NOT EXISTS sessions(digest TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS attempts(bucket TEXT PRIMARY KEY, window INTEGER NOT NULL,count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS admins(user_id INTEGER PRIMARY KEY REFERENCES users(id));
"""
def now(): return int(time.time())
def hash_token(value): return hashlib.sha256(value.encode()).hexdigest()
def password_digest(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**15, r=8, p=1, maxmem=64*1024*1024).hex()
def db():
    DB.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    conn = sqlite3.connect(DB, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    try: os.chmod(DB,0o600)
    except OSError: pass
    return conn
def active(user):
    return user is not None and max(user["trial_end"],user["access_end"]) > now()
def session_user(conn, env):
    try:
        c = SimpleCookie(env.get("HTTP_COOKIE",""))
        token = c[COOKIE].value
        if len(token)>100: return None
    except (KeyError,ValueError): return None
    return conn.execute("SELECT u.* FROM users u JOIN sessions s ON s.user_id=u.id WHERE s.digest=? AND s.expires>?",(hash_token(token), now())).fetchone()
def new_session(conn,user_id):
    token=secrets.token_urlsafe(32)
    conn.execute("DELETE FROM sessions WHERE expires<=?",(now(),))
    conn.execute("INSERT INTO sessions VALUES (?,?,?)",(hash_token(token),user_id,now()+30*DAY))
    conn.commit()
    return cookie(token,30*DAY)
def cookie(token,age):
    return f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={age}" + ("" if LOCAL else "; Secure")
def token_from(env):
    try: return SimpleCookie(env.get("HTTP_COOKIE",""))[COOKIE].value
    except (KeyError,ValueError): return ""
def rate_ok(conn, env, username):
    # Persistent IP and account buckets. Don't trust arbitrary forwarded IP headers.
    t=now()
    for tag,key,limit in (("ip",env.get("REMOTE_ADDR","unknown"),15),("user",username.lower(),8)):
        bucket=hash_token(tag+":"+key)
        row=conn.execute("SELECT * FROM attempts WHERE bucket=?",(bucket,)).fetchone()
        if row and t-row["window"]<300 and row["count"]>=limit: return False
    for tag,key in (("ip",env.get("REMOTE_ADDR","unknown")),("user",username.lower())):
        bucket=hash_token(tag+":"+key)
        conn.execute("""INSERT INTO attempts VALUES (?,?,1) ON CONFLICT(bucket) DO UPDATE SET
        count=CASE WHEN excluded.window-attempts.window>=300 THEN 1 ELSE attempts.count+1 END,
        window=CASE WHEN excluded.window-attempts.window>=300 THEN excluded.window ELSE attempts.window END""",(bucket,t))
    conn.execute("DELETE FROM attempts WHERE window<?",(t-600,))
    conn.commit()
    return True
def esc(s): return html.escape(str(s),quote=True)
def page(body, title="VocabLoop"):
    return f'<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc(title)}</title><style>{CSS}</style><main class="wrap"><h1>🌸 VocabLoop</h1><small>Little steps, big progress.</small>{body}</main></html>'
def account_page(user,notice=""):
    until=max(user["trial_end"],user["access_end"])
    remaining=max(0,(until-now()+DAY-1)//DAY)
    status="学习权限已开通" if active(user) else "学习权限已到期"
    date=datetime.fromtimestamp(until,timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if until else "未开通"
    button='<a class="button" href="/learn">继续学习</a>' if active(user) else '<p class="notice">请向管理员获取新的邀请码，开通后可继续使用原来的学习进度。</p>'
    note=f'<p class="notice">{esc(notice)}</p>' if notice else ""
    return page(f'<section><small>{esc(user["username"])}</small><h2>{status}</h2><div class="price">{remaining}<small> 天剩余</small></div><p>权限有效至 {date}</p>{button}{note}</section><section><h2>使用邀请码</h2><p>邀请码仅限使用一次，兑换后延长30天学习权限。</p><form action="/redeem" method="post"><label>邀请码</label><input name="invite" required maxlength="100" autocomplete="off"><button>兑换邀请码</button></form><a href="/progress-export">下载我的学习记录</a><form action="/logout" method="post"><button class="secondary">退出账号</button></form></section>')
def is_admin(conn,u):
    return bool(u and conn.execute("SELECT 1 FROM admins WHERE user_id=?",(u["id"],)).fetchone())
def admin_page(conn,token=""):
    items=[]
    for u in conn.execute("SELECT id,username,trial_end,access_end FROM users ORDER BY created DESC LIMIT 500"):
        days=max(0,(max(u["trial_end"],u["access_end"])-now()+DAY-1)//DAY)
        status=f"{days} 天有效" if active(u) else "已到期"
        items.append(f'<article style="border-top:1px solid #f1dce6;padding:12px 0"><b>{esc(u["username"])}</b> · {status}<form method="post" action="/admin/revoke"><input type="hidden" name="id" value="{u["id"]}"><button class="secondary">撤销学习权限</button></form></article>')
    generated=f'<p class="notice">新邀请码（只显示一次）：<strong style="overflow-wrap:anywhere">{esc(token)}</strong><br>请私下发给受邀用户，有效期7天。</p>' if token else ""
    return page(f'<section><h2>邀请码管理</h2><p>每个码仅能兑换一次，开通或延长30天。网站不收款。</p>{generated}<form action="/admin/invite" method="post"><button>生成一个新邀请码</button></form><a class="button secondary" href="/">返回账号</a></section><section><h2>账号权限</h2>{"".join(items) or "<p>尚无账号</p>"}</section>')
def auth_page(mode="login",error=""):
    signup=mode=="signup"
    return page(f'<section><h2>{"凭邀请码开通" if signup else "VocabLoop 私人学习入口"}</h2>{"<p class=error>"+esc(error)+"</p>" if error else ""}<form action="/{mode}" method="post"><label>用户名</label><input name="username" required minlength="3" maxlength="32" pattern="[a-zA-Z0-9_]+" autocomplete="username" placeholder="英文字母、数字或下划线"><label>密码</label><input type="password" name="password" required minlength="12" maxlength="128" autocomplete="{"new-password" if signup else "current-password"}" placeholder="至少12个字符">{"<label>邀请码</label><input name=invite required maxlength=100 autocomplete=off>" if signup else ""}<button>{"开通学习权限" if signup else "登录"}</button></form><p>{"已开通？ <a href=/login>登录</a>" if signup else "持有邀请码？ <a href=/signup>立即开通</a>"}</p></section><section><h2>仅限受邀用户</h2><p>没有邀请码无法注册、访问词库或学习。每个邀请码可开通30天使用权限；网站不收款，也不会自动续费。</p><ul><li>中一至中四英文与学科词汇</li><li>每日学习、循环复习和测试</li><li>账号学习进度同步</li></ul></section>')
def json_script(value):
    return json.dumps(value,ensure_ascii=False,separators=(",",":")).replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026").replace("\u2028","\\u2028").replace("\u2029","\\u2029")
def patch_once(source,old,new):
    if source.count(old)!=1: raise ValueError("Learning page changed; adapt and retest the membership integration first.")
    return source.replace(old,new,1)
def learning_page(user):
    s=(ROOT/"index.html").read_text(encoding="utf-8")
    state=json.loads(user["progress"]) if user["progress"] else None
    # Use the existing application, replacing only state persistence and adding entitlement UI.
    old="let s={start:Date.now(),records:{},days:{},auto:true};let storage=true;try{let a=localStorage.getItem('vl500');if(a)s=JSON.parse(a)}catch(e){storage=false}function save(){try{localStorage.setItem('vl500',JSON.stringify(s))}catch(e){storage=false}}"
    s=patch_once(s,old, f"let s={json_script(state)}||{{start:Date.now(),records:{{}},days:{{}},auto:true}};let storage=true;let revision={user['revision']};"+SAVE_JS)
    s=patch_once(s,"<main id=\"main\"></main>",'<section style="padding:12px 16px"><a href="/" style="color:#b64e7c">我的会员</a> · <span id="cloudStatus" role="status">已载入云端学习记录</span><button onclick="save()">同步进度</button></section><main id="main"></main>')
    s=patch_once(s,"进度保存在当前浏览器；换设备请使用备份恢复","进度保存至账号；换设备登录同一账号")
    s=patch_once(s,"当前环境无法长期保存进度","进度尚未同步，请检查提示或备份")
    s=patch_once(s,"s=v;save();location.reload()","s=v;await save();refreshDay();home()")
    s=patch_once(s,"window.addEventListener('storage',e=>{if(e.key==='vl500'&&e.newValue){try{s=JSON.parse(e.newValue);home()}catch(_){}}});","")
    s=patch_once(s,"const cached=localStorage.getItem(feedCacheKey);","const cached=null;")
    s=patch_once(s,"try{localStorage.setItem(feedCacheKey,JSON.stringify(latest));}catch(_){}","")
    return s
SAVE_JS=r"""
let queue=Promise.resolve(),conflict=false;
function cloudMessage(t){const e=document.getElementById('cloudStatus');if(e)e.textContent=t}
function save(){
  if(conflict){cloudMessage('另一台设备已更新进度。请备份未同步的内容，再刷新。');return Promise.resolve(false)}
  const snapshot=JSON.stringify(s);
  queue=queue.then(async()=>{
    if(conflict)return false;
    try{
      cloudMessage('正在同步…');
      const res=await fetch('/api/progress',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({revision,state:JSON.parse(snapshot)}),cache:'no-store'});
      if(res.status===401||res.status===403){location.href='/';return false}
      if(res.status===409){conflict=true;storage=false;cloudMessage('另一台设备已更新。请备份后刷新，避免覆盖进度。');return false}
      if(!res.ok)throw Error('save');
      revision=(await res.json()).revision;storage=true;cloudMessage('进度已同步');return true
    }catch(e){storage=false;cloudMessage('同步失败，学习进度未上传；请点击同步进度重试或备份。');return false}
  });
  return queue;
}
async function checkMembership(){
  try{const r=await fetch('/api/status',{cache:'no-store'});if(r.status===401||r.status===403)location.href='/';}catch(_){}
}
setInterval(checkMembership,30000);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)checkMembership()});
"""
def valid_state(s):
    if not isinstance(s,dict) or not set(s).issubset({"start","records","days","auto","goal","sentenceHistory"}): return False
    if type(s.get("start")) not in (int,float) or not 0<s["start"]<9e12: return False
    for key in ("records","days","sentenceHistory"):
        val=s.get(key,{})
        if not isinstance(val,dict) or len(val)>25000 or any(not re.fullmatch(r"[0-9]{1,6}",k) for k in val): return False
    if not isinstance(s.get("records"),dict) or not isinstance(s.get("days"),dict): return False
    if any(not isinstance(v,dict) or not isinstance(v.get("reviewed"),list) or any(type(d)!=int for d in v["reviewed"]) for v in s["records"].values()): return False
    if any(not isinstance(v,list) or any(type(n)!=int or not 0<=n<20000 for n in v) for v in s["days"].values()): return False
    if any(not isinstance(v,dict) or not isinstance(v.get("used"),list) or any(not isinstance(x,str) for x in v["used"]) or not isinstance(v.get("last"),str) or type(v.get("day"))!=int for v in s.get("sentenceHistory",{}).values()): return False
    if "goal" in s and s["goal"] not in (5,10,15,20): return False
    if "auto" in s and type(s["auto"]) is not bool: return False
    return True
def body(env):
    size=int(env.get("CONTENT_LENGTH") or 0)
    if not 0<=size<=MAX_BODY: raise ValueError("body size")
    return env["wsgi.input"].read(size)
def response(start,status,body=b"",typ="text/html; charset=utf-8",extra=()):
    if isinstance(body,str): body=body.encode()
    headers=[("Content-Type",typ),("Content-Length",str(len(body))),("Cache-Control","no-store, private"),("X-Content-Type-Options","nosniff"),("X-Frame-Options","DENY"),("Referrer-Policy","no-referrer"),("Content-Security-Policy","default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; media-src 'self' data: blob:; img-src 'self' data:; connect-src 'self' https://api.datamuse.com; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")]
    if not LOCAL: headers.append(("Strict-Transport-Security","max-age=31536000"))
    start(status,headers+list(extra));return [body]
def redirect(start,path,extras=()):
    return response(start,"303 See Other",extra=[("Location",path),*extras])
def jresponse(start,status,value): return response(start,status,json.dumps(value,separators=(",",":")),"application/json")
def application(env,start):
    path=env.get("PATH_INFO","/")
    method=env.get("REQUEST_METHOD","GET")
    if method not in ("GET","POST"): return response(start,"405 Method Not Allowed","Method not allowed")
    if method=="POST" and env.get("HTTP_ORIGIN")!=ORIGIN: return response(start,"403 Forbidden","Request origin rejected")
    if not LOCAL and not ORIGIN.startswith("https://"): return response(start,"503 Service Unavailable","HTTPS deployment required")
    conn=db()
    try:
        u=session_user(conn,env)
        if method=="POST" and path in ("/login","/signup"):
            form=parse_qs(body(env).decode(),keep_blank_values=True)
            name=form.get("username",[""])[0];pwd=form.get("password",[""])[0]
            mode=path[1:]
            if not USERNAME.fullmatch(name) or not 12<=len(pwd)<=128: return response(start,"400 Bad Request",auth_page(mode,"用户名或密码格式不正确。"))
            if not rate_ok(conn,env,name): return response(start,"429 Too Many Requests",auth_page(mode,"尝试过多，请5分钟后重试。"))
            if mode=="signup":
                invite=form.get("invite",[""])[0]
                if len(invite)>100: return response(start,"400 Bad Request",auth_page(mode,"邀请码无效。"))
                salt=secrets.token_hex(16);digest=password_digest(pwd,salt)
                conn.execute("BEGIN IMMEDIATE")
                i=conn.execute("SELECT * FROM invites WHERE digest=? AND used_by IS NULL AND expires>?",(hash_token(invite),now())).fetchone()
                if not i: return response(start,"400 Bad Request",auth_page(mode,"邀请码无效、已使用或已过期。"))
                if conn.execute("SELECT 1 FROM users WHERE username=?",(name,)).fetchone(): return response(start,"409 Conflict",auth_page(mode,"用户名不可用。"))
                t=now()
                uid=conn.execute("INSERT INTO users(username,salt,digest,created,trial_end,access_end) VALUES (?,?,?,?,?,?)",(name,salt,digest,t,0,t+30*DAY)).lastrowid
                conn.execute("UPDATE invites SET used_by=? WHERE digest=?",(uid,hash_token(invite)))
                conn.commit()
            else:
                user=conn.execute("SELECT * FROM users WHERE username=?",(name,)).fetchone()
                digest=password_digest(pwd,user["salt"] if user else "0"*32)
                if not user or not hmac.compare_digest(digest,user["digest"]): return response(start,"401 Unauthorized",auth_page(mode,"用户名或密码不正确。"))
                uid=user["id"]
            # Replace any current session; never persist passwords or raw session tokens.
            conn.execute("DELETE FROM sessions WHERE digest=?",(hash_token(token_from(env)),))
            return redirect(start,"/",[("Set-Cookie",new_session(conn,uid))])
        if method=="POST" and path=="/redeem":
            if not u: return redirect(start,"/login")
            if not rate_ok(conn,env,u["username"]): return response(start,"429 Too Many Requests",account_page(u,"尝试过多，请5分钟后重试。"))
            invite=parse_qs(body(env).decode(),keep_blank_values=True).get("invite",[""])[0]
            if len(invite)>100: return response(start,"400 Bad Request",account_page(u,"邀请码无效。"))
            conn.execute("BEGIN IMMEDIATE")
            code=conn.execute("SELECT * FROM invites WHERE digest=? AND used_by IS NULL AND expires>?",(hash_token(invite),now())).fetchone()
            if not code: return response(start,"400 Bad Request",account_page(u,"邀请码无效、已使用或已过期。"))
            conn.execute("UPDATE invites SET used_by=? WHERE digest=?",(u["id"],hash_token(invite)))
            conn.execute("UPDATE users SET access_end=max(trial_end,access_end,?)+? WHERE id=?",(now(),30*DAY,u["id"]))
            conn.commit()
            return redirect(start,"/")
        if method=="POST" and path=="/logout":
            conn.execute("DELETE FROM sessions WHERE digest=?",(hash_token(token_from(env)),));conn.commit()
            return redirect(start,"/login",[("Set-Cookie",cookie("",0))])
        if path in ("/admin","/admin/invite","/admin/revoke"):
            if not is_admin(conn,u): return response(start,"403 Forbidden","Access denied")
            if method=="GET" and path=="/admin": return response(start,"200 OK",admin_page(conn))
            if method=="POST" and path=="/admin/invite":
                code=secrets.token_urlsafe(18)
                conn.execute("INSERT INTO invites VALUES (?,?,NULL)",(hash_token(code),now()+7*DAY));conn.commit()
                return response(start,"200 OK",admin_page(conn,code))
            if method=="POST" and path=="/admin/revoke":
                uid=int(parse_qs(body(env).decode()).get("id",["0"])[0])
                conn.execute("UPDATE users SET trial_end=0,access_end=0 WHERE id=?",(uid,));conn.commit()
                return redirect(start,"/admin")
        if method=="GET" and path in ("/","/login","/signup"):
            content=account_page(u) if u else auth_page("signup" if path=="/signup" else "login")
            if is_admin(conn,u): content=content.replace("</main>",'<a class="button secondary" href="/admin">管理邀请码</a></main>')
            return response(start,"200 OK",content)
        if method=="GET" and path=="/progress-export" and u:
            return response(start,"200 OK",u["progress"] or "{}", "application/json", [("Content-Disposition",'attachment; filename="vocabloop-progress.json"')])
        if path in ("/learn","/vocab.json","/index 4.html","/api/status","/api/progress"):
            if not active(u):
                if path=="/learn": return redirect(start,"/")
                return jresponse(start,"401 Unauthorized" if not u else "403 Forbidden",{"error":"access_required"})
            if method=="GET" and path=="/learn":
                return response(start,"200 OK",learning_page(u))
            if method=="GET" and path in ("/vocab.json","/index 4.html"):
                filename={"/vocab.json":"vocab.json","/index 4.html":"index 4.html"}[path]
                return response(start,"200 OK",(ROOT/filename).read_bytes(),"application/json" if path=="/vocab.json" else "text/html; charset=utf-8")
            if method=="GET" and path=="/api/status": return jresponse(start,"200 OK",{"active":True,"ends":max(u["trial_end"],u["access_end"])})
            if method=="POST" and path=="/api/progress":
                data=json.loads(body(env));state=data.get("state");rev=data.get("revision")
                if not valid_state(state) or type(rev)!=int or rev<0: return jresponse(start,"400 Bad Request",{"error":"invalid_progress"})
                # Conditional write prevents stale devices clobbering newer progress.
                updated=conn.execute("UPDATE users SET progress=?,revision=revision+1 WHERE id=? AND revision=? AND max(trial_end,access_end)>?",(json.dumps(state,allow_nan=False,separators=(",",":")),u["id"],rev,now())).rowcount
                conn.commit()
                if not updated: return jresponse(start,"409 Conflict",{"error":"stale_progress"})
                return jresponse(start,"200 OK",{"revision":rev+1})
        return response(start,"404 Not Found","Not found")
    except (ValueError,KeyError,TypeError,AttributeError,FileNotFoundError):
        return response(start,"400 Bad Request","Unable to process request.")
    finally: conn.close()
def cli():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="cmd",required=True)
    sub.add_parser("serve");inv=sub.add_parser("invite");inv.add_argument("--days",type=int,default=7)
    grant=sub.add_parser("extend");grant.add_argument("username");grant.add_argument("--days",type=int,default=30)
    revoke=sub.add_parser("revoke");revoke.add_argument("username")
    admin=sub.add_parser("make-admin");admin.add_argument("username")
    sub.add_parser("members")
    args=p.parse_args()
    if args.cmd=="serve":
        if not LOCAL: raise SystemExit("Use a production HTTPS WSGI service, not the development server.")
        print("Local preview: http://127.0.0.1:8080")
        with make_server("127.0.0.1",8080,application) as server: server.serve_forever()
    else:
        with db() as conn:
            if args.cmd=="invite":
                if not 1<=args.days<=30: raise SystemExit("Choose 1–30 days.")
                token=secrets.token_urlsafe(18);conn.execute("INSERT INTO invites VALUES (?,?,NULL)",(hash_token(token),now()+args.days*DAY));print(token)
            elif args.cmd=="extend":
                if not 1<=args.days<=366: raise SystemExit("Choose 1–366 days.")
                n=conn.execute("UPDATE users SET access_end=max(trial_end,access_end,?)+? WHERE username=?",(now(),args.days*DAY,args.username)).rowcount
                print("Access extended." if n else "User not found.")
            elif args.cmd=="make-admin":
                u=conn.execute("SELECT id FROM users WHERE username=?",(args.username,)).fetchone()
                if not u: raise SystemExit("User not found. Register the administrator account first.")
                conn.execute("INSERT OR IGNORE INTO admins VALUES (?)",(u["id"],))
                print("Administrator enabled.")
            elif args.cmd=="revoke":
                n=conn.execute("UPDATE users SET trial_end=0,access_end=0 WHERE username=?",(args.username,)).rowcount
                print("Learning access revoked." if n else "User not found.")
            else:
                for u in conn.execute("SELECT username,trial_end,access_end FROM users ORDER BY created"):
                    print(u["username"], "active" if active(u) else "expired",datetime.fromtimestamp(max(u["trial_end"],u["access_end"]),timezone.utc).isoformat())
if __name__=="__main__": cli()
