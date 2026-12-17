"""Single-site device approvals. Only the issuer adapter can contact OpenBao."""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlsplit

import webauthn as wa
from cryptography.hazmat.primitives import hashes, serialization as fmt
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, padding
from flask import Flask, request, g, jsonify, abort, make_response, redirect
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria, UserVerificationRequirement, ResidentKeyRequirement,
    PublicKeyCredentialDescriptor,
)
from werkzeug.exceptions import HTTPException

import issuer
import oidc_login

app = Flask(__name__)
app.config.update(MAX_CONTENT_LENGTH=32768)
ORIGIN = os.environ["BAOGATE_ORIGIN"].rstrip("/")
URL = urlsplit(ORIGIN)
if URL.scheme != "https" or not URL.hostname or URL.username or URL.query or URL.fragment or URL.path:
    raise RuntimeError("BAOGATE_ORIGIN must be an HTTPS origin")
PROXY = os.getenv("BAOGATE_PROXY")
DATA = Path(os.getenv("BAOGATE_DATA", "/data"))
CONFIG = Path(os.getenv("BAOGATE_CONFIG", "/config"))
SESSION = "__Host-bg"
BROWSER = "__Host-bg-browser"
PKCE = "__Host-bg-pkce"
METHOD = os.getenv("BAOGATE_LOGIN", "passkey")
if METHOD not in ("oidc", "passkey"):
    raise RuntimeError("Invalid login method")
OIDC = (oidc_login.Login(json.loads((CONFIG / "oidc.json").read_text()), ORIGIN)
        if METHOD == "oidc" else None)
NAME = r"[a-z][a-z0-9-]{0,39}"
CLIENT = {"client", "both"}
TARGET = {"target", "both"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS admin(id INTEGER PRIMARY KEY CHECK(id=1), kid BLOB UNIQUE, pub BLOB, counter INTEGER);
CREATE TABLE IF NOT EXISTS sessions(digest TEXT PRIMARY KEY, csrf TEXT NOT NULL, expiry INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS flows(id TEXT PRIMARY KEY, purpose TEXT, binding TEXT, challenge BLOB, expiry INTEGER);
CREATE TABLE IF NOT EXISTS devices(
 id TEXT PRIMARY KEY, name TEXT NOT NULL, mode TEXT NOT NULL, platform TEXT NOT NULL,
 status TEXT NOT NULL, fingerprint TEXT UNIQUE, address TEXT, port INTEGER, host_key TEXT,
 principal TEXT, user TEXT, ca TEXT, aliases TEXT NOT NULL DEFAULT '[]',
 imported INTEGER DEFAULT 0, created INTEGER NOT NULL, last_seen INTEGER);
CREATE TABLE IF NOT EXISTS grants(client TEXT REFERENCES devices(id), target TEXT REFERENCES devices(id),
 PRIMARY KEY(client,target),CHECK (client<>target));
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, at INTEGER, action TEXT, name TEXT);
CREATE TABLE IF NOT EXISTS flags(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS limits(bucket TEXT PRIMARY KEY, hits INTEGER, until_ts INTEGER);
"""

def now():
    return int(time.time())

def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

def require(ok, message="请求无效", code=400):
    if not ok:
        abort(code, description=message)

def db():
    if "db" not in g:
        con = sqlite3.connect(DATA / "state.sqlite3", timeout=20)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys=ON")
        g.db = con
    return g.db

def one(query, *values):
    return db().execute(query, values).fetchone()

def audit(action, name):
    db().execute("INSERT INTO events(at,action,name) VALUES(?,?,?)", (now(), action, name))
    db().execute("DELETE FROM events WHERE id<=last_insert_rowid()-20000")

def parse_key(key, only_ed=False):
    require(type(key) is str and 50 <= len(key) <= 1100, "无效公钥")
    try:
        pub = fmt.load_ssh_public_key(key.encode("ascii"))
        canonical = pub.public_bytes(fmt.Encoding.OpenSSH, fmt.PublicFormat.OpenSSH).decode()
    except Exception:
        abort(400, description="公钥无法解析")
    require(key == canonical and (isinstance(pub, ed25519.Ed25519PublicKey) or
            (not only_ed and isinstance(pub,rsa.RSAPublicKey) and 2048 <= pub.key_size <= 4096
             and pub.public_numbers().e == 65537)), "公钥类型或格式错误")
    return pub

def fp(key):
    raw = base64.b64decode(key.split()[1], validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")

def address(value, port):
    require(type(value) is str and "%" not in value and type(port) is int and 1 <= port <= 65535)
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        abort(400, description="需要有效 IP 地址")
    require(str(ip) == value and not (ip.is_loopback or ip.is_link_local or ip.is_multicast or
            ip.is_unspecified or getattr(ip,"ipv4_mapped",None)), "目标地址无效")

def init():
    DATA.mkdir(mode=0o700, exist_ok=True)
    with app.app_context():
        db().executescript(SCHEMA)
        db().execute("PRAGMA journal_mode=WAL")
        db().execute("BEGIN IMMEDIATE")
        seed = CONFIG / "seed.json"
        if seed.is_file() and not one("SELECT 1 FROM flags WHERE key='imported'"):
            rows = json.loads(seed.read_text(encoding="utf-8"))["targets"]
            names, endpoints, keys, principals = set(), set(), set(), set()
            for h in rows:
                name, aliases = h["name"], h.get("aliases", [])
                require(re.fullmatch(NAME, name) and type(aliases) is list)
                for n in [name, *aliases]:
                    require(type(n) is str and n.isprintable() and n.strip() and n.casefold() not in names)
                    names.add(n.casefold())
                address(h["address"], h["port"])
                endpoint = h["address"], h["port"]
                parse_key(h["host_key"],True)
                parse_key(h["ca"],True)
                require(h["host_key"] != h["ca"] and h["host_key"] not in keys and endpoint not in endpoints)
                require(re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", h["user"]) and h["user"]!="root")
                require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", h["principal"]) and h["principal"] not in principals)
                keys.add(h["host_key"])
                endpoints.add(endpoint)
                principals.add(h["principal"])
                db().execute("""INSERT INTO devices(id,name,mode,platform,status,address,port,host_key,
                    principal,user,ca,aliases,imported,created)
                    VALUES(?,?,'target','Linux','active',?,?,?,?,?,?,?,1,?)""",
                    (secrets.token_hex(16),name,*endpoint,h["host_key"],h["principal"],h["user"],
                     h["ca"],json.dumps(aliases),now()))
                audit("import",name)
            db().execute("INSERT INTO flags VALUES('imported','1')")
        db().commit()

@app.teardown_appcontext
def close(_):
    conn=g.pop("db",None)
    if conn is not None:
        conn.close()

def throttle(group, limit):
    ip = request.headers.get("X-Real-IP","") if PROXY else request.remote_addr
    key = digest(group+"|"+str(ip))
    t = now()
    with db():
        db().execute("DELETE FROM limits WHERE until_ts<=?",(t,))
        db().execute("INSERT INTO limits VALUES(?,1,?) ON CONFLICT(bucket) DO UPDATE SET hits=hits+1", (key,t+60))
        n=one("SELECT hits FROM limits WHERE bucket=?",key)[0]
    require(n<=limit,"请求过于频繁，请稍后重试",429)

@app.before_request
def before():
    if request.path=="/health":
        return
    require(not PROXY or request.remote_addr==PROXY,"不允许直接访问",403)
    require(request.host.lower()==URL.netloc.lower(),"站点地址不匹配",403)
    if request.method=="POST":
        require(request.mimetype=="application/json","需要 JSON",415)
        if request.path.startswith("/api/"):
            require(request.headers.get("Origin")==ORIGIN,"来源不匹配",403)
        payload=request.get_json()
        require(type(payload) is dict)
        g.body=payload

@app.after_request
def secure(response):
    response.headers.update({"Content-Security-Policy":"default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'",
        "X-Content-Type-Options":"nosniff","Cache-Control":"no-store","Referrer-Policy":"no-referrer",
        "Permissions-Policy":"publickey-credentials-create=(self), publickey-credentials-get=(self)"})
    return response

@app.errorhandler(HTTPException)
def rejected(error):
    return jsonify(error=error.description),error.code

@app.errorhandler(Exception)
def failure(error):
    app.logger.error("Request failed (%s)",type(error).__name__)
    return jsonify(error="操作未完成，请核对服务状态"),500

@app.get("/")
def index():
    return app.send_static_file("index.html")

@app.get("/health")
def health():
    return {"ok":bool(one("SELECT 1"))}

def lookup():
    return one("SELECT * FROM sessions WHERE digest=? AND expiry>?",
               digest((OIDC.binding if OIDC else "") + request.cookies.get(SESSION,"")),now())

def require_admin():
    session=lookup()
    require(session is not None,"请先用通行密钥登录",401)
    if request.method=="POST":
        csrf=request.headers.get("X-CSRF-Token","")
        require(csrf.isascii() and hmac.compare_digest(csrf,session["csrf"]),"请重新加载管理页",403)
    return session

@app.get("/api/session")
def session_info():
    session=lookup()
    response=jsonify(authenticated=bool(session),login_method=METHOD,
                     setup=not OIDC and not bool(one("SELECT 1 FROM admin")),
                     csrf=session["csrf"] if session else "",
                     expires_in=max(0,session["expiry"]-now()) if session else 0)
    if not request.cookies.get(BROWSER):
        response.set_cookie(BROWSER,secrets.token_urlsafe(32),secure=True,httponly=True,samesite="Strict",path="/")
    return response

def new_flow(purpose, binding, challenge, ttl=120):
    flow=secrets.token_urlsafe(32)
    with db():
        db().execute("DELETE FROM flows WHERE expiry<=?",(now(),))
        db().execute("INSERT INTO flows VALUES(?,?,?,?,?)",(digest(flow),purpose,binding,challenge,now()+ttl))
    return flow

def take_flow(flow,purpose,binding):
    require(type(flow) is str and 32<=len(flow)<=80,"无效挑战")
    with db():
        db().execute("BEGIN IMMEDIATE")
        row=one("SELECT * FROM flows WHERE id=? AND expiry>?",digest(flow),now())
        db().execute("DELETE FROM flows WHERE id=?",(digest(flow),))
    require(row and row["purpose"]==purpose and row["binding"]==binding,"挑战已过期或已使用",403)
    return row["challenge"]

def browser():
    value=request.cookies.get(BROWSER,"")
    require(len(value)>=32,"请刷新页面后重试",403)
    return digest(value)

@app.post("/api/oidc/start")
def oidc_start():
    require(OIDC is not None, "未配置单点登录", 404)
    browser()
    throttle("oidc",30)
    verifier=secrets.token_urlsafe(48)
    nonce=secrets.token_urlsafe(32)
    state=new_flow("oidc",digest(OIDC.binding+verifier),nonce,300)
    reply=jsonify(url=OIDC.start(state,verifier,nonce))
    reply.set_cookie(PKCE,verifier,max_age=300,secure=True,httponly=True,samesite="Lax",path="/")
    return reply

@app.get(oidc_login.CALLBACK)
def oidc_callback():
    require(OIDC is not None,"未配置单点登录",404)
    throttle("callback",30)
    try:
        verifier=request.cookies[PKCE]
        require(re.fullmatch(r"[A-Za-z0-9_-]{64}",verifier) and "error" not in request.args)
        state,=request.args.getlist("state")
        code,=request.args.getlist("code")
        nonce=take_flow(state,"oidc",digest(OIDC.binding+verifier))
        OIDC.finish(code,verifier,nonce)
    except Exception:
        return redirect("/?login=failed",code=303)
    session=secrets.token_urlsafe(32)
    with db():
        db().execute("BEGIN IMMEDIATE")
        db().execute("DELETE FROM sessions WHERE expiry<=?",(now(),))
        db().execute("INSERT INTO sessions VALUES(?,?,?)",
                     (digest(OIDC.binding+session),secrets.token_hex(32),now()+1800))
        audit("login","OpenBao")
    reply=redirect("/",code=303)
    reply.delete_cookie(PKCE,secure=True,httponly=True,samesite="Lax",path="/")
    reply.set_cookie(SESSION,session,secure=True,httponly=True,samesite="Strict",path="/",max_age=1800)
    return reply

def setup_digest():
    path=CONFIG/"bootstrap.sha256"
    require(path.is_file() and 0 <= now()-int(path.stat().st_mtime) < 14400,
            "首次绑定码不可用",403)
    return path.read_text().strip()

@app.post("/api/<purpose>/options")
def options(purpose):
    require(not OIDC and purpose in ("setup","login"),"未启用此登录方式",404)
    throttle("passkey",15)
    binding=browser()
    admin=one("SELECT * FROM admin")
    uv=UserVerificationRequirement.REQUIRED
    if purpose=="setup":
        require(not admin,"站点已绑定",409)
        current=setup_digest()
        code=g.body.get("code","")
        require(type(code) is str and len(code)>=16 and
                hmac.compare_digest(current, digest(code.strip())),"首次绑定码错误",403)
        binding=digest(binding+current)
        opts=wa.generate_registration_options(rp_id=URL.hostname,rp_name="BaoGate",user_name="owner",
            user_id=secrets.token_bytes(32),authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,user_verification=uv))
    else:
        require(admin,"管理员尚未绑定",409)
        opts=wa.generate_authentication_options(rp_id=URL.hostname,user_verification=uv,
              allow_credentials=[PublicKeyCredentialDescriptor(id=admin["kid"])])
    return jsonify(options=json.loads(wa.options_to_json(opts)),flow=new_flow(purpose,binding,opts.challenge))

@app.post("/api/<purpose>/verify")
def verify(purpose):
    require(not OIDC and purpose in ("setup","login"),"未启用此登录方式",404)
    throttle("verify",20)
    binding=digest(browser()+setup_digest()) if purpose=="setup" else browser()
    challenge=take_flow(g.body.get("flow"),purpose,binding)
    auth=g.body.get("credential")
    require(type(auth) is dict)
    session=secrets.token_urlsafe(32)
    with db():
        db().execute("BEGIN IMMEDIATE")
        admin=one("SELECT * FROM admin")
        require((purpose=="setup")== (admin is None),"绑定状态已变化",409)
        args=dict(credential=auth,expected_challenge=challenge,expected_origin=ORIGIN,
                  expected_rp_id=URL.hostname,require_user_verification=True)
        try:
            if purpose=="setup":
                result=wa.verify_registration_response(**args)
            else:
                result=wa.verify_authentication_response(**args,credential_public_key=admin["pub"],
                        credential_current_sign_count=admin["counter"])
        except Exception:
            abort(403,description="通行密钥验证失败")
        if purpose=="setup":
            db().execute("INSERT INTO admin VALUES(1,?,?,?)",(result.credential_id,result.credential_public_key,result.sign_count))
            db().execute("DELETE FROM flows WHERE purpose='setup'")
        else:
            require(hmac.compare_digest(result.credential_id,admin["kid"]),"凭据不匹配",403)
            db().execute("UPDATE admin SET counter=?",(result.new_sign_count,))
        db().execute("DELETE FROM sessions WHERE expiry<=?",(now(),))
        db().execute("INSERT INTO sessions VALUES(?,?,?)",(digest(session),secrets.token_hex(32),now()+1800))
        audit(purpose,"owner")
    response=jsonify(ok=True)
    response.set_cookie(SESSION,session,secure=True,httponly=True,samesite="Strict",path="/",max_age=1800)
    return response

@app.post("/api/logout")
def logout():
    session=require_admin()
    with db():
        db().execute("DELETE FROM sessions WHERE digest=?",(session["digest"],))
    reply=jsonify(ok=True)
    reply.delete_cookie(SESSION,secure=True,httponly=True,samesite="Strict",path="/")

    return reply


def ca_key():
    file=CONFIG/"ca.pub"
    require(file.is_file(),"新设备签发端尚未初始化",503)
    ca=file.read_text().strip()
    parse_key(ca,True)
    return ca

def read_grants(client):
    return [r[0] for r in db().execute("SELECT target FROM grants WHERE client=? ORDER BY target",(client,))]

@app.get("/api/overview")
def overview():
    require_admin()
    rows=[]
    for d in db().execute("SELECT * FROM devices WHERE status!='pending' OR created>=? ORDER BY created DESC,name",
                          (now()-86400,)):
        fields="id name platform mode status created last_seen address port fingerprint".split()
        rows.append({**{key:d[key] for key in fields},"imported":bool(d["imported"]),
            "host_fingerprint":fp(d["host_key"]) if d["host_key"] else None,
            "targets":read_grants(d["id"])})
    events=[dict(e) for e in db().execute("SELECT at,action,name FROM events ORDER BY id DESC LIMIT 100")]
    return jsonify(devices=rows,events=events,issuer_ready=(CONFIG/"ca.pub").is_file() and issuer.ready())

def checked_ids(values, modes, own):
    require(type(values) is list and len(values)<=512 and all(type(v) is str for v in values))
    require(len(set(values))==len(values))
    for value in values:
        peer=one("SELECT mode,status FROM devices WHERE id=?",value)
        require(value!=own and peer and peer["mode"] in modes and peer["status"]=="active",
                "设备或授权范围有变化，请重新加载",409)
    return values

def ensure_unique(d):
    names={d["name"].casefold()}
    for h in db().execute("SELECT * FROM devices WHERE id<>? AND status IN ('active','installing')",(d["id"],)):
        require(names.isdisjoint({h["name"].casefold(),*(v.casefold() for v in json.loads(h["aliases"]))}),
                "名称已使用，请核实设备身份",409)
        if d["mode"] in TARGET and h["mode"] in TARGET:
            require((d["address"],d["port"])!=(h["address"],h["port"]) and
                    d["host_key"]!=h["host_key"],"主机身份或地址已登记",409)

@app.post("/api/devices/<ident>/<action>")
def manage(ident,action):
    with db():
        db().execute("BEGIN IMMEDIATE")
        require_admin()
        d=one("SELECT * FROM devices WHERE id=?",ident)
        require(d,"找不到设备",404)
        current=d["status"]
        if action in ("reject","revoke"):
            require(current in (("pending",) if action=="reject" else ("active","installing")),
                    "此设备状态已修改",409)
            new="rejected" if action=="reject" else "revoked"
            db().execute("DELETE FROM grants WHERE client=? OR target=?",(ident,ident))
            db().execute("UPDATE devices SET status=? WHERE id=?",(new,ident))
        elif action in ("access","approve"):
            targets=checked_ids(g.body.get("targets",[]),TARGET,ident)
            clients=checked_ids(g.body.get("clients",[]),CLIENT,ident)
            require(not targets or d["mode"] in CLIENT)
            require(not clients or d["mode"] in TARGET)
            if action=="access":
                require(current=="active" and d["mode"] in CLIENT and not clients and "targets" in g.body,
                        "只能修改已启用的客户端",409)
                previous=g.body.get("previous")
                require(type(previous) is list and all(type(n) is str for n in previous)
                        and sorted(previous)==read_grants(ident),"权限已被修改，请刷新并重新核对",409)
                db().execute("""DELETE FROM grants WHERE client=? AND target IN
                             (SELECT id FROM devices WHERE status='active')""",(ident,))
            else:
                require(current=="pending","申请已处理",409)
                require(now()-d["created"]<=86400,"申请已过期，请让设备重新发起",409)
                ensure_unique(d)
                host=d["mode"] in TARGET
                ca=ca_key() if host else None
                require(not host or ca!=d["host_key"],"目标不能使用 CA 作为主机密钥")
                db().execute("UPDATE devices SET status=?,ca=? WHERE id=?",
                             ("installing" if host else "active",ca,ident))
            for a,b in [(ident,t) for t in targets]+[(c,ident) for c in clients]:
                db().execute("INSERT INTO grants VALUES(?,?)",(a,b))
        else:
            abort(404)
        audit(action,d["name"])
    return jsonify(ok=True)

@app.post("/v1/challenge")
def challenge():
    throttle("nonce",180)
    key=g.body.get("key")
    parse_key(key)
    return jsonify(nonce=new_flow("device",fp(key),b""))

def proof():
    info=g.body
    key=info.get("key")
    pub=parse_key(key)
    fingerprint=fp(key)
    nonce=info.get("nonce")
    take_flow(nonce,"device",fingerprint)
    body=info.get("body")
    require(type(body) is dict and type(body.get("op")) is str)
    text=json.dumps(body,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
    message=b"baogate-v1\n"+nonce.encode("ascii")+b"\n"+text
    try:
        sig=base64.b64decode(info["signature"],validate=True)
        if isinstance(pub,rsa.RSAPublicKey):
            pub.verify(sig,message,padding.PKCS1v15(),hashes.SHA256())
        else:
            pub.verify(sig,message)
    except Exception:
        abort(403,description="设备签名不匹配")
    return fingerprint,body

def join(fingerprint,b,d):
    name,mode,platform=b.get("name"),b.get("mode"),b.get("platform")
    require(type(name) is str and re.fullmatch(NAME,name) and type(mode) is str and mode in CLIENT|TARGET)
    require(type(platform) is str and 0<len(platform)<=48 and platform.isprintable())
    ip,port,key=b.get("address"),b.get("port"),b.get("host_key")
    if mode in TARGET:
        address(ip,port)
        parse_key(key,True)
        require(fp(key)!=fingerprint,"设备密钥与 SSH 主机密钥必须分开")
    else:
        require(ip is None and port is None and key is None)
    if not d or (d["status"]=="pending" and now()-d["created"]>86400):
        require(one("SELECT count(*) FROM devices WHERE status='pending' AND created>=?",
                    now()-86400)[0]<256,"待审批设备已满",429)
    if d:
        require((d["name"],d["mode"],d["platform"],d["address"],d["port"],d["host_key"])==
                (name,mode,platform,ip,port,key),"此密钥已绑定其他申请",409)
        if d["status"]=="pending" and now()-d["created"]>86400:
            db().execute("UPDATE devices SET created=? WHERE id=?",(now(),d["id"]))
        return
    ident=secrets.token_hex(16)
    db().execute("""INSERT INTO devices(id,name,mode,platform,status,fingerprint,address,port,
        host_key,principal,user,created) VALUES(?,?,?,?,'pending',?,?,?,?,?,?,?)""",
        (ident,name,mode,platform,fingerprint,ip,port,key,
         "baogate-"+ident if key else None,"baogate" if key else None,now()))
    audit("join",name)

def allowed(client):
    q="""SELECT d.* FROM devices d JOIN grants a ON a.target=d.id
         WHERE a.client=? AND d.status='active' AND d.mode IN ('target','both') ORDER BY d.name"""
    return list(db().execute(q,(client,)))

def row_info(h):
    return {**{k:h[k] for k in ("id","name","address","port","host_key","principal","user","ca")},
            "aliases":json.loads(h["aliases"])}

@app.post("/v1/device")
def device():
    throttle("proof",180)
    fingerprint,b=proof()
    op=b["op"]
    with db():
        db().execute("BEGIN IMMEDIATE")
        d=one("SELECT * FROM devices WHERE fingerprint=?",fingerprint)
        if op=="join":
            join(fingerprint,b,d)
            d=one("SELECT * FROM devices WHERE fingerprint=?",fingerprint)
        require(d,"设备未登记",403)
        ident=d["id"]
        db().execute("UPDATE devices SET last_seen=? WHERE id=?",(now(),ident))
        if op=="installed":
            require(d["mode"] in TARGET and d["status"] in ("installing","active") and d["ca"]==ca_key(),
                    "尚未批准安装",403)
            if d["status"]=="installing":
                db().execute("UPDATE devices SET status='active' WHERE id=?",(ident,))
                audit("activate",d["name"])
                d=one("SELECT * FROM devices WHERE id=?",ident)
        if op in ("join","status","installed"):
            answer={k:d[k] for k in ("id","name","mode","status","fingerprint")}
            if d["status"]=="installing":
                answer["trust"]={k:d[k] for k in ("ca","principal","user")}
            return jsonify(answer)
        require(d["mode"] in CLIENT and d["status"]=="active","客户端尚未批准或已停用",403)
        rows=allowed(ident)
        if op=="list":
            return jsonify(targets=[row_info(h) for h in rows])
        require(op=="sign")
        h=next((h for h in rows if h["id"]==b.get("target")),None)
        require(h,"此设备无权访问该目标",403)
        key=b.get("public_key")
        parse_key(key,True)
        require(fp(key)!=fingerprint and key not in (h["host_key"],h["ca"]),"需要临时用户公钥")
        # Serialize issuance with revocation, including the final authorization check.
        try:
            cert=issuer.sign(h["principal"],key,bool(h["imported"]))
            signed=fmt.load_ssh_public_identity(cert.encode())
            ca=signed.signature_key().public_bytes(fmt.Encoding.OpenSSH,fmt.PublicFormat.OpenSSH).decode()
            if not hmac.compare_digest(ca,h["ca"]):
                raise ValueError("Untrusted CA")
        except Exception:
            abort(503,description="签发失败，请检查签发服务与 CA")
        audit("sign",d["name"]+" → "+h["name"])
        return jsonify(certificate=cert)

init()
