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
LOGIN = r"[A-Za-z_][A-Za-z0-9_-]{0,31}"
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
CREATE TABLE IF NOT EXISTS ssh_accounts(
 id TEXT PRIMARY KEY, target TEXT NOT NULL REFERENCES devices(id),
 user TEXT NOT NULL, created INTEGER NOT NULL, UNIQUE(target,user));
CREATE TABLE IF NOT EXISTS account_grants(
 client TEXT NOT NULL REFERENCES devices(id),
 account TEXT NOT NULL REFERENCES ssh_accounts(id) ON DELETE CASCADE, PRIMARY KEY(client,account));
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

def flag(key, default=None):
    item=one("SELECT value FROM flags WHERE key=?",key)
    return item["value"] if item else default


def enrolled_mode(d):
    return flag("enrolled:"+d["id"], d["mode"])

WINDOWS_USER=r"(?:(?!azuread\\)[a-z0-9][a-z0-9-]{0,14}(?<!-)\\)?[a-z_][a-z0-9_.-]{0,19}(?<!\.)"
WINDOWS_SID=r"S-1-5-21(?:-(?:0|[1-9][0-9]{0,9})){3}-[1-9][0-9]{0,9}"

def windows_binding(d):
    return flag("windows:"+d["id"]) if d["platform"]=="Windows" else None

def host_offer(ident):
    raw=flag("host:"+ident)
    return json.loads(raw) if raw else None

def host_available(host, ident):
    # Also reserve endpoints already approved but still waiting for installation.
    require(not one("""SELECT 1 FROM devices WHERE id<>? AND status IN ('active','installing')
                    AND (host_key=? OR (address=? AND port=?))""",
                    ident,host["host_key"],host["address"],host["port"]),"主机或端点已登记",409)
    for key,raw in db().execute("SELECT key,value FROM flags WHERE key LIKE 'host:%'"):
        other=json.loads(raw)
        if key!="host:"+ident and other["status"]=="installing":
            require(other["host_key"]!=host["host_key"] and
                    (other["address"],other["port"])!=(host["address"],host["port"]),"主机或端点已获批",409)

def receive_windows(d,b):
    ident=d["id"]
    require(d["status"]=="active" and d["platform"]=="Windows" and not d["imported"]
            and enrolled_mode(d)=="client" and d["mode"]!="off","此设备不能补登记 Windows 主机",403)
    require(set(b)=={"op","host_key","windows_sid","user","port","address"})
    h={k:v for k,v in b.items() if k!="op"}
    address(h["address"],h["port"])
    parse_key(h["host_key"],True)
    require(isinstance(h["user"],str) and re.fullmatch(WINDOWS_USER,h["user"]))
    sid=h["windows_sid"]
    require(isinstance(sid,str) and re.fullmatch(WINDOWS_SID,sid)
            and all(int(v)<=4294967295 for v in sid.split("-")[-4:]))
    ca=ca_key()
    require(h["host_key"]!=ca and not one("SELECT 1 FROM devices WHERE fingerprint=?",fp(h["host_key"])),
            "设备密钥、SSH 主机密钥与签发 CA 必须独立")
    principal="baogate-"+ident
    if d["host_key"]:
        require(windows_binding(d)==sid and d["principal"]==principal and d["ca"]==ca
                and all(d[k]==v for k,v in h.items() if k!="windows_sid"),"已登记的主机信息不匹配",409)
        return jsonify(status="active",trust=dict(ca=ca,user=h["user"],principal=principal))
    require(d["mode"]=="client","请先恢复仅发起模式",409)
    current=host_offer(ident)
    if current:
        require(all(current[k]==v for k,v in h.items()),"申请与待安装的主机不匹配",409)
    host_available(h,ident)
    if b["op"]=="host_installed":
        require(current and current["status"]=="installing" and current["ca"]==ca,"未批准此主机安装",409)
        db().execute("""UPDATE devices SET address=?,port=?,user=?,host_key=?,principal=?,ca=? WHERE id=?""",
                     (h["address"],h["port"],h["user"],h["host_key"],principal,ca,ident))
        db().execute("INSERT INTO flags VALUES(?,?)",("windows:"+ident,sid))
        db().execute("DELETE FROM flags WHERE key=?",("host:"+ident,))
        audit("host_installed",h["user"]+"@"+d["name"])
        return jsonify(status="active")
    if not current:
        db().execute("INSERT INTO flags VALUES(?,?)",("host:"+ident,json.dumps(dict(h,status="pending"))))
        audit("host_request",h["user"]+"@"+d["name"])
    elif current["status"]=="installing":
        require(current["ca"]==ca,"签发 CA 已改变",409)
        return jsonify(status="installing",trust=dict(ca=ca,user=h["user"],principal=principal))
    return jsonify(status="pending")

@app.post("/api/hosts")
def host_approval():
    with db():
        db().execute("BEGIN IMMEDIATE")
        require_admin()
        body=g.body
        require(set(body)=={"revision","target","action"} and body["action"] in ("approve","reject"))
        records,_,revision=directory_snapshot()
        require(body["revision"]==revision,"目录已改变，请重新核对",409)
        ident=body["target"]
        require(isinstance(ident,str) and ident in records,"设备不存在",409)
        d=records[ident]
        h=host_offer(ident)
        require(h and h["status"]=="pending" and d["platform"]=="Windows" and d["status"]=="active"
                and not d["host_key"],"此申请已变更",409)
        if body["action"]=="approve":
            require(d["mode"]=="client","设备已暂停",409)
            host_available(h,ident)
            h.update(status="installing",ca=ca_key())
            require(h["ca"]!=h["host_key"])
            db().execute("UPDATE flags SET value=? WHERE key=?",(json.dumps(h),"host:"+ident))
        else:
            db().execute("DELETE FROM flags WHERE key=?",("host:"+ident,))
        audit("host_"+body["action"],h["user"]+"@"+d["name"])
    return jsonify(ok=True)


def directory_snapshot():
    """Read authorization state in one transaction. Heartbeats must not stale a preview."""
    links=dict(db().execute("SELECT key,value FROM flags WHERE key LIKE 'attach:%' OR key LIKE 'enrolled:%' OR key LIKE 'resume:%'"))
    rows={}
    for item in db().execute("""SELECT * FROM devices WHERE status!='pending' OR created>=?
                               ORDER BY created DESC,name,id""",(now()-86400,)):
        d=dict(item)
        ident=d["id"]
        d["enrolled_mode"]=links.get("enrolled:"+ident,d["mode"])
        d["attach_to"]=links.get("attach:"+ident)
        d["resume_mode"]=links.get("resume:"+ident) if d["mode"]=="off" else None
        d["can_initiate"]=bool(d["fingerprint"])
        d["windows_sid"]=windows_binding(d)
        d["can_receive"]=bool(d["host_key"] and (d["platform"]!="Windows" or d["windows_sid"]))
        offer=host_offer(ident) if d["platform"]=="Windows" else None
        d["host_request"]=None
        if offer:
            d["host_request"]={k:offer[k] for k in ("status","windows_sid","address","port","user")}
            d["host_request"]["host_fingerprint"]=fp(offer["host_key"])
        d["accounts"]=[]
        rows[ident]=d
    grants_by_account={}
    for client,account in db().execute("SELECT client,account FROM account_grants ORDER BY client"):
        grants_by_account.setdefault(account,[]).append(client)
    for account,target,user in db().execute("SELECT id,target,user FROM ssh_accounts ORDER BY user,id"):
        if target in rows:
            rows[target]["accounts"].append(dict(id=account,user=user,clients=grants_by_account.get(account,[])))
    grants=set(tuple(r) for r in db().execute("SELECT client,target FROM grants"))
    stable=[{k:v for k,v in d.items() if k!="last_seen"} for d in rows.values()]
    revision=digest(json.dumps([stable,sorted(grants)],sort_keys=True,separators=(",",":")))
    return rows,grants,revision


@app.get("/api/overview")
def overview():
    with db():
        db().execute("BEGIN")
        require_admin()
        devices,grants,revision=directory_snapshot()
        targets={}
        for source,target in sorted(grants):
            targets.setdefault(source,[]).append(target)
        rows=[]
        public_ca=None
        for ident,d in devices.items():
            fields=("id name platform mode status created last_seen address port fingerprint "
                    "enrolled_mode can_initiate can_receive attach_to resume_mode host_request windows_sid").split()
            host=devices.get(d["attach_to"],d)
            if d["accounts"] and public_ca is None:
                public_ca=ca_key()
            accounts=[dict(a,trust='restrict,pty,cert-authority,principals="baogate-'+a["id"]+'" '+public_ca)
                      for a in d["accounts"]]
            rows.append({**{key:d[key] for key in fields},"imported":bool(d["imported"]),
                         "accounts":accounts,
                         "ssh_user":host["user"] if host["host_key"] else None,
                         "host_fingerprint":fp(host["host_key"]) if host["host_key"] else None,
                         "targets":targets.get(ident,[])})
        events=[dict(e) for e in db().execute("SELECT at,action,name FROM events ORDER BY id DESC LIMIT 100")]
    return jsonify(devices=rows,events=events,revision=revision,
                   issuer_ready=(CONFIG/"ca.pub").is_file() and issuer.ready())


def selected_ids(values, limit=512):
    require(type(values) is list and len(values)<=limit and all(
            type(v) is str and re.fullmatch(r"[0-9a-f]{32}",v) for v in values),"设备选择无效")
    require(len(set(values))==len(values),"不能重复选择同一设备")
    return values


@app.post("/api/accounts")
def accounts():
    """Manage one additional system login on a target. No default grants are copied."""
    with db():
        db().execute("BEGIN IMMEDIATE")
        require_admin()
        body=g.body
        records,_,revision=directory_snapshot()
        require(body.get("revision")==revision,"账号或授权已变更，请刷新后重试",409)
        target=body.get("target")
        require(isinstance(target,str) and target in records,"设备不存在",409)
        d=records[target]
        require(d["status"]=="active" and d["mode"] in TARGET|{"off"} and d["can_receive"],
                "设备未启用接收连接",409)
        require(d["platform"]!="Windows","Windows 接收端仅授权已核验的 Windows 账号",409)
        action=body.get("action")
        fields={"register":{"user"},"access":{"account","clients"},"remove":{"account"}}
        require(type(action) is str and action in fields and
                set(body)=={"action","target","revision"}|fields[action],"账号操作参数不匹配")
        if action=="register":
            require(d["mode"] in TARGET,"请先恢复主机接收连接",409)
            user=body["user"]
            require(isinstance(user,str) and re.fullmatch(LOGIN,user),"系统账号名无效")
            require(len(d["accounts"])<64,"每台设备最多 64 个附加账号",409)
            require(user!=d["user"] and all(a["user"]!=user for a in d["accounts"]),
                    "该系统账号已登记",409)
            require(d["host_key"]!=ca_key(),"主机密钥与 CA 必须分开")
            ident=secrets.token_hex(16)
            require(not one("SELECT id FROM devices WHERE id=? OR principal=?",ident,"baogate-"+ident),
                    "请重新登记",409)
            db().execute("INSERT INTO ssh_accounts VALUES(?,?,?,?)",(ident,target,user,now()))
        else:
            ident=body["account"]
            account=next((a for a in d["accounts"] if a["id"]==ident),None)
            require(account,"账号不属于该设备",409)
            user=account["user"]
            old=set(account["clients"])
            if action=="remove":
                new=set()
                db().execute("DELETE FROM ssh_accounts WHERE id=? AND target=?",(ident,target))
            else:
                new=set(selected_ids(body["clients"]))
                # A paused edge may be kept or explicitly removed, never added.
                require(d["mode"] in TARGET or new<=old,"暂停期间只能移除权限",409)
                require(all(c in records and c!=target and records[c]["status"]=="active"
                            and (records[c]["mode"] in CLIENT or (c in old and records[c]["mode"]=="off"))
                            and records[c]["can_initiate"] for c in new),
                        "发起设备已变更或不支持连接",409)
                db().executemany("DELETE FROM account_grants WHERE client=? AND account=?",
                                 [(c,ident) for c in old-new])
                db().executemany("INSERT INTO account_grants VALUES(?,?)",[(c,ident) for c in new-old])
            for verb,who in (("added",new-old),("removed",old-new)):
                for client in sorted(who):
                    audit(verb,records[client]["name"]+" → "+user+"@"+d["name"])
        audit("account_"+action,user+"@"+d["name"])
    return jsonify(ok=True)


def check_collisions(candidates):
    names,hosts,endpoints=set(),set(),set()
    for d in candidates:
        for name in [d["name"],*json.loads(d["aliases"])]:
            require(name.casefold() not in names,"设备名称或别名冲突",409)
            names.add(name.casefold())
        if d["host_key"]:
            address_port=d["address"],d["port"]
            require(d["host_key"] not in hosts and address_port not in endpoints,
                    "主机身份或地址已登记",409)
            hosts.add(d["host_key"])
            endpoints.add(address_port)


def batch_plan(body,devices,grants):
    """Build a deterministic permission diff without changing any device or grant."""
    action=body.get("action")
    ids=selected_ids(body.get("ids"),100)
    require(ids,"请至少选择一台设备")
    options={"role":{"mode"},"access":{"operation","direction","peers"},
             "approve":{"targets","clients"},"reject":set(),"revoke":set()}
    require(type(action) is str and action in options,"无效操作")
    require(not set(body)-{"action","ids","revision"}-options[action],"操作参数不匹配")
    states={"approve":("pending",),"reject":("pending",),"revoke":("active","installing")}
    for ident in ids:
        require(ident in devices and devices[ident]["status"] in states.get(action,("active",)),
                "设备已变更或状态不适用，请刷新后重试",409)
    selected=set(ids)
    changed=set()
    before=set(grants)
    after=set(before)
    updates={}
    attached={}
    skipped=0
    modes={}
    bindings=[devices[i]["attach_to"] for i in ids if devices[i]["attach_to"]]
    if bindings and action in ("approve","reject"):
        require(len(bindings)==len(ids) and len(set(bindings))==len(ids),
                "补登记须独立成组，每台主机只能选择一份申请",409)
        require(not body.get("targets") and not body.get("clients"),"补登记不更改访问权限",409)

    def peers(key,modes):
        values=selected_ids(body.get(key,[]))
        require(all(v in devices and devices[v]["status"]=="active" and devices[v]["mode"] in modes
                    for v in values),"对端不可用或访问方向不匹配",409)
        return set(values)

    if action in ("reject","revoke"):
        after={pair for pair in before if selected.isdisjoint(pair)}
        for ident in ids:
            updates[ident]={"status":"rejected" if action=="reject" else "revoked"}
    elif action=="role":
        requested=body.get("mode")
        require(type(requested) is str and requested in CLIENT|TARGET|{"off","resume"},"无效角色")
        for ident in ids:
            d=devices[ident]
            role=requested
            if requested=="resume":
                role=d["resume_mode"]
                require(d["mode"]=="off" and role in CLIENT|TARGET,"没有可恢复的连接模式，请选择具体模式",409)
            require(role not in CLIENT or d["can_initiate"],"请先从该设备补登记发起身份",409)
            require(role not in TARGET or d["can_receive"],"设备缺少 SSH 主机密钥和入站信任",409)
            modes[ident]=role
            if role!=d["mode"]:
                updates[ident]={"mode":role}
        # Pause gates issuance without snapshotting or rewriting ACLs. Explicit
        # removals during a pause stay removed, even after a later resume.
        after={(a,b) for a,b in before if (a not in selected or modes[a] in CLIENT|{"off"})
                                      and (b not in selected or modes[b] in TARGET|{"off"})}
    elif action=="access":
        operation=body.get("operation")
        direction=body.get("direction")
        require(operation in ("add","remove","replace") and direction in ("incoming","outgoing")
                and "peers" in body,"缺少授权范围或方向")
        outgoing=direction=="outgoing"
        removable={"off"} if operation=="remove" else set()
        wanted=peers("peers",(TARGET if outgoing else CLIENT)|removable)
        require(wanted or operation=="replace","请选择对端")
        require(all(devices[i]["mode"] in ((CLIENT if outgoing else TARGET)|removable) for i in ids),
                "所选设备的访问方向不匹配",409)
        if operation=="replace":
            # An installation in progress cannot be edited implicitly.
            def preserve(pair):
                source,peer=pair if outgoing else pair[::-1]
                return source not in selected or devices[peer]["status"]!="active" or devices[peer]["mode"]=="off"
            after={pair for pair in before if preserve(pair)}
        for i in ids:
            skipped+=int(i in wanted)
            others=wanted-{i}
            require(not (operation=="replace" and wanted and not others),
                    "替换范围仅包含设备自身，请重新选择",409)
            for peer in others:
                pair=(i,peer) if outgoing else (peer,i)
                if operation=="remove":
                    after.discard(pair)
                else:
                    after.add(pair)
    else:
        targets,clients=peers("targets",TARGET),peers("clients",CLIENT)
        require(not targets or any(devices[i]["mode"] in CLIENT for i in ids),"无设备可发起连接")
        require(not clients or any(devices[i]["mode"] in TARGET for i in ids),"无设备可接收连接")
        candidates=[d for d in devices.values() if d["status"] in ("active","installing")]
        ca=None
        for ident in ids:
            d=devices[ident]
            require(now()-d["created"]<=86400,"申请已过期",409)
            source=ident
            if d["attach_to"]:
                source=d["attach_to"]
                h=devices.get(source)
                require(h and h["imported"] and h["status"]=="active"
                        and h["name"]==d["name"] and not h["fingerprint"] and source not in targets
                        and h["mode"] in ("target","off") and d["mode"]=="client",
                        "补登记与现有主机不匹配，请核对主机与身份",409)
                attached[ident]=source
                updates[source]={"fingerprint":d["fingerprint"]}
                changed.add(ident)
            else:
                candidates.append(d)
                if d["host_key"]:
                    host_available(d,ident)
                    ca=ca or ca_key()
                    require(ca!=d["host_key"],"目标不能使用 CA 作为主机密钥")
                    updates[ident]={"status":"installing","ca":ca}
                else:
                    updates[ident]={"status":"active"}
            if d["mode"] in CLIENT:
                after.update((source,t) for t in targets)
            if d["mode"] in TARGET:
                after.update((c,ident) for c in clients)
        check_collisions(candidates)
    added,removed=sorted(after-before),sorted(before-after)
    account_removed=[]
    if action in ("role","revoke"):
        for host,d in devices.items():
            for a in d["accounts"]:
                for source in a["clients"]:
                    if ((source in selected and modes.get(source) not in CLIENT|{"off"})
                            or (host in selected and modes.get(host) not in TARGET|{"off"})):
                        account_removed.append([source,host,a["user"]])
    require(len(added)+len(removed)+len(account_removed)<=5000,"单次最多变更 5000 条访问关系，请分批操作")
    changed.update(updates)
    for pair in added+removed:
        changed.update(selected.intersection(pair))
    summary=dict(added=added,removed=removed,account_removed=sorted(account_removed),
                 changed=sorted(changed),skipped_self=skipped,modes=modes)
    return summary,updates,attached


def commit_plan(action,devices,plan):
    summary,updates,attached=plan
    for pending,host in attached.items():
        # Keep the original host ID, CA, principal and grants. The device sees its
        # original enrollment ID on the wire so it can resume without rekeying.
        db().execute("DELETE FROM devices WHERE id=? AND status='pending'",(pending,))
        db().execute("DELETE FROM flags WHERE key=?",("attach:"+pending,))
        db().execute("INSERT INTO flags VALUES(?,?)",("wire:"+host,pending))
        db().execute("INSERT OR REPLACE INTO flags VALUES(?,?)",("enrolled:"+host,"client"))
    for ident,fields in updates.items():
        if "mode" in fields:
            db().execute("INSERT OR IGNORE INTO flags VALUES(?,?)",("enrolled:"+ident,devices[ident]["enrolled_mode"]))
            if fields["mode"]=="off":
                db().execute("INSERT OR REPLACE INTO flags VALUES(?,?)",("resume:"+ident,devices[ident]["mode"]))
            else:
                db().execute("DELETE FROM flags WHERE key=?",("resume:"+ident,))
        if fields.get("status")=="revoked":
            db().execute("DELETE FROM flags WHERE key=?",("host:"+ident,))
            db().execute("DELETE FROM flags WHERE key=?",("resume:"+ident,))
        for column,value in fields.items():
            require(column in ("status","mode","ca","fingerprint"))
            db().execute("UPDATE devices SET "+column+"=? WHERE id=?",(value,ident))
    db().executemany("DELETE FROM grants WHERE client=? AND target=?",summary["removed"])
    db().executemany("INSERT INTO grants VALUES(?,?)",summary["added"])
    for source,host,user in summary["account_removed"]:
        db().execute("""DELETE FROM account_grants WHERE client=? AND account IN
                      (SELECT id FROM ssh_accounts WHERE target=? AND user=?)""",(source,host,user))
        audit("removed",devices[source]["name"]+" → "+user+"@"+devices[host]["name"])
    for ident in summary["changed"]:
        d=devices[ident]
        if ident in attached:
            audit("attach",d["name"])
        elif ident not in attached.values():
            text=d["name"]
            if action=="role":
                text+=f" · {d['mode']} → {updates[ident]['mode']}"
            audit(action,text)
    for verb in ("added","removed"):
        for a,b in summary[verb]:
            audit(verb,devices[a]["name"]+" → "+devices[b]["name"])


@app.post("/api/batch")
def batch():
    with db():
        db().execute("BEGIN IMMEDIATE")
        session=require_admin()
        body=g.body.copy()
        preview=body.pop("preview",False)
        confirmation=body.pop("confirmation",None)
        require(type(preview) is bool and not (preview and confirmation is not None))
        devices,grants,revision=directory_snapshot()
        require(body.get("revision")==revision,"设备或授权已更改，请刷新后重新核对",409)
        plan=batch_plan(body,devices,grants)
        proof=digest(json.dumps([body,plan],sort_keys=True,separators=(",",":")))
        if preview:
            token=secrets.token_urlsafe(32)
            db().execute("DELETE FROM flows WHERE expiry<=?",(now(),))
            db().execute("INSERT INTO flows VALUES(?,?,?,?,?)",
                         (digest(token),"batch",session["digest"],proof,now()+300))
            return jsonify(confirmation=token,**plan[0])
        require(type(confirmation) is str and len(confirmation)==43,"请先预览本次操作",409)
        result=db().execute("""DELETE FROM flows WHERE id=? AND purpose='batch' AND binding=?
                             AND challenge=? AND expiry>?""",(digest(confirmation),session["digest"],proof,now()))
        require(result.rowcount==1,"确认已过期或操作已变更，请重新预览",409)
        commit_plan(body["action"],devices,plan)
    return jsonify(ok=True,**plan[0])


@app.post("/api/devices/<ident>/<action>")
def manage(ident,action):
    """Older single-device clients use the same role and grant checks."""
    with db():
        db().execute("BEGIN IMMEDIATE")
        require_admin()
        devices,grants,_=directory_snapshot()
        d=devices.get(ident)
        require(d,"设备已变更或申请已过期",409)
        require(not d["attach_to"] and action in ("access","approve","reject","revoke"),
                "请在新版管理页面操作",409)
        body={"action":action,"ids":[ident]}
        if action=="access":
            previous=g.body.get("previous")
            require(type(previous) is list and all(type(n) is str for n in previous)
                    and sorted(previous)==read_grants(ident),"权限已被修改，请刷新并重新核对",409)
            require("targets" in g.body and not g.body.get("clients"))
            body.update(direction="outgoing",operation="replace",peers=g.body["targets"])
        elif action=="approve":
            body.update(targets=g.body.get("targets",[]),clients=g.body.get("clients",[]))
        plan=batch_plan(body,devices,grants)
        commit_plan(action,devices,plan)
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
    attach=b.get("attach_host_key")
    if platform.casefold()=="windows":
        require(platform=="Windows" and mode=="client" and set(b)=={"op","name","platform","mode"},
                "Windows 请先登记发起身份，再申请接收能力")
        if d and windows_binding(d):
            require(d["name"]==name and d["platform"]==platform and enrolled_mode(d)==mode,
                    "此身份已登记其他设备",409)
            return
    host=None
    if attach is not None:
        require(mode=="client" and platform=="Linux","仅 Linux 设备可补登记")
        parse_key(attach,True)
        require(fp(attach)!=fingerprint,"设备密钥与 SSH 主机密钥必须分开")
        host=one("SELECT * FROM devices WHERE imported=1 AND name=? AND host_key=?",name,attach)
        require(host and host["status"]=="active" and host["fingerprint"] in (None,fingerprint),
                "无法匹配可补登记的主机",409)
    if mode in TARGET or key is not None:
        if mode=="client":
            require(platform=="Linux" and attach is None and "user" in b,"请提供完整的 Linux 主机登记信息")
        login=b.get("user","baogate")
        require(isinstance(login,str) and re.fullmatch(LOGIN,login),"系统账号名无效")
        address(ip,port)
        parse_key(key,True)
        require(fp(key)!=fingerprint,"设备密钥与 SSH 主机密钥必须分开")
    else:
        login=None
        require(ip is None and port is None and key is None and "user" not in b)
    if not d or (d["status"]=="pending" and now()-d["created"]>86400):
        require(one("SELECT count(*) FROM devices WHERE status='pending' AND created>=?",
                    now()-86400)[0]<256,"待审批设备已满",429)
    if d:
        if d["imported"]:
            require(host and host["id"]==d["id"] and enrolled_mode(d)=="client","登记身份不匹配",409)
        else:
            require(not key or login==d["user"],"设备的系统账号与原申请不一致",409)
            require((d["name"],enrolled_mode(d),d["platform"],d["address"],d["port"],d["host_key"])==
                    (name,mode,platform,ip,port,key),"此密钥已绑定其他申请",409)
            require(flag("attach:"+d["id"])==(host["id"] if host else None),"补登记的主机不匹配",409)
        if d["status"]=="pending" and now()-d["created"]>86400:
            db().execute("UPDATE devices SET created=? WHERE id=?",(now(),d["id"]))
        return
    ident=secrets.token_hex(16)
    db().execute("""INSERT INTO devices(id,name,mode,platform,status,fingerprint,address,port,
        host_key,principal,user,created) VALUES(?,?,?,?,'pending',?,?,?,?,?,?,?)""",
        (ident,name,mode,platform,fingerprint,ip,port,key,
         "baogate-"+ident if key else None,login or "baogate",now()))
    if host:
        db().execute("INSERT INTO flags VALUES(?,?)",("attach:"+ident,host["id"]))
    audit("join",name)

def allowed(client):
    by_host={}
    ca=None
    for a in db().execute("""SELECT a.id,a.target,a.user FROM ssh_accounts a
                             JOIN account_grants ag ON ag.account=a.id
                             WHERE ag.client=? ORDER BY a.user,a.id""",(client,)):
        ca=ca or ca_key()
        by_host.setdefault(a["target"],[]).append(dict(id=a["id"],user=a["user"],
                                             principal="baogate-"+a["id"],ca=ca))
    q="""SELECT d.*,g.client AS granted FROM devices d
         LEFT JOIN grants g ON g.target=d.id AND g.client=?
         WHERE d.status='active' AND d.mode IN ('target','both') ORDER BY d.name"""
    result=[]
    for h in db().execute(q,(client,)):
        extra=by_host.get(h["id"],[])
        if not h["granted"] and not extra:
            continue
        row={k:h[k] for k in ("id","name","address","port","host_key","imported")}
        if h["platform"]=="Windows":
            sid=windows_binding(h)
            require(sid and h["granted"] and not extra,"Windows 登录绑定不完整",409)
            row.update(platform="Windows",windows_sid=sid)
        row.update({k:h[k] if h["granted"] else None for k in ("principal","user","ca")})
        row.update(aliases=json.loads(h["aliases"]),accounts=extra)
        result.append(row)
    return result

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
        if op=="host_status":
            require(d["platform"]=="Windows" and d["status"]=="active" and d["mode"]!="off","主机未启用",403)
            h=host_offer(ident)
            return jsonify(status=h["status"] if h else ("active" if windows_binding(d) else "absent"))
        if op in ("host_request","host_installed"):
            return receive_windows(d,b)
        if op=="installed":
            require(d["host_key"] and not d["imported"] and d["status"] in ("installing","active") and d["ca"]==ca_key(),
                    "尚未批准安装",403)
            if d["status"]=="installing":
                db().execute("UPDATE devices SET status='active' WHERE id=?",(ident,))
                audit("activate",d["name"])
                d=one("SELECT * FROM devices WHERE id=?",ident)
        if op in ("join","status","installed"):
            answer={k:d[k] for k in ("name","status","fingerprint")}
            answer.update(id=flag("wire:"+ident,ident),mode=enrolled_mode(d),role=d["mode"])
            if d["status"]=="installing":
                answer["trust"]={k:d[k] for k in ("ca","principal","user")}
            return jsonify(answer)
        require(d["mode"] in CLIENT and d["status"]=="active","客户端尚未批准或已停用",403)
        rows=allowed(ident)
        if op=="list":
            return jsonify(targets=[{k:v for k,v in h.items() if k!="imported"} for h in rows])
        require(op=="sign")
        h=next((h for h in rows if h["id"]==b.get("target")),None)
        require(h,"此设备无权访问该目标",403)
        if "account" in b:
            account=next((a for a in h["accounts"] if a["id"]==b["account"]),None)
            require(account,"此设备无权使用该账号",403)
            h={**h,**account,"imported":False}
        require(h["user"] and h["principal"] and h["ca"],"此设备无权使用默认账号",403)
        key=b.get("public_key")
        parse_key(key,True)
        require(fp(key)!=fingerprint and key not in (h["host_key"],h["ca"]),"需要临时用户公钥")
        # Serialize issuance with revocation, including the final authorization check.
        try:
            # An imported device keeps its directory identity when its local
            # account moves to the dedicated device CA.
            legacy=bool(h["imported"]) and h["principal"]!="baogate-"+h["id"]
            cert=issuer.sign(h["principal"],key,legacy)
            signed=fmt.load_ssh_public_identity(cert.encode())
            ca=signed.signature_key().public_bytes(fmt.Encoding.OpenSSH,fmt.PublicFormat.OpenSSH).decode()
            if not hmac.compare_digest(ca,h["ca"]):
                raise ValueError("Untrusted CA")
        except Exception:
            abort(503,description="签发失败，请检查签发服务与 CA")
        audit("sign",d["name"]+" → "+h["user"]+"@"+h["name"])
        return jsonify(certificate=cert)

init()
