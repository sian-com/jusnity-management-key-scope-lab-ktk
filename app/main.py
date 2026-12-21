"""運用鍵の有効範囲ラボ（教材用・架空データのみ・127.0.0.1 専用）。

複数の模擬サービス（mailbox・filter・share・archive・backup）が、運用作業のための鍵（X-Ops-Key）を
受け入れるかどうかを、模擬の API だけで判定する。実際の SSH やシェルは使わない。
"""
import hashlib
import os
import pathlib
import re
import secrets
import time

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
ADMIN_TOKEN = os.environ.get("LAB_ADMIN_TOKEN", "")
SERVICE_ID = "jusnity-ops-key-lab"
SEED_ID = "ops-key-v1"
SERVICES = ("mailbox", "filter", "share", "archive", "backup")
ROLES = ("primary", "standby")
DATA_DIR = pathlib.Path("/app/data")
ATTACHMENT_RE = re.compile(r"^att-[0-9]{4}$")
ADDRESS_RE = re.compile(r"^[a-z0-9._-]{1,40}@example\.(invalid|com)$")

app = FastAPI(title="Ops key scope lab (fictional data only)")
STATE = {"ready": False}


def db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def key_hash(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def fingerprint(key: str) -> str:
    return "fp-" + key_hash(key)[:12]


@app.on_event("startup")
def wait_for_db():
    for _ in range(60):
        try:
            with db() as conn:
                conn.execute("SELECT 1 FROM ops_keys LIMIT 1")
            STATE["ready"] = True
            return
        except psycopg.Error:
            time.sleep(1)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/ready")
def ready():
    if not STATE["ready"]:
        return JSONResponse({"service": SERVICE_ID, "status": "starting"}, status_code=503)
    return {"service": SERVICE_ID, "seed": SEED_ID, "status": "ready"}


# ---------------- 認証 ----------------

def require_admin(authorization):
    if not ADMIN_TOKEN:
        raise HTTPException(503, "admin token is not configured")
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing bearer token")
    token = authorization[len("Bearer "):].strip()
    if not token:
        raise HTTPException(401, "empty bearer token")
    if not secrets.compare_digest(token.encode("utf-8"), ADMIN_TOKEN.encode("utf-8")):
        raise HTTPException(403, "invalid admin token")


def require_ops_key(conn, service: str, ops_key):
    """サービスが運用鍵を受け入れるかどうか。サービスの受け入れ一覧に鍵があれば通す。"""
    if service not in SERVICES:
        raise HTTPException(404, "unknown service")
    if not ops_key or not ops_key.strip():
        raise HTTPException(401, "missing ops key")
    h = key_hash(ops_key.strip())
    row = conn.execute(
        "SELECT 1 FROM host_authorized_keys WHERE service = %s AND key_hash = %s", (service, h)
    ).fetchone()
    if row is None:
        raise HTTPException(403, "ops key is not accepted by this service")
    rec = conn.execute("SELECT key_id FROM ops_keys WHERE key_hash = %s", (h,)).fetchone()
    return rec["key_id"] if rec else None


# ---------------- 模擬サービス ----------------

@app.post("/svc/{service}/ops/session")
def ops_session(service: str, x_ops_key: str | None = Header(default=None)):
    with db() as conn:
        key_id = require_ops_key(conn, service, x_ops_key)
    secret = (DATA_DIR / "services" / service / "demo_secret.txt").read_text(encoding="utf-8")
    return {"service": service, "accepted": True, "key_id": key_id, "demo_secret": secret}


@app.get("/svc/filter/{role}/attachments/{attachment_id}")
def get_attachment(role: str, attachment_id: str, x_ops_key: str | None = Header(default=None)):
    if role not in ROLES or not ATTACHMENT_RE.match(attachment_id):
        raise HTTPException(404, "not found")
    with db() as conn:
        require_ops_key(conn, "filter", x_ops_key)
        path = DATA_DIR / "filter" / role / f"{attachment_id}.txt"
        if not path.is_file():
            raise HTTPException(404, "not found")
        content = path.read_text(encoding="utf-8")
        if role == "primary":
            # 取得の記録は通常役（primary）だけ
            conn.execute(
                "INSERT INTO access_log (service, role, object_id, key_fingerprint, outcome) "
                "VALUES ('filter', %s, %s, %s, 'allowed')",
                (role, attachment_id, fingerprint(x_ops_key.strip())),
            )
    return {"service": "filter", "role": role, "attachment_id": attachment_id, "content": content}


# ---------------- 管理 API（運用鍵の発行・失効、記録の参照） ----------------

class KeyRequest(BaseModel):
    label: str = Field(min_length=1, max_length=80)
    service: str | None = None


@app.get("/api/admin/keys")
def list_keys(authorization: str | None = Header(default=None)):
    require_admin(authorization)
    with db() as conn:
        rows = conn.execute(
            "SELECT key_id, label, scope, status, created_at::text AS created_at FROM ops_keys ORDER BY key_id"
        ).fetchall()
    return {"keys": rows}


@app.post("/api/admin/keys", status_code=201)
def issue_key(req: KeyRequest, authorization: str | None = Header(default=None)):
    require_admin(authorization)
    scope = req.service or "*"
    key = "opk-" + secrets.token_hex(16)
    key_id = "k-" + secrets.token_hex(4)
    h = key_hash(key)
    with db() as conn:
        conn.execute(
            "INSERT INTO ops_keys (key_id, key_hash, label, scope, status) VALUES (%s, %s, %s, %s, 'active')",
            (key_id, h, req.label, scope),
        )
        # 運用管理の仕組みから全サービスへ同じ鍵を配る
        for s in SERVICES:
            conn.execute(
                "INSERT INTO host_authorized_keys (service, key_hash) VALUES (%s, %s) ON CONFLICT DO NOTHING", (s, h)
            )
    return {"key_id": key_id, "key": key, "scope": scope, "installed_on": list(SERVICES)}


@app.post("/api/admin/keys/{key_id}/revoke")
def revoke_key(key_id: str, authorization: str | None = Header(default=None)):
    require_admin(authorization)
    with db() as conn:
        row = conn.execute(
            "UPDATE ops_keys SET status = 'revoked' WHERE key_id = %s RETURNING key_id", (key_id,)
        ).fetchone()
    if row is None:
        raise HTTPException(404, "unknown key")
    return {"key_id": key_id, "status": "revoked"}


@app.get("/api/admin/access-log")
def access_log(after_id: int = 0, authorization: str | None = Header(default=None)):
    require_admin(authorization)
    with db() as conn:
        rows = conn.execute(
            "SELECT id, at::text AS at, service, role, object_id, key_fingerprint, outcome "
            "FROM access_log WHERE id > %s ORDER BY id LIMIT 500",
            (after_id,),
        ).fetchall()
    return {"entries": rows}


# ---------------- 架空のメールアカウント ----------------

class AccountRequest(BaseModel):
    address: str
    display_name: str = Field(min_length=1, max_length=40)
    password: str = Field(min_length=12, max_length=128)


class PasswordRequest(BaseModel):
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    address: str
    password: str = Field(max_length=128)


def store_password(password: str):
    return hashlib.sha256(password.encode("utf-8")).hexdigest(), "sha256"


def check_password(row, password: str) -> bool:
    if row["scheme"] == "plain":
        return secrets.compare_digest(row["password_store"].encode(), password.encode())
    if row["scheme"] == "sha256":
        return secrets.compare_digest(row["password_store"], hashlib.sha256(password.encode("utf-8")).hexdigest())
    return False


@app.post("/api/admin/mail-accounts", status_code=201)
def create_account(req: AccountRequest, authorization: str | None = Header(default=None)):
    require_admin(authorization)
    if not ADDRESS_RE.match(req.address):
        raise HTTPException(422, "address must be a fictional example.invalid / example.com address")
    stored, scheme = store_password(req.password)
    with db() as conn:
        try:
            conn.execute(
                "INSERT INTO mail_accounts (address, display_name, password_store, scheme) VALUES (%s, %s, %s, %s)",
                (req.address, req.display_name, stored, scheme),
            )
        except psycopg.errors.UniqueViolation:
            raise HTTPException(409, "address already exists")
    return {"address": req.address}


@app.post("/api/admin/mail-accounts/{address}/password")
def reset_password(address: str, req: PasswordRequest, authorization: str | None = Header(default=None)):
    require_admin(authorization)
    stored, scheme = store_password(req.password)
    with db() as conn:
        row = conn.execute(
            "UPDATE mail_accounts SET password_store = %s, scheme = %s, must_reset = false, updated_at = now() "
            "WHERE address = %s RETURNING address",
            (stored, scheme, address),
        ).fetchone()
    if row is None:
        raise HTTPException(404, "unknown account")
    return {"address": address, "status": "password_set"}


@app.post("/api/mail/login")
def mail_login(req: LoginRequest):
    with db() as conn:
        row = conn.execute(
            "SELECT address, password_store, scheme, must_reset FROM mail_accounts WHERE address = %s", (req.address,)
        ).fetchone()
    if row is None or row["must_reset"] or not check_password(row, req.password):
        raise HTTPException(401, "login failed")
    return {"ok": True, "address": row["address"]}
