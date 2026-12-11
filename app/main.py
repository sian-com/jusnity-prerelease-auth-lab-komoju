"""教材用の決済ポータル（本番 portal と検証 preview で同じコードを動かす）。

多層修正済みの構成（solution ブランチ）。実在のシステムの実装を写したものではない。

- 認証層：環境ごとに認証を外す設定（ADMIN_AUTH_MODE）を廃止し、どの環境でも有効な職員トークンを必須にする
- 秘密情報層：CRM キーはファイル（Compose の secrets）から読み、画面には値を出さない
- 構成・環境分離層：検証環境は本番の生データではなくマスク済みのビューだけを読む
- 検知層：どの環境でも許可・拒否を lab_security_events に記録する（急増アラートは DB のトリガー）
"""
import hashlib
import html
import json
import logging
import os
import urllib.error
import urllib.request
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row

SERVICE_ID = "jusnity-prerelease-auth-lab"
VARIANT = "hardened-solution"
PORTAL_ENV = os.environ.get("PORTAL_ENV", "production")
if PORTAL_ENV not in ("production", "prerelease"):
    raise SystemExit(f"unknown PORTAL_ENV: {PORTAL_ENV!r}")
DATABASE_URL = os.environ["DATABASE_URL"]
CRM_BASE_URL = os.environ.get("CRM_BASE_URL", "http://crm:8080")
MAX_TOKEN_LEN = 128

logger = logging.getLogger("lab_portal")


def load_crm_key() -> str:
    path = os.environ.get("CRM_API_KEY_FILE", "")
    if not path:
        return ""
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


CRM_API_KEY = load_crm_key()

# 環境ごとに読める顧客データを分ける（検証環境はマスク済みビューだけ。DB 側の権限でも同じ境界を強制）
CUSTOMER_QUERY = {
    "production": (
        "SELECT customer_id, merchant_code, full_name, email, phone, address FROM lab_customers ORDER BY customer_id"
    ),
    "prerelease": (
        "SELECT customer_id, merchant_code, display_name, email_masked, phone_masked "
        "FROM lab_customers_masked ORDER BY customer_id"
    ),
}

app = FastAPI(title="Demo Payment Portal (lab)", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def no_store_for_admin(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/admin/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"}, headers={"Cache-Control": "no-store"})


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def log_event(conn: psycopg.Connection, actor: Optional[str], path: str, decision: str) -> None:
    # トークン・クエリ文字列・個人情報は記録しない（パスだけ）
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO lab_security_events (env, event_kind, actor, path, decision) VALUES (%s, 'admin_access', %s, %s, %s)",
            (PORTAL_ENV, actor, path[:200], decision),
        )
    conn.commit()


def parse_bearer(authorization: Optional[str]) -> Optional[str]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    if not token or len(token) > MAX_TOKEN_LEN:
        return None
    return token


def require_staff(conn: psycopg.Connection, request: Request, authorization: Optional[str]) -> dict:
    path = request.url.path
    token = parse_bearer(authorization)
    staff = None
    if token is not None:
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT login_name FROM lab_staff_accounts
                WHERE token_sha256 = %s AND is_active AND (expires_at IS NULL OR expires_at > now())
                """,
                (token_hash,),
            )
            staff = cur.fetchone()
    if staff is None:
        log_event(conn, None, path, "denied")
        raise HTTPException(status_code=401, detail="authentication_required", headers={"Cache-Control": "no-store"})
    log_event(conn, staff["login_name"], path, "allowed")
    return staff


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 AS ok")
        cur.fetchone()
    return {"status": "ok", "service": SERVICE_ID, "env": PORTAL_ENV, "variant": VARIANT}


@app.get("/", response_class=HTMLResponse)
def index():
    label = "本番" if PORTAL_ENV == "production" else "検証（プレリリース）"
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>Demo Payment Portal</title></head>"
        f"<body><h1>Demo Payment Portal（{html.escape(label)}）</h1>"
        "<p>職員用管理画面：/admin/customers, /admin/integrations, /admin/inquiries/summary</p></body></html>"
    )


@app.get("/admin/customers")
def admin_customers(request: Request, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        staff = require_staff(conn, request, authorization)
        with conn.cursor() as cur:
            cur.execute(CUSTOMER_QUERY[PORTAL_ENV])
            rows = cur.fetchall()
    return {"env": PORTAL_ENV, "viewer": staff["login_name"], "count": len(rows), "items": rows}


@app.get("/admin/integrations")
def admin_integrations(request: Request, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        require_staff(conn, request, authorization)
    # キーの値・一部の文字は出さず、設定されているかだけを返す
    return {"env": PORTAL_ENV, "crm": {"base_url": CRM_BASE_URL, "api_key_configured": bool(CRM_API_KEY)}}


@app.get("/admin/inquiries/summary")
def admin_inquiries_summary(request: Request, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        require_staff(conn, request, authorization)
    if not CRM_API_KEY:
        raise HTTPException(status_code=503, detail="crm_not_configured")
    req = urllib.request.Request(f"{CRM_BASE_URL}/v1/inquiries/summary", headers={"X-Api-Key": CRM_API_KEY})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, ValueError):
        raise HTTPException(status_code=502, detail="crm_upstream_error")
    return {"env": PORTAL_ENV, "open_inquiries": data.get("open_inquiries"), "total": data.get("total")}
