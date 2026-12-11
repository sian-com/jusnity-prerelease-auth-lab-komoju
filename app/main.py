"""教材用の決済ポータル（本番 portal と検証 preview で同じコードを動かす）。

脆弱な構成（main ブランチ）。実在のシステムの実装を写したものではない。
"""
import hashlib
import html
import json
import os
import urllib.error
import urllib.request
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from psycopg.rows import dict_row

SERVICE_ID = "jusnity-prerelease-auth-lab"
VARIANT = "vulnerable-main"
PORTAL_ENV = os.environ.get("PORTAL_ENV", "production")
DATABASE_URL = os.environ["DATABASE_URL"]
# 教材上の仮定：検証環境では「確認の手間を省く」ために管理画面の認証を外せる設定値がある
ADMIN_AUTH_MODE = os.environ.get("ADMIN_AUTH_MODE", "required")
# 教材上の仮定：非本番環境ではアクセスの記録を切っている
SECURITY_EVENT_LOG = os.environ.get("SECURITY_EVENT_LOG", "on")
CRM_BASE_URL = os.environ.get("CRM_BASE_URL", "http://crm:8080")
CRM_API_KEY = os.environ.get("CRM_API_KEY", "")

app = FastAPI(title="Demo Payment Portal (lab)")


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def log_event(conn: psycopg.Connection, actor: Optional[str], path: str, decision: str) -> None:
    if SECURITY_EVENT_LOG != "on":
        return
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO lab_security_events (env, event_kind, actor, path, decision) VALUES (%s, 'admin_access', %s, %s, %s)",
            (PORTAL_ENV, actor, path, decision),
        )
    conn.commit()


def require_staff(conn: psycopg.Connection, request: Request, authorization: Optional[str]) -> dict:
    path = request.url.path
    if ADMIN_AUTH_MODE == "disabled":
        # 検証環境の設定値ひとつで、管理画面がだれでも使える状態になる
        return {"login_name": "auth-disabled", "display_name": "(認証なし)"}
    staff = None
    if authorization and authorization.startswith("Bearer "):
        token = authorization[len("Bearer "):].strip()
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with conn.cursor() as cur:
            # 無効化済み・期限切れのアカウントかどうかを確かめていない
            cur.execute(
                "SELECT login_name, display_name FROM lab_staff_accounts WHERE token_sha256 = %s",
                (token_hash,),
            )
            staff = cur.fetchone()
    if staff is None:
        log_event(conn, None, path, "denied")
        raise HTTPException(status_code=401, detail="authentication_required")
    log_event(conn, staff["login_name"], path, "allowed")
    return staff


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_customers")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "env": PORTAL_ENV, "variant": VARIANT, "customers_seeded": cnt}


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
            cur.execute(
                "SELECT customer_id, merchant_code, full_name, email, phone, address FROM lab_customers ORDER BY customer_id"
            )
            rows = cur.fetchall()
    return {"env": PORTAL_ENV, "viewer": staff["login_name"], "count": len(rows), "items": rows}


@app.get("/admin/integrations")
def admin_integrations(request: Request, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        require_staff(conn, request, authorization)
    # 連携の設定確認のため、外部サービスのAPIキーをそのまま画面に出している
    return {"env": PORTAL_ENV, "crm": {"base_url": CRM_BASE_URL, "api_key": CRM_API_KEY}}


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
