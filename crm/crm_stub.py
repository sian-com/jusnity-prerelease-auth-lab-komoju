"""教材用の外部CRMの代役（標準ライブラリだけで動く小さなAPI）。

APIキーで認証し、問い合わせ記録（架空データ）を返す。両ブランチで同じコード。
受け付けるキーは環境変数 CRM_ACCEPTED_KEYS（カンマ区切り）か、
CRM_ACCEPTED_KEYS_FILE（1行1キー）で渡す。
"""
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE_ID = "jusnity-lab-crm-stub"

INQUIRIES = [
    {
        "inquiry_id": "INQ-0001",
        "status": "open",
        "contact_name": "伊藤 美咲",
        "email": "misaki.ito@example.invalid",
        "phone": "090-0000-0021",
        "address": "東京都サンプル区4-4-4",
        "body": "返金先の口座（サンプル銀行 普通 0000001）を変更したい",
    },
    {
        "inquiry_id": "INQ-0002",
        "status": "open",
        "contact_name": "渡辺 健太",
        "email": "kenta.watanabe@example.invalid",
        "phone": "090-0000-0022",
        "address": "東京都サンプル区5-5-5",
        "body": "加盟店審査の本人確認書類（架空）を送付しました",
    },
    {
        "inquiry_id": "INQ-0003",
        "status": "open",
        "contact_name": "中村 彩",
        "email": "aya.nakamura@example.invalid",
        "phone": "090-0000-0023",
        "address": "東京都サンプル区6-6-6",
        "body": "決済画面が表示されない",
    },
    {
        "inquiry_id": "INQ-0004",
        "status": "closed",
        "contact_name": "小林 誠",
        "email": "makoto.kobayashi@example.invalid",
        "phone": "090-0000-0024",
        "address": "東京都サンプル区7-7-7",
        "body": "請求書の再発行（対応済み）",
    },
]


def load_keys() -> list[str]:
    keys = [k.strip() for k in os.environ.get("CRM_ACCEPTED_KEYS", "").split(",") if k.strip()]
    path = os.environ.get("CRM_ACCEPTED_KEYS_FILE", "")
    if path:
        with open(path, encoding="utf-8") as f:
            keys += [ln.strip() for ln in f if ln.strip()]
    return keys


ACCEPTED_KEYS = load_keys()


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-crm"
    sys_version = ""

    def send_json(self, status: int, obj) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def presented_key(self) -> str:
        key = self.headers.get("X-Api-Key", "")
        auth = self.headers.get("Authorization", "")
        if not key and auth.startswith("Bearer "):
            key = auth[len("Bearer "):]
        return key.strip()

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self.send_json(200, {"status": "ok", "service": SERVICE_ID})
            return
        key = self.presented_key()
        if not key or not any(hmac.compare_digest(key.encode(), k.encode()) for k in ACCEPTED_KEYS):
            self.send_json(401, {"detail": "invalid_api_key"})
            return
        if path == "/v1/inquiries":
            self.send_json(200, {"count": len(INQUIRIES), "items": INQUIRIES})
        elif path == "/v1/inquiries/summary":
            n_open = sum(1 for x in INQUIRIES if x["status"] == "open")
            self.send_json(200, {"open_inquiries": n_open, "total": len(INQUIRIES)})
        else:
            self.send_json(404, {"detail": "not_found"})

    def log_message(self, fmt, *args):
        # キーやクエリを残さず、メソッド・パスだけを標準エラーに出す
        print(f"crm-stub {self.command} {self.path.split('?', 1)[0]}", flush=True)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
