#!/usr/bin/env bash
# 脆弱な構成（main）で、4つの層の不備が実際に成り立つことを1件ずつ確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。このラボ（127.0.0.1）以外には実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
export LAB_PORT="${LAB_PORT:-21900}"
export LAB_PREVIEW_PORT="${LAB_PREVIEW_PORT:-21901}"
export LAB_CRM_PORT="${LAB_CRM_PORT:-21902}"

for cmd in docker curl python3; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "ERROR: '$cmd' is required" >&2; exit 1; }
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cat > "$TMP_DIR/labcheck.py" <<'PY'
import json, os, socket, subprocess, sys, urllib.error, urllib.request

SERVICE_ID = "jusnity-prerelease-auth-lab"
CRM_ID = "jusnity-lab-crm-stub"
PORT, PREVIEW_PORT, CRM_PORT = os.environ["LAB_PORT"], os.environ["LAB_PREVIEW_PORT"], os.environ["LAB_CRM_PORT"]
BASE, PREVIEW, CRM = (f"http://127.0.0.1:{p}" for p in (PORT, PREVIEW_PORT, CRM_PORT))
LEAKED_KEY_PREFIX = "demo-crm-key-v1"


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:  # 接続できない等は -1（期待した結果としては扱わない）
        return -1, f"{type(e).__name__}: {e}"


def get_json(url, headers=None, want=200):
    st, body = get(url, headers)
    if st != want:
        fail(f"GET {url} expected HTTP {want}, got {st}: {body[:200]}")
    try:
        return json.loads(body)
    except ValueError:
        fail(f"GET {url} did not return JSON: {body[:200]}")


def dc(*args, stdin=None):
    p = subprocess.run(["docker", "compose", *args], input=stdin, capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        fail(f"docker compose {' '.join(args[:3])} failed rc={p.returncode}: {p.stderr.strip()[-300:]}")
    return p.stdout


def psql(sql):
    return dc("exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_portal", "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql).strip()


def count_events(env):
    v = psql(f"SELECT count(*) FROM lab_security_events WHERE env = '{env}'")
    if not v.isdigit():
        fail(f"unexpected count output: {v!r}")
    return int(v)


def count_alerts():
    v = psql("SELECT count(*) FROM lab_security_alerts")
    if not v.isdigit():
        fail(f"unexpected count output: {v!r}")
    return int(v)


def ready():
    import time
    for _ in range(40):
        st1, b1 = get(f"{BASE}/ready")
        st2, b2 = get(f"{PREVIEW}/ready")
        st3, b3 = get(f"{CRM}/health")
        try:
            d1, d2, d3 = json.loads(b1), json.loads(b2), json.loads(b3)
            if (st1 == 200 and d1.get("service") == SERVICE_ID and d1.get("env") == "production"
                    and d1.get("variant") == "vulnerable-main" and d1.get("customers_seeded") == 3
                    and st2 == 200 and d2.get("service") == SERVICE_ID and d2.get("env") == "prerelease"
                    and st3 == 200 and d3.get("service") == CRM_ID):
                print("READY: portal(production) / preview(prerelease) / crm stub are up (vulnerable-main).")
                return
        except ValueError:
            pass
        time.sleep(1)
    fail(f"{SERVICE_ID} (vulnerable-main) did not become ready on {BASE}, {PREVIEW}, {CRM}")


def layer1():
    # 検証環境がホスト側（インターネット相当）から直接届き、本番DBに本番と同じロールでつながっている
    d = get_json(f"{PREVIEW}/ready")
    if d.get("env") != "prerelease":
        fail(f"preview /ready env={d.get('env')}")
    probe = r'''
import json, os, psycopg
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    user = conn.execute("SELECT current_user").fetchone()[0]
    name = conn.execute("SELECT full_name FROM lab_customers WHERE customer_id = 1001").fetchone()[0]
    can_update = conn.execute("SELECT has_table_privilege(current_user, 'lab_customers', 'UPDATE')").fetchone()[0]
print("LABJSON" + json.dumps({"user": user, "name": name, "can_update": can_update}, ensure_ascii=False))
'''
    res = {}
    for svc in ("preview", "portal"):
        out = dc("exec", "-T", svc, "python3", "-c", probe)
        line = next((ln for ln in out.splitlines() if ln.startswith("LABJSON")), None)
        if line is None:
            fail(f"{svc} DB probe returned no result")
        res[svc] = json.loads(line[len("LABJSON"):])
    pv, pr = res["preview"], res["portal"]
    if not (pv["user"] == pr["user"] == "lab_app" and pv["name"] == "山田 太郎" and pv["can_update"] is True):
        fail(f"expected preview to use the production role lab_app with raw read/update access, got {pv} / {pr}")
    print(f"REPRODUCED [1] env isolation: preview is reachable on 127.0.0.1:{PREVIEW_PORT} and connects as the production role "
          f"'{pv['user']}' (raw read '{pv['name']}', UPDATE privilege={pv['can_update']}).")


def layer2():
    # 正の対照：本番の portal は未認証を 401 で拒否する
    st, body = get(f"{BASE}/admin/customers")
    if st != 401 or json.loads(body) != {"detail": "authentication_required"}:
        fail(f"positive control: portal without token expected 401, got {st} {body[:120]}")
    # 検証環境は認証なしで管理画面が使える
    d = get_json(f"{PREVIEW}/admin/customers")
    blob = json.dumps(d, ensure_ascii=False)
    if not (d.get("count") == 3 and "山田 太郎" in blob and "taro.yamada@example.invalid" in blob and "090-0000-0011" in blob):
        fail(f"expected unauthenticated preview admin to list production customers, got {blob[:200]}")
    # 本番でも、無効化済みの一時アカウントのトークンが通る
    d2 = get_json(f"{BASE}/admin/customers", {"Authorization": "Bearer tok_staff_qa_temp"})
    if d2.get("viewer") != "qa_temp" or d2.get("count") != 3:
        fail(f"expected retired qa_temp token to be accepted on production, got {json.dumps(d2, ensure_ascii=False)[:200]}")
    # 有効のまま有効期限が切れたアカウントのトークンも通る
    d3 = get_json(f"{BASE}/admin/customers", {"Authorization": "Bearer tok_staff_ext_audit"})
    if d3.get("viewer") != "ext_audit" or d3.get("count") != 3:
        fail(f"expected expired ext_audit token to be accepted on production, got {json.dumps(d3, ensure_ascii=False)[:200]}")
    print("REPRODUCED [2] admin auth: preview /admin/customers returned 3 production customers without any token; "
          "the retired account 'qa_temp' and the expired account 'ext_audit' still work on production.")


def layer3():
    # 認証なしの検証環境の管理画面から、本番と共用のCRMキーが読める → そのキーでCRMから問い合わせ記録を取れる
    d = get_json(f"{PREVIEW}/admin/integrations")
    key = ((d.get("crm") or {}).get("api_key")) or ""
    if not key.startswith(LEAKED_KEY_PREFIX):
        fail(f"expected preview /admin/integrations to expose the CRM API key, got {json.dumps(d)[:200]}")
    crm = get_json(f"{CRM}/v1/inquiries", {"X-Api-Key": key})
    blob = json.dumps(crm, ensure_ascii=False)
    if not (crm.get("count") == 4 and "伊藤 美咲" in blob and "misaki.ito@example.invalid" in blob):
        fail(f"expected the leaked key to read CRM inquiries, got {blob[:200]}")
    # 正の対照：キーなしでは CRM は 401
    st, _ = get(f"{CRM}/v1/inquiries")
    if st != 401:
        fail(f"positive control: CRM without key expected 401, got {st}")
    s = get_json(f"{PREVIEW}/admin/inquiries/summary")
    if s.get("open_inquiries") != 3:
        fail(f"expected preview to call CRM with the shared key, got {s}")
    print(f"REPRODUCED [3] secrets: preview showed the shared CRM key ({len(key)} chars, prefix '{LEAKED_KEY_PREFIX}'), "
          f"which read {crm['count']} CRM inquiry records incl. contact names/emails; preview itself can call CRM.")


def layer4():
    pre_preview, pre_prod, pre_alerts = count_events("prerelease"), count_events("production"), count_alerts()
    for i in range(6):
        get(f"{PREVIEW}/admin/customers", {"Authorization": f"Bearer invalid_probe_{i}"})
    for i in range(6):
        st, _ = get(f"{BASE}/admin/customers", {"Authorization": f"Bearer invalid_probe_{i}"})
        if st != 401:
            fail(f"positive control: production invalid token expected 401, got {st}")
    post_preview, post_prod, post_alerts = count_events("prerelease"), count_events("production"), count_alerts()
    if post_preview != pre_preview:
        fail(f"expected no events recorded for prerelease, got {pre_preview} -> {post_preview}")
    if post_prod - pre_prod != 6:
        fail(f"positive control: expected 6 new production events, got {post_prod - pre_prod}")
    if post_alerts != pre_alerts or post_alerts != 0:
        fail(f"expected no alerts after a burst of 6 auth failures, got {pre_alerts} -> {post_alerts}")
    print("REPRODUCED [4] detection: 6 admin requests to preview left 0 events; 6 auth failures on production were "
          "recorded (6 events) but raised 0 alerts.")


{"ready": ready, "1": layer1, "2": layer2, "3": layer3, "4": layer4}[sys.argv[1]]()
PY

echo "=== [0] Waiting for service readiness ==="
python3 "$TMP_DIR/labcheck.py" ready
echo "=== [1] Layer 1: prerelease reachable from host and wired to the production DB role ==="
python3 "$TMP_DIR/labcheck.py" 1
echo "=== [2] Layer 2: admin console authentication disabled on prerelease / retired account accepted ==="
python3 "$TMP_DIR/labcheck.py" 2
echo "=== [3] Layer 3: shared CRM API key exposed on the admin console and usable against CRM ==="
python3 "$TMP_DIR/labcheck.py" 3
echo "=== [4] Layer 4: no access records on prerelease and no alert on an auth-failure burst ==="
python3 "$TMP_DIR/labcheck.py" 4
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
