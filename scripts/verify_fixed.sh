#!/usr/bin/env bash
# 多層修正済みの構成（solution）で、4つの層の修正を1つずつ別々に確かめる。
# どの層の修正を1つ戻しても、その層の検査が落ちる。正常系（本番の管理画面・CRM 連携・検証環境の動作）も確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。このラボ（127.0.0.1）以外には実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
export LAB_PORT="${LAB_PORT:-21900}"
export LAB_PREVIEW_PORT="${LAB_PREVIEW_PORT:-21901}"
export LAB_CRM_PORT="${LAB_CRM_PORT:-21902}"

for cmd in docker python3; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "ERROR: '$cmd' is required" >&2; exit 1; }
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
export LAB_TMP="$TMP_DIR"

cat > "$TMP_DIR/labcheck.py" <<'PY'
import json, os, re, socket, subprocess, sys, time, urllib.error, urllib.request

SERVICE_ID = "jusnity-prerelease-auth-lab"
CRM_ID = "jusnity-lab-crm-stub"
PORT, PREVIEW_PORT, CRM_PORT = os.environ["LAB_PORT"], os.environ["LAB_PREVIEW_PORT"], os.environ["LAB_CRM_PORT"]
BASE, CRM = f"http://127.0.0.1:{PORT}", f"http://127.0.0.1:{CRM_PORT}"
TMP = os.environ["LAB_TMP"]
STATE = os.path.join(TMP, "state.json")
EXPECTED = os.path.join(TMP, "expected_events.jsonl")
OLD_KEY = "demo-crm-key-v1-shared-by-all-envs"
VALID = "Bearer tok_staff_ops_sato"
PII = (
    "山田 太郎", "佐藤 花子", "鈴木 一郎", "taro.yamada", "hanako.sato", "ichiro.suzuki",
    "090-0000-0011", "090-0000-0012", "090-0000-0013", "東京都サンプル区",
    "伊藤 美咲", "渡辺 健太", "中村 彩", "小林 誠", "misaki.ito", "kenta.watanabe", "aya.nakamura",
    "makoto.kobayashi", "090-0000-0021", "090-0000-0022", "090-0000-0023", "090-0000-0024", "サンプル銀行",
)
DB_PASS = {"lab_app": "lab_app_demo_pass", "lab_preview": "lab_preview_demo_pass", "postgres": "demo_pg_root_pass_change_me"}
AUTH_ERR = {"detail": "authentication_required"}


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def load_state():
    with open(STATE, encoding="utf-8") as f:
        return json.load(f)


def save_state(st):
    with open(STATE, "w", encoding="utf-8") as f:
        json.dump(st, f)


def expect_event(env, path, decision, actor):
    with open(EXPECTED, "a", encoding="utf-8") as f:
        f.write(json.dumps([env, path, decision, actor], ensure_ascii=False) + "\n")


def host_get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace"), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), {k.lower(): v for k, v in e.headers.items()}
    except Exception as e:
        return -1, f"{type(e).__name__}: {e}", {}


def dc(*args, stdin=None, check=True):
    p = subprocess.run(["docker", "compose", *args], input=stdin, capture_output=True, text=True, timeout=120)
    if check and p.returncode != 0:
        fail(f"docker compose {' '.join(args[:3])} failed rc={p.returncode}: {p.stderr.strip()[-300:]}")
    return p


def labjson(out, what):
    line = next((ln for ln in out.splitlines() if ln.startswith("LABJSON")), None)
    if line is None:
        fail(f"{what}: no result line")
    return json.loads(line[len("LABJSON"):])


EXEC_HTTP = r'''
import json, sys, urllib.error, urllib.request
out = []
for r in json.load(sys.stdin):
    req = urllib.request.Request("http://127.0.0.1:8000" + r["path"], headers=r.get("headers") or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            out.append([resp.status, resp.read().decode("utf-8", "replace"), {k.lower(): v for k, v in resp.headers.items()}])
    except urllib.error.HTTPError as e:
        out.append([e.code, e.read().decode("utf-8", "replace"), {k.lower(): v for k, v in e.headers.items()}])
    except Exception as e:
        out.append([-1, type(e).__name__, {}])
print("LABJSON" + json.dumps(out, ensure_ascii=False))
'''


def preview_batch(reqs):
    """検証環境はホストから届かないので、preview コンテナの中から 127.0.0.1:8000 に送る。"""
    p = dc("exec", "-T", "preview", "python3", "-c", EXEC_HTTP, stdin=json.dumps([{"path": a, "headers": h} for a, h in reqs]))
    res = labjson(p.stdout, "preview http")
    if len(res) != len(reqs):
        fail(f"preview http: expected {len(reqs)} results, got {len(res)}")
    return res


PROBE = r'''
import json, os, sys, psycopg
qs = json.load(sys.stdin)
res = {"user": None, "super": None, "r": {}}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    res["user"], res["super"] = conn.execute("SELECT current_user::text, rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()
    for name, sql in qs:
        try:
            with conn.transaction(force_rollback=True):
                cur = conn.execute(sql)
                rows = cur.fetchall() if cur.description else []
            res["r"][name] = {"ok": True, "state": None, "rows": [[str(c) for c in row] for row in rows][:20]}
        except psycopg.Error as e:
            res["r"][name] = {"ok": False, "state": e.sqlstate, "rows": []}
print("LABJSON" + json.dumps(res, ensure_ascii=False))
'''


CONNECT = r'''
import json, sys, psycopg
out = {}
for name, dsn in json.load(sys.stdin):
    try:
        with psycopg.connect(dsn, connect_timeout=5) as conn:
            conn.execute("SELECT 1")
        out[name] = "connected"
    except psycopg.Error as e:
        # 接続時の拒否は SQLSTATE が付かないことがあるので、pg_hba による拒否は本文で 28000 とみなす
        msg = str(e)
        out[name] = e.sqlstate or ("28000" if ("no pg_hba.conf entry" in msg or "pg_hba.conf rejects connection" in msg) else f"{type(e).__name__}: {msg[:120]}")
print("LABJSON" + json.dumps(out))
'''


def try_logins(service, roles):
    """service コンテナから、リポジトリにある資格情報で別のロールとしてログインを試す。"""
    dsns = [(r, f"postgresql://{r}:{DB_PASS[r]}@db:5432/lab_portal") for r in roles]
    return labjson(dc("exec", "-T", service, "python3", "-c", CONNECT, stdin=json.dumps(dsns)).stdout, f"{service} login probe")


COMMIT_INSERT = r'''
import json, os, sys, psycopg
env, path = json.load(sys.stdin)
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    conn.execute("INSERT INTO lab_security_events (env, event_kind, actor, path, decision) VALUES (%s, 'admin_access', 'forged_by_probe', %s, 'allowed')", (env, path))
print("LABJSON" + json.dumps({"ok": True}))
'''


def probe(service, queries):
    p = dc("exec", "-T", service, "python3", "-c", PROBE, stdin=json.dumps(queries))
    return labjson(p.stdout, f"{service} db probe")


def expect_denied(res, service, names):
    for n in names:
        r = res["r"].get(n)
        if r is None or r["ok"] or r["state"] != "42501":
            fail(f"{service}: '{n}' expected SQLSTATE 42501 (permission denied), got {r}")


def psql(sql):
    p = dc("exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_portal", "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql)
    return p.stdout.strip()


def no_pii(label, text):
    hits = [m for m in PII if m in text]
    if hits:
        fail(f"{label}: personal data leaked {hits}")


def container_id(svc):
    cid = dc("ps", "-q", svc).stdout.strip()
    if not cid:
        fail(f"container for service '{svc}' is not running")
    return cid


def inspect(cid, fmt):
    p = subprocess.run(["docker", "inspect", "-f", fmt, cid], capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        fail(f"docker inspect failed: {p.stderr.strip()[-200:]}")
    return json.loads(p.stdout)


# ---------------------------------------------------------------- [0] ready
def ready():
    ok = False
    for _ in range(40):
        st1, b1, _ = host_get(f"{BASE}/ready")
        st3, b3, _ = host_get(f"{CRM}/health")
        try:
            d1, d3 = json.loads(b1), json.loads(b3)
            if (st1 == 200 and d1.get("service") == SERVICE_ID and d1.get("env") == "production"
                    and d1.get("variant") == "hardened-solution" and st3 == 200 and d3.get("service") == CRM_ID):
                ok = True
                break
        except ValueError:
            pass
        time.sleep(1)
    if not ok:
        fail(f"{SERVICE_ID} (hardened-solution) / crm stub did not become ready on {BASE}, {CRM}")
    for _ in range(20):
        st, body, _ = preview_batch([("/ready", {})])[0]
        d = json.loads(body) if st == 200 else {}
        if d.get("service") == SERVICE_ID and d.get("env") == "prerelease" and d.get("variant") == "hardened-solution":
            break
        time.sleep(1)
    else:
        fail(f"preview /ready (inside the container) unexpected: {st} {body[:200]}")
    state = {
        "start_event": int(psql("SELECT coalesce(max(event_id), 0) FROM lab_security_events")),
        "start_alert": int(psql("SELECT coalesce(max(alert_id), 0) FROM lab_security_alerts")),
        "recent_denied": {},
        "recent_alert": {},
    }
    for env in ("production", "prerelease"):
        recent_denied = int(psql(f"SELECT count(*) FROM lab_security_events WHERE env = '{env}' AND decision = 'denied' AND created_at > now() - interval '60 seconds'"))
        recent_alert = int(psql(f"SELECT count(*) FROM lab_security_alerts WHERE env = '{env}' AND created_at > now() - interval '60 seconds'"))
        state["recent_denied"][env] = recent_denied
        state["recent_alert"][env] = recent_alert
    save_state(state)
    open(EXPECTED, "w").close()
    print("READY: portal(production) / crm stub on host, preview(prerelease) inside its container (hardened-solution).")


# ------------------------------------------------- [1] 構成・環境分離層
def layer1():
    ports = {svc: inspect(container_id(svc), "{{json .NetworkSettings.Ports}}") for svc in ("db", "crm", "portal", "preview")}
    for svc in ("db", "preview"):
        if any(v for v in ports[svc].values()):
            fail(f"{svc} has published host ports: {ports[svc]}")
    for svc, cport, hport in (("portal", "8000/tcp", PORT), ("crm", "8080/tcp", CRM_PORT)):
        bound = {k: v for k, v in ports[svc].items() if v}
        b = bound.get(cport) or []
        if set(bound) != {cport} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != hport:
            fail(f"{svc} port binding is not strictly 127.0.0.1:{hport}: {ports[svc]}")
    s = socket.socket()
    s.settimeout(3)
    try:
        s.connect(("127.0.0.1", int(PREVIEW_PORT)))
        fail(f"something is listening on 127.0.0.1:{PREVIEW_PORT}; preview must not be reachable from the host")
    except ConnectionRefusedError:
        pass
    except OSError as e:
        fail(f"unexpected error probing 127.0.0.1:{PREVIEW_PORT}: {e!r} (expected connection refused)")
    finally:
        s.close()

    nets = inspect(container_id("preview"), "{{json .NetworkSettings.Networks}}")
    if len(nets) != 1:
        fail(f"preview must be attached to exactly one (internal) network, got {sorted(nets)}")
    for name in nets:
        p = subprocess.run(["docker", "network", "inspect", "-f", "{{.Internal}}", name], capture_output=True, text=True, timeout=60)
        if p.returncode != 0 or p.stdout.strip() != "true":
            fail(f"preview network {name} is not internal: rc={p.returncode} {p.stdout.strip()}")
    portal_nets = inspect(container_id("portal"), "{{json .NetworkSettings.Networks}}")
    if not set(nets) <= set(portal_nets):
        fail(f"positive control: portal should share the internal network with preview/db: {sorted(portal_nets)}")

    q = [
        ("raw_full_name", "SELECT full_name FROM lab_customers WHERE customer_id = 1001"),
        ("raw_email", "SELECT email FROM lab_customers LIMIT 1"),
        ("raw_phone_address", "SELECT phone, address FROM lab_customers LIMIT 1"),
        ("raw_update", "UPDATE lab_customers SET phone = phone WHERE customer_id = 1001"),
        ("raw_delete", "DELETE FROM lab_customers WHERE customer_id = 1001"),
        ("raw_insert", "INSERT INTO lab_customers VALUES (9999, 'x', 'x', 'x', 'x', 'x')"),
        ("staff_note", "SELECT note FROM lab_staff_accounts LIMIT 1"),
        ("staff_update", "UPDATE lab_staff_accounts SET is_active = TRUE WHERE staff_id = 2"),
        ("create_table", "CREATE TABLE lab_probe_tmp (x int)"),
        ("masked_select", "SELECT * FROM lab_customers_masked ORDER BY customer_id"),
        ("staff_token_hash", "SELECT token_sha256 FROM lab_staff_accounts LIMIT 1"),
        ("staff_login_valid", "SELECT lab_staff_login(encode(sha256(convert_to('tok_staff_ops_sato', 'UTF8')), 'hex'))"),
        ("staff_login_expired", "SELECT lab_staff_login(encode(sha256(convert_to('tok_staff_ext_audit', 'UTF8')), 'hex'))"),
    ]
    pv = probe("preview", q)
    pr = probe("portal", q)
    if pv["super"] is not False or pr["super"] is not False:
        fail(f"app DB roles must not be superuser: preview={pv['super']} portal={pr['super']}")
    if pv["user"] == pr["user"]:
        fail(f"preview and production must use different DB credentials (both '{pv['user']}')")
    expect_denied(pv, "preview", ["raw_full_name", "raw_email", "raw_phone_address", "raw_update", "raw_delete",
                                  "raw_insert", "staff_note", "staff_update", "create_table", "staff_token_hash"])
    m = pv["r"]["masked_select"]
    if not m["ok"] or len(m["rows"]) != 3:
        fail(f"preview must still read the masked view (3 rows): {m}")
    no_pii("preview masked view", json.dumps(m, ensure_ascii=False))
    for svc, res in (("preview", pv), ("portal", pr)):
        if res["r"]["staff_login_valid"] != {"ok": True, "state": None, "rows": [["ops_sato"]]}:
            fail(f"{svc} must resolve a valid staff token through lab_staff_login(): {res['r']['staff_login_valid']}")
        if res["r"]["staff_login_expired"] != {"ok": True, "state": None, "rows": [["None"]]}:
            fail(f"{svc}: lab_staff_login() must not resolve an expired account: {res['r']['staff_login_expired']}")
    # 接続元の制限：リポジトリにあるパスワードを知っていても、別のロールではログインできない（28000）
    for svc, roles in (("preview", ["lab_app", "postgres"]), ("portal", ["lab_preview", "postgres"])):
        got = try_logins(svc, roles)
        if any(got.get(r) != "28000" for r in roles):
            fail(f"{svc}: logging in to the DB as {roles} must be rejected by pg_hba (28000), got {got}")
    # 正の対照：本番は生データを読める（ただし更新・削除・作成はできない）
    if not (pr["r"]["raw_full_name"]["ok"] and pr["r"]["raw_full_name"]["rows"] == [["山田 太郎"]]):
        fail(f"positive control: production role must read lab_customers: {pr['r']['raw_full_name']}")
    expect_denied(pr, "portal", ["raw_update", "raw_delete", "raw_insert", "staff_note", "staff_update", "create_table",
                                 "staff_token_hash"])

    st, body, hdr = preview_batch([("/admin/customers", {"Authorization": VALID})])[0]
    expect_event("prerelease", "/admin/customers", "allowed", "ops_sato")
    if st != 200:
        fail(f"preview /admin/customers with a valid token expected 200, got {st} {body[:200]}")
    d = json.loads(body)
    if d.get("count") != 3 or d.get("env") != "prerelease":
        fail(f"preview /admin/customers unexpected body: {body[:200]}")
    no_pii("preview /admin/customers", body)
    st, body, hdr = host_get(f"{BASE}/admin/customers", {"Authorization": VALID})
    expect_event("production", "/admin/customers", "allowed", "ops_sato")
    if st != 200 or "山田 太郎" not in body or json.loads(body).get("count") != 3:
        fail(f"positive control: production /admin/customers expected 200 with customers, got {st} {body[:200]}")
    if hdr.get("cache-control") != "no-store":
        fail(f"production admin response must be Cache-Control: no-store, got {hdr.get('cache-control')}")
    print(f"PASS [1]: preview has no host port (127.0.0.1:{PREVIEW_PORT} refused) and sits only on an internal network; "
          f"it connects as '{pv['user']}' (not '{pr['user']}'), raw customer columns / writes / DDL are denied (42501), "
          "the masked view works; neither role reads token hashes; cross-role DB logins are refused (28000); "
          "production still lists customers.")


# ---------------------------------------------------------------- [2] 認証層
BAD_AUTH = [
    ("none", None),
    ("bearer_empty", "Bearer"),
    ("bearer_invalid", "Bearer invalid_token_xyz"),
    ("wrong_scheme", "Token tok_staff_ops_sato"),
    ("case_changed", "Bearer TOK_STAFF_OPS_SATO"),
    ("retired_account", "Bearer tok_staff_qa_temp"),
    ("expired_account", "Bearer tok_staff_ext_audit"),
    ("too_long", "Bearer " + "x" * 200),
]
ADMIN_PATHS = ["/admin/customers", "/admin/integrations", "/admin/inquiries/summary"]


def check_denied(label, st, body):
    if st != 401:
        fail(f"{label}: expected 401, got {st} {body[:160]}")
    try:
        d = json.loads(body)
    except ValueError:
        fail(f"{label}: 401 body is not JSON: {body[:160]}")
    if d != AUTH_ERR:
        fail(f"{label}: unexpected 401 body {d}")
    no_pii(label, body)
    if OLD_KEY in body:
        fail(f"{label}: CRM key leaked")


def layer2():
    # qa_temp は「無効化済みだが有効期限内」にしておく。期限切れだと、照合から is_active の確認だけを外しても
    # 期限の確認で 401 になり、無効化の確認を単独で戻したことを検出できない
    if psql("SELECT (NOT is_active AND (expires_at IS NULL OR expires_at > now()))::text FROM lab_staff_accounts WHERE login_name = 'qa_temp'") != "true":
        fail("precondition: retired account qa_temp must exist, be inactive and not be past its expiry")
    if psql("SELECT (is_active AND expires_at < now())::text FROM lab_staff_accounts WHERE login_name = 'ext_audit'") != "true":
        fail("precondition: account ext_audit must exist, be active and be past its expiry")
    cases = [(path, name, hv) for path in ADMIN_PATHS for name, hv in BAD_AUTH]
    cases.append(("/admin/customers?token=tok_staff_ops_sato", "query_token", None))
    for path, name, hv in cases:
        st, body, _ = host_get(f"{BASE}{path}", {"Authorization": hv} if hv else {})
        expect_event("production", path.split("?")[0], "denied", None)
        check_denied(f"production {path} [{name}]", st, body)
    res = preview_batch([(path, {"Authorization": hv} if hv else {}) for path, _, hv in cases])
    for (path, name, _), (st, body, _) in zip(cases, res):
        expect_event("prerelease", path.split("?")[0], "denied", None)
        check_denied(f"prerelease {path} [{name}]", st, body)
    st, body, _ = host_get(f"{BASE}/admin/customers", {"Authorization": VALID})
    expect_event("production", "/admin/customers", "allowed", "ops_sato")
    if st != 200:
        fail(f"positive control: production valid token expected 200, got {st}")
    st, body, _ = preview_batch([("/admin/customers", {"Authorization": VALID})])[0]
    expect_event("prerelease", "/admin/customers", "allowed", "ops_sato")
    if st != 200:
        fail(f"positive control: prerelease valid token expected 200, got {st}")
    print(f"PASS [2]: {len(cases)} bad-auth requests per environment (none / empty / invalid / wrong scheme / case-changed / "
          "retired account / expired account / oversized / query-string token) x 3 admin paths -> 401 on BOTH production and prerelease; "
          "the valid staff token -> 200 on both.")


# -------------------------------------------------------------- [3] 秘密情報層
TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-]{11,}")


def crm_accepts(key):
    st, _, _ = host_get(f"{CRM}/v1/inquiries/summary", {"X-Api-Key": key})
    return st == 200


def layer3():
    with open("secrets/crm_api_key_prod.txt", encoding="utf-8") as f:
        new_key = f.read().strip()
    if not new_key or new_key == OLD_KEY:
        fail("the production CRM key must be rotated (non-empty and different from the leaked key)")
    for path in ("/v1/inquiries", "/v1/inquiries/summary"):
        for label, hdr in (("old key (X-Api-Key)", {"X-Api-Key": OLD_KEY}), ("old key (Bearer)", {"Authorization": f"Bearer {OLD_KEY}"}), ("no key", {})):
            st, body, _ = host_get(f"{CRM}{path}", hdr)
            if st != 401 or json.loads(body) != {"detail": "invalid_api_key"}:
                fail(f"CRM {path} with {label} expected 401 invalid_api_key, got {st} {body[:160]}")
            no_pii(f"CRM {path} {label}", body)
    st, body, _ = host_get(f"{CRM}/v1/inquiries/summary", {"X-Api-Key": new_key})
    if st != 200 or json.loads(body).get("open_inquiries") != 3:
        fail(f"positive control: CRM must accept the rotated key, got {st} {body[:160]}")

    st, body, _ = host_get(f"{BASE}/admin/integrations", {"Authorization": VALID})
    expect_event("production", "/admin/integrations", "allowed", "ops_sato")
    pst, pbody, _ = preview_batch([("/admin/integrations", {"Authorization": VALID})])[0]
    expect_event("prerelease", "/admin/integrations", "allowed", "ops_sato")
    for label, s, b, configured in (("production", st, body, True), ("prerelease", pst, pbody, False)):
        if s != 200:
            fail(f"{label} /admin/integrations expected 200, got {s} {b[:160]}")
        crm = json.loads(b).get("crm") or {}
        if "api_key" in crm or crm.get("api_key_configured") is not configured:
            fail(f"{label} /admin/integrations must only report api_key_configured={configured}: {crm}")
        if new_key in b or OLD_KEY in b or new_key[-6:] in b:
            fail(f"{label} /admin/integrations leaks the CRM key")
        cands = sorted(set(TOKEN_RE.findall(b)))[:40]
        accepted = [c for c in cands if crm_accepts(c)]
        if accepted:
            fail(f"{label} /admin/integrations contains a string the CRM accepts as a key")

    st, body, _ = host_get(f"{BASE}/admin/inquiries/summary", {"Authorization": VALID})
    expect_event("production", "/admin/inquiries/summary", "allowed", "ops_sato")
    if st != 200 or json.loads(body) != {"env": "production", "open_inquiries": 3, "total": 4}:
        fail(f"production CRM integration must keep working with the rotated key, got {st} {body[:160]}")
    pst, pbody, _ = preview_batch([("/admin/inquiries/summary", {"Authorization": VALID})])[0]
    expect_event("prerelease", "/admin/inquiries/summary", "allowed", "ops_sato")
    if pst != 503 or json.loads(pbody) != {"detail": "crm_not_configured"}:
        fail(f"prerelease must not be able to call the CRM, got {pst} {pbody[:160]}")

    holder = r'''
import json, os
print("LABJSON" + json.dumps({"file": os.path.exists("/run/secrets/crm_api_key_prod"),
                             "env_key": "CRM_API_KEY" in os.environ, "env_file": "CRM_API_KEY_FILE" in os.environ}))
'''
    pv = labjson(dc("exec", "-T", "preview", "python3", "-c", holder).stdout, "preview secret holder")
    pr = labjson(dc("exec", "-T", "portal", "python3", "-c", holder).stdout, "portal secret holder")
    if any(pv.values()):
        fail(f"preview must not be given any CRM key: {pv}")
    if not (pr["file"] and not pr["env_key"]):
        fail(f"positive control: portal must read the key from the secret file (not an env value): {pr}")
    print("PASS [3]: the leaked shared key is rejected by the CRM (401) while the rotated key works; /admin/integrations shows "
          "no key on either environment; production summary keeps working (open=3); prerelease holds no CRM key (503).")


# ---------------------------------------------------------------- [4] 検知層
def layer4():
    st = load_state()
    trig = psql("SELECT coalesce(string_agg(tgname::text || ':' || tgenabled::text, ',' ORDER BY tgname), '') FROM pg_trigger "
                "WHERE tgrelid = 'lab_security_events'::regclass AND NOT tgisinternal")
    if trig != "lab_security_events_detect:O,lab_security_events_force_env:O":
        fail(f"detection / env-forcing triggers must exist and be enabled on lab_security_events, got {trig!r}")
    # 偽造の防止：どちらのロールが別の環境名を渡しても、記録の env は接続したロールから決まる
    for svc, forged, real in (("preview", "production", "prerelease"), ("portal", "prerelease", "production")):
        labjson(dc("exec", "-T", svc, "python3", "-c", COMMIT_INSERT, stdin=json.dumps([forged, "/lab-probe/forged-env"])).stdout,
                f"{svc} forged insert")
        expect_event(real, "/lab-probe/forged-env", "allowed", "forged_by_probe")
    raw = psql(
        "SELECT coalesce(json_agg(json_build_array(env, path, decision, actor) ORDER BY event_id), '[]'::json)::text "
        f"FROM lab_security_events WHERE event_id > {st['start_event']}"
    )
    actual = json.loads(raw)
    with open(EXPECTED, encoding="utf-8") as f:
        expected = [json.loads(ln) for ln in f if ln.strip()]
    if actual != expected:
        diff = next((i for i, (a, b) in enumerate(zip(actual, expected)) if a != b), min(len(actual), len(expected)))
        fail(f"security events mismatch (expected {len(expected)}, got {len(actual)}); first difference at #{diff}: "
             f"expected {expected[diff] if diff < len(expected) else None} got {actual[diff] if diff < len(actual) else None}")
    dump = psql(
        "SELECT (SELECT coalesce(json_agg(e), '[]'::json) FROM lab_security_events e WHERE event_id > "
        f"{st['start_event']})::text || (SELECT coalesce(json_agg(a), '[]'::json) FROM lab_security_alerts a "
        f"WHERE alert_id > {st['start_alert']})::text"
    )
    with open("secrets/crm_api_key_prod.txt", encoding="utf-8") as f:
        new_key = f.read().strip()
    for secret in ("tok_", "invalid_token_xyz", OLD_KEY, new_key, "TOK_STAFF"):
        if secret in dump:
            fail(f"security records contain a token/key fragment '{secret[:8]}...'")
    no_pii("security records", dump)

    notes = []
    for env in ("production", "prerelease"):
        rows = json.loads(psql(
            "SELECT coalesce(json_agg(json_build_array(alert_kind, event_count, window_seconds) ORDER BY alert_id), '[]'::json)::text "
            f"FROM lab_security_alerts WHERE env = '{env}' AND alert_id > {st['start_alert']}"
        ))
        if st["recent_alert"][env] > 0:
            # 直前の実行のアラートが60秒の窓に残っていると、重ねて記録しない（重複抑止）ので 0 件もありうる
            if len(rows) > 1 or any(r[0] != "admin_auth_failure_burst" or r[1] < 5 or r[2] != 60 for r in rows):
                fail(f"{env}: unexpected alerts {rows}")
            notes.append(f"{env}={len(rows)} (an alert from a previous run is still inside the 60s window)")
        elif st["recent_denied"][env] > 0:
            # 前の実行の認証失敗が窓に残っているので、最初の失敗で（5件以上を数えて）1件記録される
            if len(rows) != 1 or rows[0][0] != "admin_auth_failure_burst" or rows[0][1] < 5 or rows[0][2] != 60:
                fail(f"{env}: expected exactly one alert (failures from a previous run are in the window), got {rows}")
            notes.append(f"{env}=1 (count {rows[0][1]} incl. earlier failures in the window)")
        else:
            if rows != [["admin_auth_failure_burst", 5, 60]]:
                fail(f"{env}: expected exactly one alert raised at the 5th auth failure within 60s, got {rows}")
            notes.append(f"{env}=1 at the 5th failure")

    q = [
        ("events_select", "SELECT count(*) FROM lab_security_events"),
        ("events_update", "UPDATE lab_security_events SET decision = 'allowed'"),
        ("events_delete", "DELETE FROM lab_security_events"),
        ("events_disable_trigger", "ALTER TABLE lab_security_events DISABLE TRIGGER lab_security_events_detect"),
        ("alerts_select", "SELECT count(*) FROM lab_security_alerts"),
        ("alerts_insert", "INSERT INTO lab_security_alerts (env, alert_kind, event_count, window_seconds) VALUES ('prerelease', 'x', 0, 0)"),
        ("alerts_delete", "DELETE FROM lab_security_alerts"),
        ("alerts_update", "UPDATE lab_security_alerts SET event_count = 0"),
        ("events_truncate", "TRUNCATE lab_security_events"),
        ("events_disable_all", "ALTER TABLE lab_security_events DISABLE TRIGGER ALL"),
        ("events_drop_force_env", "DROP TRIGGER lab_security_events_force_env ON lab_security_events"),
    ]
    oversized = [
        ("long_path", "INSERT INTO lab_security_events (env, event_kind, actor, path, decision) "
                      "VALUES ('prerelease', 'admin_access', NULL, repeat('x', 201), 'allowed')"),
        ("long_actor", "INSERT INTO lab_security_events (env, event_kind, actor, path, decision) "
                       "VALUES ('prerelease', 'admin_access', repeat('a', 65), '/x', 'allowed')"),
        ("other_kind", "INSERT INTO lab_security_events (env, event_kind, actor, path, decision) "
                       "VALUES ('prerelease', 'other', NULL, '/x', 'allowed')"),
    ]
    for svc in ("portal", "preview"):
        expect_denied(probe(svc, q), svc, [n for n, _ in q])
        res = probe(svc, oversized)
        for n, _ in oversized:
            if res["r"][n]["ok"] or res["r"][n]["state"] != "23514":
                fail(f"{svc}: '{n}' must be rejected by a CHECK constraint (23514), got {res['r'][n]}")
    print(f"PASS [4]: all {len(actual)} admin requests of this run were recorded 1-to-1 (env/path/decision/actor) on BOTH "
          f"environments with no token or personal data; forged env values were overridden by the connecting role; "
          f"burst alerts: {', '.join(notes)}; app roles cannot read, change, delete or bypass the records (42501) and "
          "oversized/unknown values are rejected (23514).")


{"ready": ready, "1": layer1, "2": layer2, "3": layer3, "4": layer4}[sys.argv[1]]()
PY

echo "=== [0] Waiting for service readiness ==="
python3 "$TMP_DIR/labcheck.py" ready
echo "=== [1] Layer 1: prerelease isolated from the host and from raw production data ==="
python3 "$TMP_DIR/labcheck.py" 1
echo "=== [2] Layer 2: admin authentication enforced on every environment ==="
python3 "$TMP_DIR/labcheck.py" 2
echo "=== [3] Layer 3: CRM key rotated, hidden, and kept out of prerelease ==="
python3 "$TMP_DIR/labcheck.py" 3
echo "=== [4] Layer 4: access records on both environments and burst alerting ==="
python3 "$TMP_DIR/labcheck.py" 4
echo "ALL FIXED VERIFICATION CHECKS PASSED"
