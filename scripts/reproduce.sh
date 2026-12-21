#!/usr/bin/env bash
# 脆弱な main ブランチで、4つの観点の欠陥が実際に起きることを確かめる（127.0.0.1 の演習環境専用）。
# 侵入・権限の奪取・プログラムの設置・パスワードの総当たりは行わない。最初から渡した架空の運用鍵を
# 固定の HTTP 要求で模擬サービスへ提示し、受け入れられるかどうかだけを見る。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-49340}"
BASE_URL="http://127.0.0.1:${PORT}"
ADMIN_TOKEN="${LAB_ADMIN_TOKEN:-lab-admin-demo-token-change-me}"
export BASE_URL ADMIN_TOKEN

for cmd in curl python3 docker; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-ops-key-lab" and d.get("seed")=="ops-key-v1" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-ops-key-lab did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

# DB のすべての表の行を文字列にして、指定の文字列を含む行の数を数える（列名・表名に頼らない）
db_rows_containing() {
  local needle="$1"
  if ! [[ "$needle" =~ ^[A-Za-z0-9._@-]+$ ]]; then
    echo "ERROR: unexpected needle" >&2
    return 1
  fi
  docker compose exec -T db psql -U postgres -d lab_ops -v ON_ERROR_STOP=1 -t -A -c "
    SELECT count(*) FROM information_schema.tables t,
      LATERAL (SELECT query_to_xml(format('SELECT * FROM %I.%I', t.table_schema, t.table_name), true, false, '')::text AS x) q
    WHERE t.table_type = 'BASE TABLE' AND t.table_schema NOT IN ('pg_catalog', 'information_schema')
      AND position('${needle}' in q.x) > 0;"
}

probe="$(db_rows_containing "opk-probe-0" || true)"
if ! [[ "$probe" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not inspect the database with docker compose exec (got '${probe}')" >&2
  exit 1
fi

python3 - <<'PY'
import json, os, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
ADMIN = os.environ["ADMIN_TOKEN"]
MGMT_KEY = "opk-mgmt-demo-7f3a"        # filter の運用作業用として最初から渡した架空の鍵
RETIRED_KEY = "opk-retired-demo-2c19"  # 台帳では失効済みの架空の鍵
STRAY_KEY = "opk-stray-demo-9e04"      # 台帳に無い架空の鍵
OTHER_SERVICES = ("mailbox", "share", "archive", "backup")


def call(method, path, ops_key=None, admin=False, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if ops_key is not None:
        req.add_header("X-Ops-Key", ops_key)
    if admin:
        req.add_header("Authorization", f"Bearer {ADMIN}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw, st = r.read().decode("utf-8"), r.status
    except urllib.error.HTTPError as e:
        raw, st = e.read().decode("utf-8"), e.code
    try:
        return st, json.loads(raw) if raw else None
    except ValueError:
        return st, raw


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def session(service, key):
    st, b = call("POST", f"/svc/{service}/ops/session", ops_key=key)
    marker = f"LAB-DEMO-SECRET-{service.upper()}-"
    reached = st == 200 and isinstance(b, dict) and marker in str(b.get("demo_secret", ""))
    return st, reached


# 初期状態の確認（前回の実行で鍵や記録が増えていれば、結果を判定できない）
st, keys = call("GET", "/api/admin/keys", admin=True)
st2, log = call("GET", "/api/admin/access-log", admin=True)
if st != 200 or st2 != 200 or not isinstance(keys, dict) or not isinstance(log, dict):
    fail(f"admin API did not answer as expected (keys HTTP {st}, access-log HTTP {st2})")
if len(keys.get("keys", [])) != 2 or log.get("entries"):
    fail("the lab is not in its initial state (keys or access-log entries from a previous run). "
         "Run `docker compose down -v` and `docker compose up -d --build`, then run this script again.")

print("=== [1] Layer 1: one ops key handed out for filter is accepted by every service ===")
st, reached = session("filter", MGMT_KEY)
if not reached:
    fail(f"expected the filter service to accept the ops key handed out for filter, got HTTP {st}")
for svc in OTHER_SERVICES:
    st, reached = session(svc, MGMT_KEY)
    if not reached:
        fail(f"expected {svc} to accept the ops key handed out for filter (vulnerable main), got HTTP {st}")
    print(f"REPRODUCED Layer 1: {svc} accepted the filter ops key and returned its demo secret")
st, issued = call("POST", "/api/admin/keys", admin=True, payload={"label": "archive の作業用（再現）", "service": "archive"})
if st != 201 or not isinstance(issued, dict) or "key" not in issued:
    fail(f"expected a new ops key for archive to be issued, got HTTP {st} {issued}")
st, reached = session("share", issued["key"])
if not reached:
    fail(f"expected share to accept a key issued for archive (vulnerable main), got HTTP {st}")
print(f"REPRODUCED Layer 1: a key issued for archive (scope={issued.get('scope')}) was installed on {issued.get('installed_on')} and share accepted it")

print("=== [2] Layer 2: keys outside the ledger or revoked in the ledger are still accepted ===")
st, reached = session("share", RETIRED_KEY)
if not reached:
    fail(f"expected share to accept the key revoked in the ledger (vulnerable main), got HTTP {st}")
print("REPRODUCED Layer 2: share accepted a key whose ledger status is 'revoked'")
st, reached = session("filter", STRAY_KEY)
if not reached:
    fail(f"expected filter to accept a key that is not in the ledger (vulnerable main), got HTTP {st}")
print("REPRODUCED Layer 2: filter accepted a key that has no ledger record")
st, rv = call("POST", f"/api/admin/keys/{issued['key_id']}/revoke", admin=True)
if st != 200:
    fail(f"expected revoke of {issued['key_id']} to succeed, got HTTP {st} {rv}")
st, reached = session("archive", issued["key"])
if not reached:
    fail(f"expected archive to keep accepting a key right after revoke (vulnerable main), got HTTP {st}")
print(f"REPRODUCED Layer 2: {issued['key_id']} was revoked in the ledger but archive still accepted it")

print("=== [3] Layer 3: reads on the standby role are not recorded ===")
st, a1 = call("GET", "/svc/filter/primary/attachments/att-0001", ops_key=MGMT_KEY)
st2, a2 = call("GET", "/svc/filter/standby/attachments/att-0001", ops_key=MGMT_KEY)
if st != 200 or st2 != 200 or "ATT-STANDBY-0001-LAB" not in str((a2 or {}).get("content", "")):
    fail(f"expected both primary and standby attachments to be readable with the filter key (HTTP {st}, {st2})")
st3, a3 = call("GET", "/svc/filter/standby/attachments/att-0002", ops_key="opk-unknown-demo-0000")
if st3 not in (401, 403):
    fail(f"expected an unknown key to be refused on standby, got HTTP {st3}")
st, log = call("GET", "/api/admin/access-log", admin=True)
entries = (log or {}).get("entries", [])
primary = [e for e in entries if e.get("role") == "primary" and e.get("object_id") == "att-0001"]
standby = [e for e in entries if e.get("role") == "standby"]
if not primary or standby:
    fail(f"expected the primary read to be logged and the standby reads not to be logged, got {entries}")
print(f"REPRODUCED Layer 3: access-log has {len(primary)} primary entry, 0 entries for the standby read and the refused standby request")
PY

echo "=== [4] Layer 4: passwords are stored as plain text or unsalted SHA-256 ==="
plain_rows="$(db_rows_containing "Lab-Plain-Pass-01")"
weak_hex="$(python3 -c 'import hashlib; print(hashlib.sha256(b"Lab-Weak-Pass-02").hexdigest())')"
weak_rows="$(db_rows_containing "$weak_hex")"
if [[ "$plain_rows" != "1" || "$weak_rows" != "1" ]]; then
  echo "FAIL: expected the seeded plain-text password and the unsalted SHA-256 value in the DB (plain=${plain_rows}, sha256=${weak_rows})" >&2
  exit 1
fi
new_pw="Lab-Repro-$(date +%s)-Pw"
python3 - "$new_pw" <<'PY'
import json, os, sys, urllib.error, urllib.request
req = urllib.request.Request(os.environ["BASE_URL"] + "/api/admin/mail-accounts/suzuki@example.invalid/password",
                             data=json.dumps({"password": sys.argv[1]}).encode(), method="POST")
req.add_header("Authorization", "Bearer " + os.environ["ADMIN_TOKEN"])
req.add_header("Content-Type", "application/json")
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        st = r.status
except urllib.error.HTTPError as e:
    st = e.code
if st != 200:
    print(f"FAIL: expected the admin password reset to succeed, got HTTP {st}", file=sys.stderr)
    sys.exit(1)
PY
new_hex="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest())' "$new_pw")"
new_rows="$(db_rows_containing "$new_hex")"
if [[ "$new_rows" != "1" ]]; then
  echo "FAIL: expected a newly set password to be stored as unsalted SHA-256 (rows=${new_rows})" >&2
  exit 1
fi
echo "REPRODUCED Layer 4: the DB holds a plain-text password and unsalted SHA-256 values; a newly set password is also stored as unsalted SHA-256"
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
