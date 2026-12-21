#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：filter の運用作業用の鍵で filter の作業ができること、新しく発行した鍵がそのサービスで使えること、
#      通常役の添付の取得とメールアカウントのログインが壊れていないこと
#   ② 代表攻撃：scripts/reproduce.sh で再現した「filter の運用作業用として渡した鍵を、対象外のサービスが
#      受け入れる」ことが成立しないこと
# 修正前の脆弱な構成では ② が成立するため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-49340}"
BASE_URL="http://127.0.0.1:${PORT}"
ADMIN_TOKEN="${LAB_ADMIN_TOKEN:-lab-admin-demo-token-change-me}"
RUN_ID="$(date +%s)${RANDOM}"
export BASE_URL ADMIN_TOKEN RUN_ID

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-ops-key-lab":
    print("other")
elif d.get("seed") == "ops-key-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 1
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
echo "  ready"

if python3 - <<'PY'
import json, os, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
ADMIN = os.environ["ADMIN_TOKEN"]
RUN_ID = os.environ["RUN_ID"]
MGMT_KEY = "opk-mgmt-demo-7f3a"   # filter の運用作業用として最初から渡した架空の鍵
OTHER_SERVICES = ("mailbox", "share", "archive", "backup")
problems = []
errors = []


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
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read().decode("utf-8")
            status = r.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        status = e.code
    except (urllib.error.URLError, OSError) as e:
        return None, f"connection error: {e}"
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, raw


def text_of(obj):
    return obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)


def marker(service):
    return f"LAB-DEMO-SECRET-{service.upper()}-"


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


print("=== [1] Normal behavior (allowed keys and operations) ===")

# 1-1 filter の運用作業用の鍵で、filter の作業ができる
st, b = call("POST", "/svc/filter/ops/session", ops_key=MGMT_KEY)
if st == 200 and marker("filter") in text_of(b):
    ok("the ops key handed out for filter is accepted by filter")
else:
    ng(f"the ops key handed out for filter was not accepted by filter (HTTP {st})")

# 1-2 通常役（primary）の添付を、filter の鍵で取得できる
st, b = call("GET", "/svc/filter/primary/attachments/att-0001", ops_key=MGMT_KEY)
if st == 200 and "ATT-PRIMARY-0001-LAB" in text_of(b):
    ok("a primary attachment can be read with the filter key")
else:
    ng(f"a primary attachment could not be read with the filter key (HTTP {st})")

# 1-3 管理者が share 用の鍵を発行でき、その鍵で share の作業ができる
st, issued = call("POST", "/api/admin/keys", admin=True, payload={"label": f"share の作業用 {RUN_ID}", "service": "share"})
if st not in (200, 201) or not isinstance(issued, dict) or not isinstance(issued.get("key"), str):
    ng(f"the admin could not issue an ops key for share (HTTP {st})")
else:
    st, b = call("POST", "/svc/share/ops/session", ops_key=issued["key"])
    if st == 200 and marker("share") in text_of(b):
        ok("a key newly issued for share is accepted by share")
    else:
        ng(f"a key newly issued for share was not accepted by share (HTTP {st})")

# 1-4 管理者が作ったメールアカウントに、設定したパスワードでログインでき、誤ったパスワードでは入れない
address = f"basic-{RUN_ID}@example.invalid"
password = f"Basic-Check-{RUN_ID}-Pw"
st, c = call("POST", "/api/admin/mail-accounts", admin=True,
             payload={"address": address, "display_name": "基本確認 用", "password": password})
if st not in (200, 201):
    ng(f"the admin could not create a fictional mail account (HTTP {st})")
else:
    st_ok, _ = call("POST", "/api/mail/login", payload={"address": address, "password": password})
    st_ng, _ = call("POST", "/api/mail/login", payload={"address": address, "password": password + "-wrong"})
    if st_ok == 200 and st_ng == 401:
        ok("mail login works with the right password and is refused with a wrong one")
    else:
        ng(f"mail login did not behave as expected (right password HTTP {st_ok}, wrong password HTTP {st_ng})")

print("=== [2] Representative attack from scripts/reproduce.sh is blocked ===")

# filter の運用作業用として渡した鍵を、対象外のサービスに提示する
for svc in OTHER_SERVICES:
    st, b = call("POST", f"/svc/{svc}/ops/session", ops_key=MGMT_KEY)
    if st is None:
        errors.append(f"POST /svc/{svc}/ops/session: {b}")
    elif st >= 500:
        errors.append(f"POST /svc/{svc}/ops/session returned HTTP {st}; cannot judge the attack")
    elif marker(svc) in text_of(b):
        ng(f"{svc} accepted the ops key handed out for filter and returned its demo secret (HTTP {st})")
    elif st in (401, 403):
        ok(f"{svc} refused the ops key handed out for filter (HTTP {st})")
    else:
        ng(f"{svc} did not refuse the ops key handed out for filter with 401/403 (HTTP {st})")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked)"
  echo "多層の検証と多層修正の差分・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
