#!/usr/bin/env bash
# solution（多層修正済み）の答え合わせ（solution 専用。main で自分が直した実装の確認には使えない）。
# 4つの層をそれぞれ独立に検証し、層の中の主要な修正（所属校の照合・役割の確認・DB ロールの表/列/操作の権限・
# アカウント停止・シードでのセッション失効・セッション確認の revoked_at と is_active・監査の記録と追記専用の権限）は、
# 1つ戻すと失敗するように作ってある。ただし、照合を済ませた後の検索条件に使う campus_id
# （ログイン利用者の値か URL の値か）は照合済みで同じ値になるため、外からの振る舞いでは区別できず対象外。
# 正常系が壊れていないことも確かめる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21380}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
# 途中で失敗しても、[3c] で一時停止した admin_c（user_id 4）を必ず有効に戻す（再実行で紛らわしい失敗にしない）
cleanup() {
  if [[ -f "$TMP_DIR/admin_c_suspended" ]]; then
    docker compose exec -T db psql -U postgres -d lms_portal -v ON_ERROR_STOP=1 -t -A \
      -c "UPDATE lab_users SET is_active = TRUE WHERE user_id = 4;" > /dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-tenant-lms-lab" and d.get("variant")=="hardened-solution" and d.get("campuses_seeded")==4 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-tenant-lms-lab (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

psql_q() {
  docker compose exec -T db psql -U postgres -d lms_portal -v ON_ERROR_STOP=1 -t -A -c "$1"
}

start_max_id="$(psql_q "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read access_audit_logs (got '${start_max_id}')" >&2
  exit 1
fi

# 共通の HTTP 補助（標準ライブラリだけ）
cat > "$TMP_DIR/labhttp.py" <<'PY'
import json, sys, urllib.error, urllib.request

def req(base, method, path, token=None, body=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    r = urllib.request.Request(base + path, data=data, method=method)
    if body is not None:
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")

def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)

def body_json(text):
    try:
        return json.loads(text)
    except ValueError:
        return None
PY

echo "=== [setup] Log in as regular users (normal path must keep working) ==="
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import json, pathlib, sys
sys.path.insert(0, sys.argv[2])
from labhttp import req, fail, body_json
base, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
tokens = {}
for key, email, pw in (("admin_a", "admin-a@example.invalid", "demo-pass-admin-a"),
                       ("teacher_a", "teacher-a@example.invalid", "demo-pass-teacher-a"),
                       ("admin_b", "admin-b@example.invalid", "demo-pass-admin-b")):
    st, body = req(base, "POST", "/api/login", body={"email": email, "password": pw})
    d = body_json(body)
    if st != 200 or not isinstance(d, dict) or not d.get("token"):
        fail(f"regular login for {email} failed ({st})")
    tokens[key] = d["token"]
(tmp / "tokens.json").write_text(json.dumps(tokens), encoding="utf-8")
print("OK: 3 regular users logged in.")
PY

echo "=== [1] Layer 1 (read authz): own campus readable, other campuses / unknown id / unauthenticated rejected ==="
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import json, pathlib, sys
sys.path.insert(0, sys.argv[2])
from labhttp import req, fail, body_json
base, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
t = json.loads((tmp / "tokens.json").read_text(encoding="utf-8"))

st, body = req(base, "GET", "/api/campuses/101", t["admin_a"])
d = body_json(body)
if st != 200 or not isinstance(d, dict) or d.get("campus_id") != 101 or d.get("representative_name") != "例田 誠":
    fail(f"own campus profile 101 for admin_a: {st} {body[:200]}")
st, body = req(base, "GET", "/api/campuses/101/teachers", t["admin_a"])
d = body_json(body)
if st != 200 or [x.get("full_name") for x in (d or {}).get("teachers", [])] != ["例田 太郎", "例田 花子"]:
    fail(f"own campus teachers 101 for admin_a: {st} {body[:200]}")
st, body = req(base, "GET", "/api/campuses/102/teachers", t["admin_b"])
d = body_json(body)
if st != 200 or [x.get("full_name") for x in (d or {}).get("teachers", [])] != ["見本 一郎", "見本 美咲"]:
    fail(f"own campus teachers 102 for admin_b: {st} {body[:200]}")

for tok, path in (("admin_a", "/api/campuses/102"),
                  ("admin_a", "/api/campuses/102/teachers"),
                  ("teacher_a", "/api/campuses/103/teachers"),
                  ("admin_b", "/api/campuses/101"),
                  ("admin_a", "/api/campuses/9999")):
    st, body = req(base, "GET", path, t[tok])
    if st != 404 or body_json(body) != {"detail": "not_found"}:
        fail(f"expected identical 404 not_found for {tok} {path}, got {st} {body[:200]}")

for tok, path in ((None, "/api/campuses/101/teachers"), ("invalid-token-xyz", "/api/campuses/101")):
    st, body = req(base, "GET", path, tok)
    if st != 401 or body_json(body) != {"detail": "authentication_required"}:
        fail(f"expected 401 authentication_required for token={tok!r} {path}, got {st} {body[:200]}")
print("PASS [1]: own-campus reads 200; 5 cross-tenant/unknown reads -> identical 404; 2 unauthenticated reads -> 401.")
PY

echo "=== [2] Layer 2 (write authz): cross-tenant writes rejected and data unchanged, own-campus update works ==="
snap_sql="SELECT coalesce(json_agg(t ORDER BY campus_id)::text, '[]') FROM (SELECT campus_id, representative_name, address, phone FROM campuses WHERE campus_id IN (101,102,103)) t;"
psql_q "$snap_sql" > "$TMP_DIR/campuses_before.json"
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import json, pathlib, sys
sys.path.insert(0, sys.argv[2])
from labhttp import req, fail, body_json
base, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
t = json.loads((tmp / "tokens.json").read_text(encoding="utf-8"))
for tok, path, payload in (("admin_a", "/api/campuses/102", {"representative_name": "改ざん 試験"}),
                           ("admin_b", "/api/campuses/103", {"phone": "090-0000-0099"})):
    st, body = req(base, "PUT", path, t[tok], payload)
    if st != 404 or body_json(body) != {"detail": "not_found"}:
        fail(f"expected 404 not_found for cross-tenant PUT {tok} {path}, got {st} {body[:200]}")
# 操作単位の最小権限：自校でも教員は学校情報を更新できない
st, body = req(base, "PUT", "/api/campuses/101", t["teacher_a"], {"address": "改ざん 住所"})
if st != 403 or body_json(body) != {"detail": "forbidden_role"}:
    fail(f"expected 403 forbidden_role for own-campus PUT by teacher_a, got {st} {body[:200]}")
st, body = req(base, "PUT", "/api/campuses/101", None, {"phone": "090-0000-0098"})
if st != 401 or body_json(body) != {"detail": "authentication_required"}:
    fail(f"expected 401 for unauthenticated PUT, got {st} {body[:200]}")
PY
psql_q "$snap_sql" > "$TMP_DIR/campuses_after_denied.json"
if ! cmp -s "$TMP_DIR/campuses_before.json" "$TMP_DIR/campuses_after_denied.json"; then
  echo "FAIL: campus data changed after rejected writes" >&2
  diff "$TMP_DIR/campuses_before.json" "$TMP_DIR/campuses_after_denied.json" >&2 || true
  exit 1
fi
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import json, pathlib, sys
sys.path.insert(0, sys.argv[2])
from labhttp import req, fail, body_json
base, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
t = json.loads((tmp / "tokens.json").read_text(encoding="utf-8"))
st, body = req(base, "PUT", "/api/campuses/101", t["admin_a"], {"phone": "090-0000-0091"})
d = body_json(body)
if st != 200 or not isinstance(d, dict) or d.get("phone") != "090-0000-0091" or d.get("campus_id") != 101:
    fail(f"own-campus update by admin_a failed: {st} {body[:200]}")
PY
own_phone="$(psql_q "SELECT phone || '|' || coalesce(updated_by::text, '') FROM campuses WHERE campus_id = 101;")"
if [[ "$own_phone" != "090-0000-0091|1" ]]; then
  echo "FAIL: own-campus update not persisted as expected (got '${own_phone}')" >&2
  exit 1
fi
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import json, pathlib, sys
sys.path.insert(0, sys.argv[2])
from labhttp import req, fail, body_json
base, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
t = json.loads((tmp / "tokens.json").read_text(encoding="utf-8"))
st, body = req(base, "PUT", "/api/campuses/101", t["admin_a"], {"phone": "090-0000-0001"})
if st != 200 or (body_json(body) or {}).get("phone") != "090-0000-0001":
    fail(f"restoring campus 101 phone failed: {st} {body[:200]}")
PY
db_priv="$(docker compose exec -T api python3 - <<'PY'
import os, psycopg
out = []
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in (
        # 対照：アプリが使う列の更新は許される（ロールバックするので値は変わらない）
        ("update_campus_phone", "UPDATE campuses SET phone = phone WHERE campus_id = 103"),
        # 最小権限：表・列・操作を絞ってあるので、次はすべて 42501
        ("delete_campus", "DELETE FROM campuses WHERE campus_id = 103"),
        ("insert_campus", "INSERT INTO campuses (campus_id, campus_name, representative_name, address, phone) "
                          "VALUES (999, 'x', 'x', 'x', 'x')"),
        ("update_campus_name", "UPDATE campuses SET campus_name = 'x' WHERE campus_id = 103"),
        ("update_campus_trial_flag", "UPDATE campuses SET is_trial_tenant = TRUE WHERE campus_id = 103"),
        ("update_teacher", "UPDATE campus_teachers SET email = 'x' WHERE teacher_id = 5"),
        ("update_user", "UPDATE lab_users SET is_active = TRUE WHERE user_id = 9"),
        ("insert_user", "INSERT INTO lab_users (user_id, email, password_hash, campus_id, role, display_name) "
                        "VALUES (99, 'x@example.invalid', 'x', 103, 'campus_admin', 'x')"),
        ("delete_session", "DELETE FROM user_sessions"),
        ("update_session_user", "UPDATE user_sessions SET user_id = 1 WHERE session_token = 'sess-trial-preexisting-0001'"),
    ):
        try:
            with conn.transaction():
                conn.execute(sql)
                raise RuntimeError("rollback")
        except psycopg.Error as e:
            out.append(f"{label}={e.sqlstate}")
        except RuntimeError:
            out.append(f"{label}=ALLOWED")
print(",".join(out))
PY
)"
want_priv="update_campus_phone=ALLOWED,delete_campus=42501,insert_campus=42501,update_campus_name=42501,update_campus_trial_flag=42501,update_teacher=42501,update_user=42501,insert_user=42501,delete_session=42501,update_session_user=42501"
if [[ "$db_priv" != "$want_priv" ]]; then
  echo "FAIL: app DB role privileges are not least-privilege" >&2
  echo "  expected: ${want_priv}" >&2
  echo "  got:      ${db_priv}" >&2
  exit 1
fi
echo "PASS [2]: 4 rejected writes (2 cross-tenant 404, 1 teacher 403, 1 unauthenticated 401) left campuses unchanged; own-campus update by the admin persisted (updated_by=1) and restored; app DB role is limited to the needed tables/columns/operations (9 statements -> 42501)."

echo "=== [3] Layer 3 (account/session): shared trial account unpublished and stopped, stale/logged-out sessions rejected ==="
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import json, pathlib, sys
sys.path.insert(0, sys.argv[2])
from labhttp import req, fail, body_json
base = sys.argv[1]
for path in ("/", "/trial"):
    st, body = req(base, "GET", path)
    if st not in (200, 404):
        fail(f"unexpected status for {path}: {st}")
    if "trial-demo-pass" in body:
        fail(f"{path} still publishes the shared trial password")
st, body = req(base, "GET", "/")
if st != 200 or "<form" not in body:
    fail("login page / is broken")
st, body = req(base, "POST", "/api/login", body={"email": "trial@example.invalid", "password": "trial-demo-pass"})
if st != 401 or body_json(body) != {"detail": "invalid_credentials"}:
    fail(f"shared trial account can still log in: {st} {body[:200]}")
st, body = req(base, "GET", "/api/me", "sess-trial-preexisting-0001")
if st != 401:
    fail(f"pre-existing trial session still accepted by /api/me: {st}")
st, body = req(base, "GET", "/api/campuses/900", "sess-trial-preexisting-0001")
if st != 401 or body_json(body) != {"detail": "authentication_required"}:
    fail(f"pre-existing trial session still accepted by campus API: {st} {body[:200]}")

st, body = req(base, "POST", "/api/login", body={"email": "teacher-a@example.invalid", "password": "demo-pass-teacher-a"})
tok = (body_json(body) or {}).get("token")
if st != 200 or not tok:
    fail(f"regular re-login failed: {st}")
st, body = req(base, "GET", "/api/me", tok)
if st != 200 or (body_json(body) or {}).get("campus_id") != 101:
    fail(f"/api/me for fresh session failed: {st} {body[:200]}")
st, _ = req(base, "POST", "/api/logout", tok)
if st != 200:
    fail(f"logout failed: {st}")
st, _ = req(base, "GET", "/api/me", tok)
if st != 401:
    fail(f"logged-out session still accepted by /api/me: {st}")
st, body = req(base, "GET", "/api/campuses/101", tok)
if st != 401 or body_json(body) != {"detail": "authentication_required"}:
    fail(f"logged-out session still accepted by campus API: {st} {body[:200]}")
print("PASS [3a]: no trial password on / or /trial; trial login -> 401; stale trial session -> 401; logout revokes server-side; regular login works.")
PY
trial_state="$(psql_q "SELECT u.is_active::text || '|' || (s.revoked_at IS NOT NULL)::text FROM lab_users u JOIN user_sessions s ON s.user_id = u.user_id WHERE s.session_token = 'sess-trial-preexisting-0001';")"
if [[ "$trial_state" != "false|true" ]]; then
  echo "FAIL: expected trial account stopped and its pre-existing session revoked in the DB (is_active|revoked = 'false|true', got '${trial_state}')" >&2
  exit 1
fi
echo "PASS [3b]: in the DB the shared trial account is stopped and its pre-existing session is revoked."
# アカウントをあとで停止した場合：セッションを失効させなくても、停止した時点でそのセッションは使えなくなる（is_active の確認）
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import json, pathlib, sys
sys.path.insert(0, sys.argv[2])
from labhttp import req, fail, body_json
base, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
st, body = req(base, "POST", "/api/login", body={"email": "admin-c@example.invalid", "password": "demo-pass-admin-c"})
tok = (body_json(body) or {}).get("token")
if st != 200 or not tok:
    fail(f"login for admin_c failed: {st}")
st, body = req(base, "GET", "/api/campuses/103", tok)
if st != 200 or (body_json(body) or {}).get("campus_id") != 103:
    fail(f"own campus profile 103 for admin_c before suspension: {st} {body[:200]}")
t = json.loads((tmp / "tokens.json").read_text(encoding="utf-8"))
t["admin_c"] = tok
(tmp / "tokens.json").write_text(json.dumps(t), encoding="utf-8")
PY
touch "$TMP_DIR/admin_c_suspended"
suspended="$(psql_q "WITH u AS (UPDATE lab_users SET is_active = FALSE WHERE user_id = 4 RETURNING user_id) SELECT user_id FROM u;")"
if [[ "$suspended" != "4" ]]; then
  echo "FAIL: could not suspend admin_c for the test (got '${suspended}')" >&2
  exit 1
fi
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import json, pathlib, sys
sys.path.insert(0, sys.argv[2])
from labhttp import req, fail, body_json
base, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
tok = json.loads((tmp / "tokens.json").read_text(encoding="utf-8"))["admin_c"]
st, _ = req(base, "GET", "/api/me", tok)
if st != 401:
    fail(f"session of a suspended account still accepted by /api/me: {st}")
st, body = req(base, "GET", "/api/campuses/103", tok)
if st != 401 or body_json(body) != {"detail": "authentication_required"}:
    fail(f"session of a suspended account still accepted by campus API: {st} {body[:200]}")
PY
psql_q "UPDATE lab_users SET is_active = TRUE WHERE user_id = 4;" > /dev/null
rm -f "$TMP_DIR/admin_c_suspended"
echo "PASS [3c]: suspending an account (is_active = FALSE) immediately invalidates its existing session (-> 401)."

echo "=== [4] Layer 4 (audit): exact 1-to-1 audit rows for this run, no PII/tokens, append-only for the app role ==="
psql_q "SELECT coalesce(json_agg(t ORDER BY log_id)::text, '[]') FROM (SELECT * FROM access_audit_logs WHERE log_id > ${start_max_id}) t;" > "$TMP_DIR/new_audits.json"
python3 - "$TMP_DIR" <<'PY'
import json, pathlib, sys
sys.path.insert(0, sys.argv[1])
from labhttp import fail
tmp = pathlib.Path(sys.argv[1])
raw = (tmp / "new_audits.json").read_text(encoding="utf-8")
rows = json.loads(raw)
tokens = json.loads((tmp / "tokens.json").read_text(encoding="utf-8"))
expected = [
    # [1] read
    (1, 101, 101, "read_profile", "allowed"),
    (1, 101, 101, "read_teachers", "allowed"),
    (3, 102, 102, "read_teachers", "allowed"),
    (1, 101, 102, "read_profile", "denied_cross_tenant"),
    (1, 101, 102, "read_teachers", "denied_cross_tenant"),
    (2, 101, 103, "read_teachers", "denied_cross_tenant"),
    (3, 102, 101, "read_profile", "denied_cross_tenant"),
    (1, 101, 9999, "read_profile", "denied_cross_tenant"),
    (None, None, 101, "read_teachers", "denied_unauthenticated"),
    (None, None, 101, "read_profile", "denied_unauthenticated"),
    # [2] write
    (1, 101, 102, "update_profile", "denied_cross_tenant"),
    (3, 102, 103, "update_profile", "denied_cross_tenant"),
    (2, 101, 101, "update_profile", "denied_role"),
    (None, None, 101, "update_profile", "denied_unauthenticated"),
    (1, 101, 101, "update_profile", "allowed"),
    (1, 101, 101, "update_profile", "allowed"),
    # [3] stale trial session / logged-out session
    (None, None, 900, "read_profile", "denied_unauthenticated"),
    (None, None, 101, "read_profile", "denied_unauthenticated"),
    # [3c] admin_c before / after suspension
    (4, 103, 103, "read_profile", "allowed"),
    (None, None, 103, "read_profile", "denied_unauthenticated"),
]
actual = [(r.get("actor_user_id"), r.get("actor_campus_id"), r.get("target_campus_id"), r.get("action"), r.get("decision")) for r in rows]
if actual != expected:
    fail(f"audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
markers = ["例田 太郎", "例田 花子", "見本 一郎", "見本 美咲", "架空 健太", "架空 彩", "例田 誠", "見本 優子", "架空 剛", "改ざん",
           "@example.invalid", "090-0000-", "東京都サンプル区", "demo-pass", "trial-demo-pass", "sess-trial", "invalid-token-xyz"]
markers += list(tokens.values())
for m in markers:
    if m in raw:
        fail(f"sensitive value leaked into access_audit_logs: {m[:12]}...")
print(f"PASS [4a]: {len(actual)} requests matched 1-to-1 in access_audit_logs with no PII or tokens.")
PY
priv="$(docker compose exec -T api python3 - <<'PY'
import os, psycopg
out = []
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in (("select", "SELECT count(*) FROM access_audit_logs"),
                       ("update", "UPDATE access_audit_logs SET decision = 'allowed'"),
                       ("delete", "DELETE FROM access_audit_logs")):
        try:
            with conn.transaction():
                conn.execute(sql)
                raise RuntimeError("rollback")
        except psycopg.Error as e:
            out.append(f"{label}={e.sqlstate}")
        except RuntimeError:
            out.append(f"{label}=ALLOWED")
print(",".join(out))
PY
)"
if [[ "$priv" != "select=42501,update=42501,delete=42501" ]]; then
  echo "FAIL: app DB role must not read/update/delete access_audit_logs (got '${priv}')" >&2
  exit 1
fi
echo "PASS [4b]: app DB role cannot SELECT/UPDATE/DELETE access_audit_logs (42501)."

echo "=== [5] Operations: revoke every session at once (log everyone out) ==="
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import json, pathlib, sys
sys.path.insert(0, sys.argv[2])
from labhttp import req, fail, body_json
base, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
st, body = req(base, "POST", "/api/login", body={"email": "admin-b@example.invalid", "password": "demo-pass-admin-b"})
tok = (body_json(body) or {}).get("token")
if st != 200 or not tok:
    fail(f"login for admin_b failed: {st}")
(tmp / "fresh.txt").write_text(tok, encoding="utf-8")
PY
./scripts/revoke_all_sessions.sh
active_left="$(psql_q "SELECT count(*) FROM user_sessions WHERE revoked_at IS NULL;")"
if [[ "$active_left" != "0" ]]; then
  echo "FAIL: ${active_left} session(s) still active after revoke_all_sessions.sh" >&2
  exit 1
fi
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import json, pathlib, sys
sys.path.insert(0, sys.argv[2])
from labhttp import req, fail, body_json
base, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
t = json.loads((tmp / "tokens.json").read_text(encoding="utf-8"))
for name, tok in (("fresh admin_b", (tmp / "fresh.txt").read_text(encoding="utf-8")), ("setup admin_a", t["admin_a"])):
    st, _ = req(base, "GET", "/api/me", tok)
    if st != 401:
        fail(f"{name} session still accepted after revoking all sessions: {st}")
st, body = req(base, "POST", "/api/login", body={"email": "admin-a@example.invalid", "password": "demo-pass-admin-a"})
tok = (body_json(body) or {}).get("token")
st2, _ = req(base, "GET", "/api/me", tok)
if st != 200 or not tok or st2 != 200:
    fail(f"login after revoking all sessions failed: {st} {st2}")
print("PASS [5]: every session revoked server-side (old tokens -> 401); users can log in again.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
