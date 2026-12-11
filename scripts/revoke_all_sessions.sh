#!/usr/bin/env bash
# 運用手順の例（solution）：すべての利用者をいったんログアウトさせる。
# 有効なセッションをサーバー側（DB）で一括失効させる。セッション確認は revoked_at を見るため、
# 失効したトークンはその場で 401 になる。127.0.0.1 の自分のラボ以外には実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
n="$(docker compose exec -T db psql -U postgres -d lms_portal -v ON_ERROR_STOP=1 -t -A -c \
  "WITH r AS (UPDATE user_sessions SET revoked_at = now() WHERE revoked_at IS NULL RETURNING 1) SELECT count(*) FROM r;")"
if ! [[ "$n" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not revoke sessions (got '${n}')" >&2
  exit 1
fi
echo "REVOKED ${n} active session(s): every user must log in again."
