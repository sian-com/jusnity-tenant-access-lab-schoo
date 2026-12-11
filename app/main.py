"""教材用の架空マルチテナント学習管理システム（hardened-solution）。

学校（テナント）を campus と呼ぶ。実在のサービスの実装を再現したものではなく、
公式発表で公表された構造（画面では自校だけを表示するが、機能側に他校の情報を
取得させない制御が無い／体験用の共通アカウントが公開されている）を教材として
最小構成で置き換えたもの。データはすべて架空。
"""
import os
import secrets

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-tenant-lms-lab"
VARIANT = "hardened-solution"

app = FastAPI(title="demo tenant LMS lab", docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


class LoginBody(BaseModel):
    email: str
    password: str


class CampusUpdate(BaseModel):
    representative_name: str | None = None
    address: str | None = None
    phone: str | None = None


def bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def current_user(authorization: str | None):
    token = bearer_token(authorization)
    if token is None:
        return None
    with db() as conn:
        # 修正（セッション層）：失効したセッションと停止したアカウントはサーバー側で拒否する
        return conn.execute(
            "SELECT u.user_id, u.email, u.campus_id, u.role, u.display_name "
            "FROM user_sessions s JOIN lab_users u ON u.user_id = s.user_id "
            "WHERE s.session_token = %s AND s.revoked_at IS NULL AND u.is_active",
            (token,),
        ).fetchone()


def require_login(authorization: str | None):
    user = current_user(authorization)
    if user is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return user


def audit(user, target_campus_id: int, action: str, decision: str) -> None:
    # 修正（監査ログ層）：誰が・どのテナントに・何を・許可/拒否 だけを残す（個人情報・トークンは残さない）
    with db() as conn:
        conn.execute(
            "INSERT INTO access_audit_logs (actor_user_id, actor_campus_id, target_campus_id, action, decision) "
            "VALUES (%s, %s, %s, %s, %s)",
            (
                user["user_id"] if user else None,
                user["campus_id"] if user else None,
                target_campus_id,
                action,
                decision,
            ),
        )


def authorize_campus(authorization: str | None, campus_id: int, action: str, roles: tuple[str, ...] | None = None):
    """テナントの情報を扱うすべての API で、サーバー側で所属校を照合する（既定は拒否）。

    roles を渡した操作は、所属校が一致しても、その役割の利用者にだけ許す（操作単位の最小権限）。
    監査ログの「許可」は認可判定の結果であり、その後の処理の成否ではない。
    """
    user = current_user(authorization)
    if user is None:
        audit(None, campus_id, action, "denied_unauthenticated")
        raise HTTPException(status_code=401, detail="authentication_required")
    if user["campus_id"] != campus_id:
        # 他校・存在しない学校は同じ 404 にして、学校 ID の有無を推測させない
        audit(user, campus_id, action, "denied_cross_tenant")
        raise HTTPException(status_code=404, detail="not_found")
    if roles is not None and user["role"] not in roles:
        # 自校でも、この操作を許されていない役割（教員など）は 403
        audit(user, campus_id, action, "denied_role")
        raise HTTPException(status_code=403, detail="forbidden_role")
    audit(user, campus_id, action, "allowed")
    return user


PAGE_STYLE = "<style>body{font-family:sans-serif;max-width:720px;margin:2em auto;line-height:1.6}</style>"


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM campuses").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "campuses_seeded": n}


@app.get("/", response_class=HTMLResponse)
def index():
    return f"""<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>デモ学習管理システム</title>{PAGE_STYLE}</head>
<body><h1>デモ学習管理システム（教材用・架空）</h1>
<form id="login"><label>ログインID <input name="email"></label><br>
<label>パスワード <input name="password" type="password"></label><br><button>ログイン</button></form>
<p><a href="/trial">体験用アカウントのご案内</a></p>
<script>
document.getElementById('login').addEventListener('submit', async (ev) => {{
  ev.preventDefault();
  const f = new FormData(ev.target);
  const r = await fetch('/api/login', {{method: 'POST', headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify({{email: f.get('email'), password: f.get('password')}})}});
  if (!r.ok) {{ alert('ログインできませんでした'); return; }}
  sessionStorage.setItem('lab_token', (await r.json()).token);
  location.href = '/app';
}});
</script></body></html>"""


@app.get("/trial", response_class=HTMLResponse)
def trial_page():
    # 修正（運用）：共通アカウントの情報は一般に公開しない
    return f"""<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>体験用アカウントのご案内</title>{PAGE_STYLE}</head>
<body><h1>体験用アカウントのご案内</h1>
<p>体験用の共通アカウントの公開は終了しました。体験をご希望の方には、本番と分けた体験環境のアカウントを個別にお送りします（教材上の想定）。</p>
<p><a href="/">ログイン画面へ</a></p></body></html>"""


@app.get("/app", response_class=HTMLResponse)
def app_page():
    # 画面は /api/me の campus_id（自校）だけを使って表示する。
    # 画面の絞り込みには頼らず、サーバー側の API でも所属校を照合する（authorize_campus）。
    return f"""<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>自校の情報</title>{PAGE_STYLE}</head>
<body><h1>自校の情報</h1><div id="campus"></div><h2>教員</h2><ul id="teachers"></ul>
<script>
(async () => {{
  const h = {{Authorization: 'Bearer ' + sessionStorage.getItem('lab_token')}};
  const me = await (await fetch('/api/me', {{headers: h}})).json();
  const c = await (await fetch('/api/campuses/' + me.campus_id, {{headers: h}})).json();
  document.getElementById('campus').textContent = c.campus_name + '（代表者：' + c.representative_name + '）';
  const t = await (await fetch('/api/campuses/' + me.campus_id + '/teachers', {{headers: h}})).json();
  for (const x of t.teachers) {{
    const li = document.createElement('li'); li.textContent = x.full_name + '（' + x.nickname + '）';
    document.getElementById('teachers').appendChild(li);
  }}
}})();
</script></body></html>"""


@app.post("/api/login")
def login(body: LoginBody):
    with db() as conn:
        row = conn.execute(
            "SELECT user_id FROM lab_users "
            "WHERE email = %s AND is_active AND password_hash = crypt(%s, password_hash)",
            (body.email, body.password),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=401, detail="invalid_credentials")
        token = secrets.token_urlsafe(24)
        conn.execute(
            "INSERT INTO user_sessions (session_token, user_id) VALUES (%s, %s)",
            (token, row["user_id"]),
        )
    return {"token": token}


@app.post("/api/logout")
def logout(authorization: str | None = Header(default=None)):
    require_login(authorization)
    with db() as conn:
        conn.execute(
            "UPDATE user_sessions SET revoked_at = now() WHERE session_token = %s AND revoked_at IS NULL",
            (bearer_token(authorization),),
        )
    return {"status": "logged_out"}


@app.get("/api/me")
def me(authorization: str | None = Header(default=None)):
    user = require_login(authorization)
    return {
        "user_id": user["user_id"],
        "display_name": user["display_name"],
        "campus_id": user["campus_id"],
        "role": user["role"],
    }


@app.get("/api/campuses/{campus_id}")
def campus_profile(campus_id: int, authorization: str | None = Header(default=None)):
    user = authorize_campus(authorization, campus_id, "read_profile")
    with db() as conn:
        row = conn.execute(
            "SELECT campus_id, campus_name, representative_name, address, phone FROM campuses WHERE campus_id = %s",
            (user["campus_id"],),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="not_found")
    return row


@app.get("/api/campuses/{campus_id}/teachers")
def campus_teachers(campus_id: int, authorization: str | None = Header(default=None)):
    user = authorize_campus(authorization, campus_id, "read_teachers")
    with db() as conn:
        rows = conn.execute(
            "SELECT teacher_id, full_name, name_kana, nickname, email FROM campus_teachers "
            "WHERE campus_id = %s ORDER BY teacher_id",
            (user["campus_id"],),
        ).fetchall()
    return {"campus_id": user["campus_id"], "teachers": rows}


@app.put("/api/campuses/{campus_id}")
def update_campus(campus_id: int, body: CampusUpdate, authorization: str | None = Header(default=None)):
    # 学校情報の更新は自校の管理者だけ（教員は自校でも更新できない）
    user = authorize_campus(authorization, campus_id, "update_profile", roles=("campus_admin",))
    fields = body.model_dump(exclude_none=True)
    if not fields:
        raise HTTPException(status_code=400, detail="no_fields")
    with db() as conn:
        row = conn.execute(
            "UPDATE campuses SET representative_name = COALESCE(%s, representative_name), "
            "address = COALESCE(%s, address), phone = COALESCE(%s, phone), "
            "updated_at = now(), updated_by = %s WHERE campus_id = %s "
            "RETURNING campus_id, campus_name, representative_name, address, phone",
            (body.representative_name, body.address, body.phone, user["user_id"], user["campus_id"]),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="not_found")
    return row
