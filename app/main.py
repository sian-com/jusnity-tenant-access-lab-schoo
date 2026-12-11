"""教材用の架空マルチテナント学習管理システム（vulnerable-main）。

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
VARIANT = "vulnerable-main"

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
        # 脆弱：セッションの失効（revoked_at）も、アカウントの停止（is_active）も見ていない
        return conn.execute(
            "SELECT u.user_id, u.email, u.campus_id, u.role, u.display_name "
            "FROM user_sessions s JOIN lab_users u ON u.user_id = s.user_id "
            "WHERE s.session_token = %s",
            (token,),
        ).fetchone()


def require_login(authorization: str | None):
    user = current_user(authorization)
    if user is None:
        raise HTTPException(status_code=401, detail="authentication_required")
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
    # 脆弱（運用）：複数の人が同じ ID・パスワードで入れる共通アカウントの情報を一般に公開している
    return f"""<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>体験用アカウントのご案内</title>{PAGE_STYLE}</head>
<body><h1>体験用アカウントのご案内</h1>
<p>どなたでも、次の共通アカウントでログインしてお試しいただけます。</p>
<dl><dt>ログインID</dt><dd>trial@example.invalid</dd><dt>パスワード</dt><dd>trial-demo-pass</dd></dl>
<p><a href="/">ログイン画面へ</a></p></body></html>"""


@app.get("/app", response_class=HTMLResponse)
def app_page():
    # 画面は /api/me の campus_id（自校）だけを使って表示する。
    # ただしサーバー側の API は、ここで渡す campus_id が自校かどうかを確かめていない。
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
    require_login(authorization)
    # 脆弱：ログインしているかだけを見て、campus_id がログイン利用者の所属校かを照合していない
    with db() as conn:
        row = conn.execute(
            "SELECT campus_id, campus_name, representative_name, address, phone FROM campuses WHERE campus_id = %s",
            (campus_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="not_found")
    return row


@app.get("/api/campuses/{campus_id}/teachers")
def campus_teachers(campus_id: int, authorization: str | None = Header(default=None)):
    require_login(authorization)
    # 脆弱：同上（所属校の照合が無い）
    with db() as conn:
        rows = conn.execute(
            "SELECT teacher_id, full_name, name_kana, nickname, email FROM campus_teachers "
            "WHERE campus_id = %s ORDER BY teacher_id",
            (campus_id,),
        ).fetchall()
    return {"campus_id": campus_id, "teachers": rows}


@app.put("/api/campuses/{campus_id}")
def update_campus(campus_id: int, body: CampusUpdate, authorization: str | None = Header(default=None)):
    user = require_login(authorization)
    # 脆弱：書き換えでも所属校の照合が無い
    fields = body.model_dump(exclude_none=True)
    if not fields:
        raise HTTPException(status_code=400, detail="no_fields")
    with db() as conn:
        row = conn.execute(
            "UPDATE campuses SET representative_name = COALESCE(%s, representative_name), "
            "address = COALESCE(%s, address), phone = COALESCE(%s, phone), "
            "updated_at = now(), updated_by = %s WHERE campus_id = %s "
            "RETURNING campus_id, campus_name, representative_name, address, phone",
            (body.representative_name, body.address, body.phone, user["user_id"], campus_id),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="not_found")
    return row
