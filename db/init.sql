-- 教材用の架空マルチテナント学習管理システム（hardened-solution）
-- 学校（テナント）を campus と呼ぶ。データはすべて架空。
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE campuses (
    campus_id           INTEGER PRIMARY KEY,
    campus_name         TEXT NOT NULL,
    representative_name TEXT NOT NULL,
    address             TEXT NOT NULL,
    phone               TEXT NOT NULL,
    is_trial_tenant     BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by          INTEGER
);

CREATE TABLE campus_teachers (
    teacher_id INTEGER PRIMARY KEY,
    campus_id  INTEGER NOT NULL REFERENCES campuses(campus_id),
    full_name  TEXT NOT NULL,
    name_kana  TEXT NOT NULL,
    nickname   TEXT NOT NULL,
    email      TEXT NOT NULL
);

CREATE TABLE lab_users (
    user_id       INTEGER PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    campus_id     INTEGER NOT NULL REFERENCES campuses(campus_id),
    role          TEXT NOT NULL CHECK (role IN ('campus_admin', 'teacher', 'trial_shared')),
    display_name  TEXT NOT NULL,
    is_active     BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE user_sessions (
    session_token TEXT PRIMARY KEY,
    user_id       INTEGER NOT NULL REFERENCES lab_users(user_id),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at    TIMESTAMPTZ
);

-- テナントの情報を扱う API の許可・拒否を記録する（個人情報・トークンは入れない）
CREATE TABLE access_audit_logs (
    log_id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_user_id    INTEGER,
    actor_campus_id  INTEGER,
    target_campus_id INTEGER,
    action           TEXT NOT NULL,
    decision         TEXT NOT NULL
);

INSERT INTO campuses (campus_id, campus_name, representative_name, address, phone, is_trial_tenant) VALUES
    (101, 'サンプル第一学園', '例田 誠',   '東京都サンプル区一丁目1-1', '090-0000-0001', FALSE),
    (102, 'サンプル第二学園', '見本 優子', '東京都サンプル区二丁目2-2', '090-0000-0002', FALSE),
    (103, 'サンプル第三学園', '架空 剛',   '東京都サンプル区三丁目3-3', '090-0000-0003', FALSE),
    (900, '体験用デモ学園',   'デモ 代表', '東京都サンプル区九丁目9-9', '090-0000-0090', TRUE);

INSERT INTO campus_teachers (teacher_id, campus_id, full_name, name_kana, nickname, email) VALUES
    (1, 101, '例田 太郎', 'れいだ たろう', 'たろう先生', 'taro.reida@example.invalid'),
    (2, 101, '例田 花子', 'れいだ はなこ', 'はな先生',   'hanako.reida@example.invalid'),
    (3, 102, '見本 一郎', 'みほん いちろう', 'いっちー', 'ichiro.mihon@example.invalid'),
    (4, 102, '見本 美咲', 'みほん みさき', 'みさき先生', 'misaki.mihon@example.invalid'),
    (5, 103, '架空 健太', 'かくう けんた', 'けんた先生', 'kenta.kakuu@example.invalid'),
    (6, 103, '架空 彩',   'かくう あや', 'あや先生',   'aya.kakuu@example.invalid');

-- 修正（アカウント層）：体験用の共通アカウント（user_id 9）は停止した（is_active = FALSE）。
-- 公開ページ /trial からもログイン情報を削除済み。
INSERT INTO lab_users (user_id, email, password_hash, campus_id, role, display_name, is_active) VALUES
    (1, 'admin-a@example.invalid',   crypt('demo-pass-admin-a',   gen_salt('bf', 6)), 101, 'campus_admin', 'サンプル第一学園 管理者', TRUE),
    (2, 'teacher-a@example.invalid', crypt('demo-pass-teacher-a', gen_salt('bf', 6)), 101, 'teacher',      'サンプル第一学園 教員',   TRUE),
    (3, 'admin-b@example.invalid',   crypt('demo-pass-admin-b',   gen_salt('bf', 6)), 102, 'campus_admin', 'サンプル第二学園 管理者', TRUE),
    (4, 'admin-c@example.invalid',   crypt('demo-pass-admin-c',   gen_salt('bf', 6)), 103, 'campus_admin', 'サンプル第三学園 管理者', TRUE),
    (9, 'trial@example.invalid',     crypt('trial-demo-pass',     gen_salt('bf', 6)), 900, 'trial_shared', '体験用共通アカウント',   FALSE);

-- 共通アカウントで以前からログインしたままのセッション。停止と同時に失効させる（全員ログアウトに相当）
INSERT INTO user_sessions (session_token, user_id, revoked_at) VALUES
    ('sess-trial-preexisting-0001', 9, now());

CREATE ROLE lms_app LOGIN PASSWORD 'lms_app_demo_pass';
-- 修正（最小権限）：アプリ用ロールには必要な操作だけを許す
GRANT SELECT ON campuses, campus_teachers, lab_users TO lms_app;
GRANT UPDATE (representative_name, address, phone, updated_at, updated_by) ON campuses TO lms_app;
GRANT SELECT, INSERT ON user_sessions TO lms_app;
GRANT UPDATE (revoked_at) ON user_sessions TO lms_app;
-- 監査ログは追記だけ（参照・更新・削除はできない）
GRANT INSERT ON access_audit_logs TO lms_app;
