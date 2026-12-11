-- 教材用の架空マルチテナント学習管理システム（vulnerable-main）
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

-- 監査用テーブルは用意されているが、main のアプリは何も記録していない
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
    (101, 'サンプル第一学園', '高橋 誠',   '東京都サンプル区一丁目1-1', '090-0000-0001', FALSE),
    (102, 'サンプル第二学園', '田中 優子', '東京都サンプル区二丁目2-2', '090-0000-0002', FALSE),
    (103, 'サンプル第三学園', '小林 剛',   '東京都サンプル区三丁目3-3', '090-0000-0003', FALSE),
    (900, '体験用デモ学園',   'デモ 代表', '東京都サンプル区九丁目9-9', '090-0000-0090', TRUE);

INSERT INTO campus_teachers (teacher_id, campus_id, full_name, name_kana, nickname, email) VALUES
    (1, 101, '山田 太郎', 'やまだ たろう', 'やまちゃん', 'taro.yamada@example.invalid'),
    (2, 101, '佐藤 花子', 'さとう はなこ', 'はな先生',   'hanako.sato@example.invalid'),
    (3, 102, '鈴木 一郎', 'すずき いちろう', 'いっちー', 'ichiro.suzuki@example.invalid'),
    (4, 102, '伊藤 美咲', 'いとう みさき', 'みさき先生', 'misaki.ito@example.invalid'),
    (5, 103, '渡辺 健太', 'わたなべ けんた', 'けんた先生', 'kenta.watanabe@example.invalid'),
    (6, 103, '中村 彩',   'なかむら あや', 'あや先生',   'aya.nakamura@example.invalid');

-- 体験用の共通アカウント（user_id 9）は、本番の利用校と同じ環境・同じデータベースにある。
-- そのログイン情報は公開ページ /trial に掲載されている（main の構成）。
INSERT INTO lab_users (user_id, email, password_hash, campus_id, role, display_name, is_active) VALUES
    (1, 'admin-a@example.invalid',   crypt('demo-pass-admin-a',   gen_salt('bf', 6)), 101, 'campus_admin', 'サンプル第一学園 管理者', TRUE),
    (2, 'teacher-a@example.invalid', crypt('demo-pass-teacher-a', gen_salt('bf', 6)), 101, 'teacher',      'サンプル第一学園 教員',   TRUE),
    (3, 'admin-b@example.invalid',   crypt('demo-pass-admin-b',   gen_salt('bf', 6)), 102, 'campus_admin', 'サンプル第二学園 管理者', TRUE),
    (4, 'admin-c@example.invalid',   crypt('demo-pass-admin-c',   gen_salt('bf', 6)), 103, 'campus_admin', 'サンプル第三学園 管理者', TRUE),
    (9, 'trial@example.invalid',     crypt('trial-demo-pass',     gen_salt('bf', 6)), 900, 'trial_shared', '体験用共通アカウント',   TRUE);

-- 共通アカウントで以前からログインしたままのセッション（第三者が持っているかもしれない）
INSERT INTO user_sessions (session_token, user_id) VALUES
    ('sess-trial-preexisting-0001', 9);

CREATE ROLE lms_app LOGIN PASSWORD 'lms_app_demo_pass';
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lms_app;
