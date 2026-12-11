-- 教材用の「本番DB」（架空データのみ）。脆弱な構成（main ブランチ）。
-- 本番 portal と検証 preview が、同じロール lab_app・同じ資格情報でこのDBにつながる。

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

-- 決済システムの利用者（架空）
CREATE TABLE lab_customers (
    customer_id   integer PRIMARY KEY,
    merchant_code text NOT NULL,
    full_name     text NOT NULL,
    email         text NOT NULL,
    phone         text NOT NULL,
    address       text NOT NULL
);

INSERT INTO lab_customers (customer_id, merchant_code, full_name, email, phone, address) VALUES
    (1001, 'MC-0001', '山田 太郎', 'taro.yamada@example.invalid',   '090-0000-0011', '東京都サンプル区1-1-1'),
    (1002, 'MC-0001', '佐藤 花子', 'hanako.sato@example.invalid',   '090-0000-0012', '東京都サンプル区2-2-2'),
    (1003, 'MC-0002', '鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0013', '東京都サンプル区3-3-3');

-- 職員用管理画面のアカウント（トークンは SHA-256 で保存）
CREATE TABLE lab_staff_accounts (
    staff_id     integer PRIMARY KEY,
    login_name   text UNIQUE NOT NULL,
    display_name text NOT NULL,
    token_sha256 text NOT NULL,
    is_active    boolean NOT NULL,
    expires_at   timestamptz,
    note         text
);

INSERT INTO lab_staff_accounts (staff_id, login_name, display_name, token_sha256, is_active, expires_at, note) VALUES
    (1, 'ops_sato', '運用 担当A（架空）',
        encode(sha256(convert_to('tok_staff_ops_sato', 'UTF8')), 'hex'), TRUE, NULL,
        '本番・検証の両方で使う運用担当'),
    (2, 'qa_temp', 'リリース前確認用の一時アカウント（架空）',
        encode(sha256(convert_to('tok_staff_qa_temp', 'UTF8')), 'hex'), FALSE, '2026-09-30 00:00:00+09',
        'リリース前の確認のために作り、確認の後に無効化した'),
    (3, 'ext_audit', '外部委託の確認担当（架空）',
        encode(sha256(convert_to('tok_staff_ext_audit', 'UTF8')), 'hex'), TRUE, '2026-06-30 00:00:00+09',
        '有効のまま、委託期間（有効期限）が切れた');

-- 管理画面へのアクセスの記録（教材独自）
CREATE TABLE lab_security_events (
    event_id   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    env        text NOT NULL,
    event_kind text NOT NULL,
    actor      text,
    path       text NOT NULL,
    decision   text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- 不審なアクセスの急増を知らせるアラート（教材独自。main では何も書き込まれない）
CREATE TABLE lab_security_alerts (
    alert_id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    env            text NOT NULL,
    alert_kind     text NOT NULL,
    event_count    integer NOT NULL,
    window_seconds integer NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);

-- アプリのロールに、全テーブルの読み書き・削除を許している（本番と検証で共用）
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lab_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO lab_app;
