-- 教材用の「本番DB」（架空データのみ）。多層修正済みの構成（solution ブランチ）。
-- 本番 portal は lab_app、検証 preview は別の資格情報の lab_preview でつながる。

CREATE ROLE lab_app     LOGIN PASSWORD 'lab_app_demo_pass';
CREATE ROLE lab_preview LOGIN PASSWORD 'lab_preview_demo_pass';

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

-- 検証環境が読むのはマスク済みのビューだけ（氏名・メール・電話・住所の生の値を含まない）
CREATE VIEW lab_customers_masked AS
    SELECT customer_id,
           merchant_code,
           '検証用顧客' || customer_id                     AS display_name,
           'user' || customer_id || '@masked.example.invalid' AS email_masked,
           '090-0000-****'                                  AS phone_masked
    FROM lab_customers;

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
        'リリース前の確認のために作り、確認の後に無効化した');

-- 管理画面へのアクセスの記録（教材独自）
CREATE TABLE lab_security_events (
    event_id   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    env        text NOT NULL CHECK (env IN ('production', 'prerelease')),
    event_kind text NOT NULL,
    actor      text,
    path       text NOT NULL,
    decision   text NOT NULL CHECK (decision IN ('allowed', 'denied')),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- 不審なアクセスの急増を知らせるアラート（教材独自）
CREATE TABLE lab_security_alerts (
    alert_id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    env            text NOT NULL,
    alert_kind     text NOT NULL,
    event_count    integer NOT NULL,
    window_seconds integer NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);

-- 検知：同じ環境で60秒間に5回以上の認証失敗があれば、アラートを1件記録する。
-- 同じ環境のアラートが直近60秒にすでにあれば重ねて記録しない（通知の洪水を防ぐ）。
-- アプリのロールは記録の参照・削除ができないので、所有者（postgres）の権限で数える。
CREATE FUNCTION lab_detect_auth_failure_burst() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    n integer;
BEGIN
    IF NEW.decision <> 'denied' THEN
        RETURN NEW;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('lab_security_alerts:' || NEW.env));
    SELECT count(*) INTO n
      FROM lab_security_events
     WHERE env = NEW.env AND decision = 'denied' AND created_at > now() - interval '60 seconds';
    IF n >= 5 AND NOT EXISTS (
        SELECT 1 FROM lab_security_alerts
         WHERE env = NEW.env AND alert_kind = 'admin_auth_failure_burst'
           AND created_at > now() - interval '60 seconds'
    ) THEN
        INSERT INTO lab_security_alerts (env, alert_kind, event_count, window_seconds)
        VALUES (NEW.env, 'admin_auth_failure_burst', n, 60);
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION lab_detect_auth_failure_burst() FROM PUBLIC;

CREATE TRIGGER lab_security_events_detect
    AFTER INSERT ON lab_security_events
    FOR EACH ROW EXECUTE FUNCTION lab_detect_auth_failure_burst();

-- 最小権限：PUBLIC の既定の権限を外し、ロールごとに必要な列と操作だけを許す
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE CONNECT, TEMPORARY ON DATABASE lab_portal FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_portal TO lab_app, lab_preview;
GRANT USAGE ON SCHEMA public TO lab_app, lab_preview;

-- 本番 portal：顧客の参照、認証に要る列の参照、記録の追記だけ
GRANT SELECT ON lab_customers TO lab_app;
GRANT SELECT (login_name, token_sha256, is_active, expires_at) ON lab_staff_accounts TO lab_app;
GRANT INSERT (env, event_kind, actor, path, decision) ON lab_security_events TO lab_app;

-- 検証 preview：マスク済みビューの参照、認証に要る列の参照、記録の追記だけ（lab_customers には何の権限もない）
GRANT SELECT ON lab_customers_masked TO lab_preview;
GRANT SELECT (login_name, token_sha256, is_active, expires_at) ON lab_staff_accounts TO lab_preview;
GRANT INSERT (env, event_kind, actor, path, decision) ON lab_security_events TO lab_preview;
