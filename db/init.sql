-- 運用鍵の有効範囲ラボ（教材用・架空データのみ）の初期データ。
-- 実在の鍵・パスワード・メールアドレスは含まない。鍵の値はすべて教材用のダミー。

CREATE ROLE ops_app LOGIN PASSWORD 'ops_app_demo_pass';

-- 運用鍵の台帳（発行した鍵の記録）。鍵そのものは保存せず、SHA-256 の値だけを持つ
CREATE TABLE ops_keys (
    key_id     text PRIMARY KEY,
    key_hash   text NOT NULL UNIQUE,
    label      text NOT NULL,
    scope      text NOT NULL,              -- 鍵を使ってよいサービス（'*' は全サービス）
    status     text NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- 各サービス（模擬のホスト）が受け入れる鍵の一覧
CREATE TABLE host_authorized_keys (
    service  text NOT NULL,
    key_hash text NOT NULL,
    added_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (service, key_hash)
);

-- 取得の記録
CREATE TABLE access_log (
    id              bigserial PRIMARY KEY,
    at              timestamptz NOT NULL DEFAULT now(),
    service         text NOT NULL,
    role            text NOT NULL,
    object_id       text NOT NULL,
    key_fingerprint text,
    outcome         text NOT NULL
);

-- 架空のメールアカウント
CREATE TABLE mail_accounts (
    address        text PRIMARY KEY,
    display_name   text NOT NULL,
    password_store text NOT NULL,
    scheme         text NOT NULL,           -- 'plain'（そのまま）または 'sha256'（ソルトなしの SHA-256）
    must_reset     boolean NOT NULL DEFAULT false,
    updated_at     timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE, DELETE ON ops_keys, host_authorized_keys, access_log, mail_accounts TO ops_app;
GRANT USAGE, SELECT ON SEQUENCE access_log_id_seq TO ops_app;

-- 運用管理用の鍵（教材で最初から渡す架空の鍵）。filter の運用作業のために渡した鍵だが、
-- 台帳の有効範囲は '*'（全サービス）で、全サービスの受け入れ一覧に入っている
INSERT INTO ops_keys (key_id, key_hash, label, scope, status) VALUES
    ('k-0001', encode(sha256('opk-mgmt-demo-7f3a'::bytea), 'hex'), '運用管理用の鍵（filter の運用作業用として渡した鍵）', '*', 'active'),
    ('k-0002', encode(sha256('opk-retired-demo-2c19'::bytea), 'hex'), '以前の share 用の鍵（失効済み）', 'share', 'revoked');

INSERT INTO host_authorized_keys (service, key_hash)
SELECT s, encode(sha256('opk-mgmt-demo-7f3a'::bytea), 'hex')
FROM unnest(ARRAY['mailbox', 'filter', 'share', 'archive', 'backup']) AS s;

-- 台帳では失効済みだが、share の受け入れ一覧に残っている鍵
INSERT INTO host_authorized_keys (service, key_hash) VALUES
    ('share', encode(sha256('opk-retired-demo-2c19'::bytea), 'hex'));

-- 台帳に無い鍵（台帳を通さずに受け入れ一覧へ入った鍵の見本）
INSERT INTO host_authorized_keys (service, key_hash) VALUES
    ('filter', encode(sha256('opk-stray-demo-9e04'::bytea), 'hex'));

-- 架空のメールアカウント（パスワードの保存形式が混在している）
INSERT INTO mail_accounts (address, display_name, password_store, scheme) VALUES
    ('yamada@example.invalid', '山田 太郎', 'Lab-Plain-Pass-01', 'plain'),
    ('sato@example.invalid', '佐藤 花子', encode(sha256('Lab-Weak-Pass-02'::bytea), 'hex'), 'sha256'),
    ('suzuki@example.invalid', '鈴木 一郎', encode(sha256('Lab-Weak-Pass-03'::bytea), 'hex'), 'sha256');
