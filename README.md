# Veil DB Guard

[English](README_EN.md)

**PostgreSQLやMySQLを運用する開発者・運用担当者向けのCLIです。** 接続を守るために入れた設定が、実際の接続に効いているかを確かめられます。

たとえば、アプリは許可された経路で接続でき、禁止した直通経路からは接続できない状態を確認したいとします。Veil DB Guardは、正規経路の成功と禁止経路の拒否を別々に評価します。禁止経路がタイムアウトしただけなら `Unknown` を残します。設定変更が受け付けられた時点と、保護が効いたと確認できた時点を分けるので、変更後に作業を終えられるかを証拠から判断できます。

Veil DB Guardは既存DBと組み合わせて使います。DBのホスティングや通信の中継は行いません。計画を作るだけでは、DBやクラウドの設定は変わりません。

## すぐ試す

rustupでRustを使える状態にして、リポジトリのルートで実行します。Pythonは不要です。

### 1. 隔離PostgreSQLで権限・列権限・RLSを実測する

使い捨てのPostgreSQL 17コンテナ（`127.0.0.1` のみ公開・終了時に自動削除）で、過剰権限（L0）・テーブル／列最小権限（L1）・RLS追加（L2）・バイパス条件8種を比較します。

```sh
cargo run --locked -- bench-rls --docker --rows-per-tenant 500 --out runs/rls-bench
```

### 2. 既存PostgreSQLを読み取り専用で監査する

DB設定を変更せず、顧客データの行も読まずに `pg_catalog` だけから危険なロール属性・テーブル所有・`PUBLIC`/過剰権限・RLS/FORCE漏れ・`security_invoker` なしビュー・`SECURITY DEFINER` 関数・機密候補列の露出を検出し、是正SQLドラフトを出します。

```sh
export VDG_DSN="postgres://readonly_auditor@127.0.0.1:5432/app"
# 初回診断＋レビュー用是正SQLドラフト出力
cargo run --locked -- audit --dsn-env VDG_DSN --app-role app_user --out runs/audit --emit-sql runs/audit/hardening.sql

# 既存負債をベースライン化し、CIでは新規退行だけ止める
cargo run --locked -- audit --dsn-env VDG_DSN --policy examples/pg-audit-policy.yaml --baseline .veil/baseline-audit.json
```

マイグレーション後検証との統合（`verify-migration --with-audit`）やCIテンプレートは [運用ガイド](docs/pg-guard-guide.md)、実測設計と結果は [PostgreSQL権限・RLS実測と監査](docs/pg-audit-and-rls-bench.md) を参照してください。

### 3. エージェント向け SQL ガード（`sql-guard`）

ローカル SQLite や生成 SQL に対して、破壊的 DDL/DML（`DROP` / `TRUNCATE` / `ATTACH` 等）、無制限 `SELECT`、許可外テーブル越境、入れ子サブクエリや未許可関数、`PRAGMA` 変更を Fail-Closed に検査・遮断できます。

```sh
# 静的検査（JSON 出力）
cargo run --locked -- sql-guard check \
  --policy ./sql-guard-policy.json \
  --sql "SELECT id, name FROM public.items LIMIT 20" --json

# SQLite authorizer / 実行上限付き実行（読み取り専用既定）
cargo run --locked -- sql-guard exec-sqlite \
  --db ./app.sqlite \
  --policy ./sql-guard-policy.json \
  --sql "SELECT id, name FROM items LIMIT 10" --json
```

ライブラリ利用時は、バインド変数（`?` / `$1`）を含むクエリを `execute_guarded_sqlite_with_params` でパラメータ個数厳格一致のうえ読み取り専用実行できます（`execute_guarded_sqlite` は未バインドプレースホルダを Fail-Closed 拒否します）。開発者向け読み取り専用 SQL（多段 `JOIN` / `WITH` CTE / ウィンドウ関数 / `json_extract` / ページネーション等）の誤検知ゼロ校正と攻撃遮断は `tests/lv64_dev_sql_fp_zero.rs` で回帰検証しています。

### 4. オフライン計画の生成（従来CLI）

クラウド資格情報なしでサンプル計画を作ることもできます。

```sh
mkdir -p runs
out="$(mktemp -d runs/quickstart.XXXXXX)"
cargo run --locked -- plan --config examples/local.yaml --sandbox --out "$out/plan"
cat "$out/plan/plan.json"
```

観測データの読み込みからレポートまで試す場合は、[ローカル実行手順](docs/local-usage.md)へ進んでください。

## 対応範囲と検証状況

対象バージョンは `v0.1.0` です。GCP Cloud SQL PostgreSQL、AWS RDS PostgreSQL／MySQLの限定構成に対応します。クラウド設定の変更には承認と `--allow-native-changes` が必要です。ローカル検証、過去の限定的なGCP実機試験、実クラウドでの未検証範囲は[対応表](docs/support-matrix.md)で確認できます。

観測用の接続は読み取り専用です。実DBでトランザクションを試す `probe` は、試験専用のスコープにスキーマやテーブルを作り、合成データを書き込みます。実行前に[接続試験の範囲](docs/probe-validation.md)を確認してください。

## レポートの読み方

以下は判定の説明用に作った例です。実環境で取得した結果は含みません。

| 確認項目 | 判定 | 根拠 |
| --- | --- | --- |
| 正規アプリの接続 | 合格 | 許可された経路で認証とSQL実行に成功 |
| 禁止した直通接続 | 不合格 | 禁止した経路から接続に成功 |
| 不許可IAM主体の接続 | Unknown | タイムアウトのみで拒否原因を確定できない |

マイグレーション後の使い方は、[ローカル検証用RunBook](docs/migration-verification-runbook.md)にまとめています。

## プロジェクト情報

- [使い方](docs/local-usage.md)と[設計・検証資料](docs/README.md)
- [コントリビューション](CONTRIBUTING.md)と[脆弱性の報告](SECURITY.md)
- [Apache-2.0ライセンス](LICENSE)と[ライセンスの案内](LICENSE.md)
