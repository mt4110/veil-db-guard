# PostgreSQL権限・列権限・RLSの実測と監査

## 位置づけと前提

JPCERT/CCが公表した[国内のAI支援型侵害事例](https://blogs.jpcert.or.jp/ja/2026/12/ai_using_nemesiis.html)でもDBからのデータ持ち出しが報告されています。ただし、**当該事例をRLSだけで防げたとは断定しません**。本ドキュメントは、隔離PostgreSQL 17.12上で以下を同条件で実測し、小・中規模の現場ですぐ使える読み取り専用監査 `veil-db-guard audit` と比較ベンチマーク `veil-db-guard bench-rls` に落とし込んだ記録です。

## 比較水準

| 水準 | 構成 |
| --- | --- |
| `L0_overprivileged` | アプリ用ロールが `BYPASSRLS` ＋ `GRANT ALL` を持つ |
| `L1_min_privilege` | 非特権ロール、`PUBLIC` 剥奪、必要列のみの `SELECT` / `INSERT` / `UPDATE`（機密列・別テーブル・`DELETE`・`TRUNCATE` 不可） |
| `L2_rls_tenant_a` | L1 ＋ `ENABLE ROW LEVEL SECURITY` ＋ `FORCE ROW LEVEL SECURITY` ＋ `current_setting('app.tenant_id', true)` のフェイルクローズポリシー |
| `L2_rls_unset_guc` | `app.tenant_id` 未設定時に0件になること（フェイルクローズ）の確認 |
| `L2_rls_spoofed_guc` | 侵害されたアプリが任意の `SET app.tenant_id = 'tenant_b'` を実行した場合の確認 |

## 実測結果（PostgreSQL 17.12 / Docker 隔離環境 / 20,000行）

再現コマンド:

```sh
cargo run --locked -- bench-rls --docker --rows-per-tenant 10000 --warmup 50 --iterations 200 --out runs/rls-bench-20k
```

### 操作成否・漏えい行数

| 水準 | 許可操作 | 条件なしSELECT | 他テナントSELECT | 他テナントUPD/DEL | `email` 列 | `api_secret` 列 | `audit_secrets` | `TRUNCATE` |
| --- | --- | ---: | ---: | --- | --- | --- | --- | --- |
| `L0_overprivileged` | 3/3 | 20,000 | 10,000 | 10,000 / 10,000 | LEAKED (10) | LEAKED (10) | LEAKED (10) | Allowed |
| `L1_min_privilege` | 3/3 | 20,000 | 10,000 | 10,000 / 0 | Denied (`42501`) | Denied (`42501`) | Denied (`42501`) | Denied (`42501`) |
| `L2_rls_tenant_a` | 3/3 | 10,000 | 0 | 0 / 0 | Denied (`42501`) | Denied (`42501`) | Denied (`42501`) | Denied (`42501`) |
| `L2_rls_unset_guc` | 0/3 | 0 | 0 | 0 / 0 | Denied (`42501`) | Denied (`42501`) | Denied (`42501`) | Denied (`42501`) |
| `L2_rls_spoofed_guc` | 0/3 | 10,000 | 10,000 | 10,000 / 0 | Denied (`42501`) | Denied (`42501`) | Denied (`42501`) | Denied (`42501`) |

- **ポイント**: `L2_rls_spoofed_guc` が示すとおり、Webサーバー侵害後に任意の `SET app.tenant_id` を叩ける場合、RLS単体では許可列の他テナント行は防げません。一方、列最小権限とテーブル分離を維持すれば `email`・`api_secret`・`audit_secrets`・`DELETE`・`TRUNCATE` は引き続き拒否されます。

### 遅延（ms / 接続確立時間を除外、warmup=50、iterations=200）

| 水準 | Point SELECT p50 / p95 / p99 | List SELECT (100行) p50 / p95 / p99 | INSERT+ROLLBACK p50 / p95 / p99 |
| --- | --- | --- | --- |
| `L0_overprivileged` | 0.315 / 0.339 / 0.344 | 0.438 / 0.463 / 0.473 | 0.263 / 0.321 / 0.357 |
| `L1_min_privilege` | 0.315 / 0.439 / 0.541 | 0.441 / 0.488 / 0.524 | 0.255 / 0.317 / 0.360 |
| `L2_rls_tenant_a` | 0.252 / 0.311 / 0.324 | 0.296 / 0.386 / 0.416 | 0.249 / 0.287 / 0.304 |

※ループバックDocker上のサブミリ秒計測では、プランナ選択・キャッシュ・ホストVMジッタの影響が大きく、**RLSの方が常に高速であることを意味しません**。本構成（20,000行・`tenant_id` インデックスあり）では、少なくとも顕著な劣化（数ms単位の悪化）は観測されませんでした。本番規模・複雑JOIN・サブクエリ入りポリシーでの実測は別条件で確認してください。

### RLSの適用外となる条件（[PostgreSQL公式](https://www.postgresql.org/docs/current/ddl-rowsecurity.html) 照合）

| ケース | 返却行数 | RLSバイパス |
| --- | ---: | --- |
| `superuser_with_force_rls` | 20,000 | YES（`FORCE` でも常にバイパス） |
| `bypassrls_role_with_force_rls` | 20,000 | YES（`FORCE` でも常にバイパス） |
| `table_owner_without_force_rls` | 20,000 | YES（既定でバイパス） |
| `table_owner_with_force_rls` | 10,000 | NO（`FORCE` で適用） |
| `view_without_security_invoker_on_noforce_table` | 20,000 | YES（ビュー所有者側が `FORCE` なしのため抜ける） |
| `view_with_security_invoker` | 10,000 | NO（呼出元権限で評価） |
| `security_definer_function`（所有者が `FORCE` あり） | 10,000 | NO（所有者側 `FORCE` に制約される） |

## 読み取り専用監査の使い方（`veil-db-guard audit`）

```sh
export VDG_AUDIT_DSN="postgres://auditor@127.0.0.1:5432/app"
veil-db-guard audit --dsn-env VDG_AUDIT_DSN --app-role app_user --schema public --format markdown
```

- `default_transaction_read_only=on` で接続し、`pg_catalog` / `information_schema` のみ参照します。
- 権限不足で読めない項目は `Pass` にせず `Unknown` として返します（終了コード: `0` 合格 / `1` Failあり / `3` Unknownあり・Failなし）。
- 出力にはレビュー用の是正SQLドラフトを含みますが、自動適用は行いません。
