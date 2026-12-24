# 小・中規模PostgreSQL向けガード運用ガイド（G0–G4）

既存のPostgreSQLデータベースを移し替えず、**5分で現状診断→退行ゲート化→是正SQLレビュー**まで回すための手順です。Pythonは不要です。

## 1. まず現状を読み取り専用で診断する（G2）

```sh
export VDG_DSN="postgres://auditor@127.0.0.1:5432/app"
veil-db-guard audit \
  --dsn-env VDG_DSN \
  --app-role app_user \
  --schema public \
  --out runs/audit-initial \
  --emit-sql runs/audit-initial/hardening.sql
```

- `default_transaction_read_only=on` で接続し、`pg_catalog` / `information_schema` のみ参照します（顧客データの行は読みません）。
- `--emit-sql` はレビュー用の `BEGIN; ... COMMIT;` ドラフトを出力するだけで、DBへ自動適用しません。ドライラン時は末尾の `COMMIT;` を `ROLLBACK;` に変えて確認します。
- 終了コード: `0` 合格 / `1` Failあり / `3` Unknownあり（権限不足で読めないカタログを `Pass` にしません）。

### 検査項目（10カテゴリ）

1. `role_elevated_attrs` — 直接・継承を含む `SUPERUSER` / `BYPASSRLS` / `CREATEROLE` / `CREATEDB` / `REPLICATION`
2. `public_schema_create` — 対象スキーマでの `PUBLIC` への `CREATE` 権限
3. `table_ownership` / `rls_disabled` / `rls_not_forced` / `rls_no_policies` — 所有者とRLS/`FORCE`/ポリシー有無
4. `rls_permissive_true` — `PERMISSIVE` な `USING (true)` / `WITH CHECK (true)`
5. `rls_guc_hygiene` — `current_setting(..., false)`（未設定で例外）や `NULLIF(..., '')` 抜きの `current_setting(..., true)`
6. `excessive_table_privileges` — `PUBLIC` 権限、アプリロールの `TRUNCATE` / `DELETE` / `TRIGGER`
7. `default_privileges_risky` — `pg_default_acl` による将来テーブルへの `PUBLIC` / `TRUNCATE` / `DELETE` 自動付与
8. `view_security_invoker` — `security_invoker = true` がないビュー
9. `security_definer_functions` — `search_path` 未固定または `PUBLIC` / アプリロールから実行可能な `SECURITY DEFINER` 関数
10. `sensitive_column_exposure_heuristic` / `session_row_security` — 機密候補列の `SELECT` 露出（ヒューリスティック）および `row_security` 設定

## 2. 既存負債を抱えたまま今日からCIに入れる（G3/G4）

既存の全テーブルを直してから導入しようとすると止まりがちです。`--baseline` で**新規の退行だけCIで止める**構成を推奨します。

```sh
# 1. 初回結果をベースラインとして保存（レビューしてリポジトリ管理）
cp runs/audit-initial/audit.json .veil/baseline-audit.json

# 2. PR・マイグレーション後に差分判定（新規Failなら終了コード1、新規Unknownなら3）
veil-db-guard audit \
  --dsn-env VDG_DSN \
  --policy examples/pg-audit-policy.yaml \
  --baseline .veil/baseline-audit.json \
  --out runs/audit-pr
```

意図的な例外は [examples/pg-audit-policy.yaml](../examples/pg-audit-policy.yaml) の形式で `reason` 付きで宣言します。例外はレポートから消えず、理由付きの `PASS` 行として残ります。CIテンプレートは [examples/ci/pg-guard.yml](../examples/ci/pg-guard.yml) を参照してください。

## 3. マイグレーション後の接続保護と権限・RLSを一括確認する（G3）

```sh
veil-db-guard verify-migration \
  --socket-dir "$SOCKET_DIR" --port "$PORT" \
  --database app --user app_user \
  --change-id "$CHANGE_ID" --seed-version 1 --run-marker "$MARKER" \
  --with-audit --audit-user auditor --app-role app_user --schema public \
  --policy examples/pg-audit-policy.yaml \
  --baseline .veil/baseline-audit.json \
  --out runs/verify-migration
```

正規Unixソケットでのシード照合・禁止TCP接続の明示HBA拒否に加えて、権限・RLS監査（またはベースライン退行判定）の結果を `migration-verify.json` / `audit.json` / `audit.md` に保存します。

## 4. 隔離PostgreSQLで権限・RLSの効果と遅延を実測する（G1）

```sh
veil-db-guard bench-rls --docker --rows-per-tenant 500 --out runs/rls-bench
```

実測結果と設計の詳細は [pg-audit-and-rls-bench.md](pg-audit-and-rls-bench.md) を参照してください。
