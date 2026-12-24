# マイグレーション後の接続保護を確認する

検証環境へ変更を入れる開発者と、その変更を完了してよいか判断する運用担当者向けの手順です。マイグレーションとシード投入には普段のツールを使い、Veil DB Guardは変更後の接続を確認します。初期実装は、専用のローカルPostgreSQLでUnixソケットを正規経路、IPv4ループバックTCPを禁止経路として比較します。

## 確認の順序

1. 検証用PostgreSQLを選び、対象DB、適用する変更ID、合成シードの版、正規経路と禁止経路を記録する。
2. 既存のマイグレーションツールで適用し、合成シードを投入する。対象が想定と違う場合や、適用・投入に失敗した場合は停止する。
3. 正規アプリと同じ経路・主体から接続し、必要なSQLが成功することを確認する。
4. 禁止した直通経路の送信元から試し、接続の成否と、拒否された場合の根拠を記録する。
5. 適用・投入の結果と、両方の接続観測を同じ変更IDに関連付ける。変更前の観測や、別DB・別経路の観測は今回の判定に使わない。

## 作業を終える条件

| 観測結果 | 判定と対応 |
| --- | --- |
| 正規経路から必要なSQLが成功し、禁止経路の拒否を証拠で確認できた | 今回の確認範囲は合格。変更IDと証拠を残して作業を終える |
| 禁止経路から接続できた | 不合格。影響のある経路と主体を確認する |
| タイムアウトしか得られない、証拠が古い、正規経路のSQLを確認できない | `Unknown`。完了を保留し、不足している観測を取り直す |

## 専用ローカル環境で試す

空の検証用クラスタを用意し、専用のUnixソケットディレクトリを使います。TCPの待ち受けは `127.0.0.1` に限定し、この同じクラスタの `pg_hba.conf` で対象DBとアプリロールへのTCP接続を明示的に `reject` します。拒否理由の照合には英語のサーバーメッセージを使うため、試験クラスタは `lc_messages = 'C'` で起動します。Unixソケット側ではアプリロールで接続できるようにします。

以下はリポジトリのルートから実行する例です。ソケットディレクトリの絶対パス、ポート、管理ロールは手元の試験環境に合わせてください。空の `veil_lab` データベースと専用の `veil_app` ログインを用意します。

```sh
set -e
socket_dir=/absolute/path/to/test-socket
port=55432
admin=veil_admin
marker="$(openssl rand -hex 32)"

psql -X -v ON_ERROR_STOP=1 -h "$socket_dir" -p "$port" -U "$admin" \
  -d veil_lab -1 -f examples/k13/migration.sql
psql -X -v ON_ERROR_STOP=1 -h "$socket_dir" -p "$port" -U "$admin" \
  -d veil_lab -1 -v change_id=sample_001 -v seed_version=1 \
  -v run_marker="$marker" -f examples/k13/seed.sql
cargo run --locked -- guard verify-migration \
  --socket-dir "$socket_dir" --port "$port" --database veil_lab --user veil_app \
  --change-id sample_001 --seed-version 1 --run-marker "$marker"
```

最後のコマンドは読み取り用SQLと接続試験を実行し、変更ID・シード版・マーカー・経路別の観測と判定をJSONで返します。シードの記録は5分以内を有効とします。終了コードは合格が0、不合格が1、入力・実行エラーが2、`Unknown` が3です。マーカーは試験の関連付けに使う値で、署名付きのマイグレーション履歴ではありません。オペレーターはUnixソケットとTCPポートが同じ専用クラスタを指すことを確認してください。
