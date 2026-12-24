# hp-ubuntuでのローカルPostgreSQL受入

2026-11-06 JST、hp-ubuntuの専用隔離コンテナで、実PostgreSQL 17.11とアプリを使い、直通の閉鎖・別承認での復旧・再閉鎖を確認しました。

合意したローカルHBAの受入範囲は完了です。元設計のC3-D全体との違いと、未実施のアプリ側故障復旧は[設計・実装照合](c3-local-acceptance-audit.md)にまとめています。

## 構成と変更範囲

コンテナは `--network none` で動かし、ホストへポートを公開しません。アプリと独立した復旧roleはコンテナ内のUnixソケットを使い、閉鎖対象は同じnamespace内の127.0.0.1への新規TCP接続です。アプリroleには合成テーブルへのINSERT/SELECTとsequence利用だけを付与しました。

Veilが変更するのは専用HBA includeファイルのTCP一規則です。閉鎖では `trust` を `reject` に、復旧では所有が確定した変更を元の値へ戻します。専用ファイルの版は内容全体のダイジェストで、操作IDをコメントとして埋め込みます。対象世代はコンテナIDとPostgreSQLのsystem identifierを束縛します。別の管理下設定ファイルのダイジェストも照合します。

これは専用の実験構成です。認証のtrustは隔離環境に限定します。TLS・IAM認証や、既存TCPセッションの強制切断を評価する構成ではありません。設定ファイルはこのコントローラが単独管理し、同じ私有ディレクトリのflockで並行操作を直列化します。外部管理者がロックを無視してファイルを書き換える環境での原子的CASは保証しません。

## CLIと台帳

```sh
veil-db-guard guard local-postgres --ssh hp-ubuntu -- plan \
  --root "$LAB_ROOT" --container "$LAB_CONTAINER" --operation close-1
veil-db-guard guard local-postgres --ssh hp-ubuntu -- approve \
  --root "$LAB_ROOT" --container "$LAB_CONTAINER" --operation close-1
veil-db-guard guard local-postgres --ssh hp-ubuntu -- apply \
  --root "$LAB_ROOT" --container "$LAB_CONTAINER" --operation close-1 \
  --approval "$APPROVAL_DIGEST"
```

rootは操作者所有の私有ディレクトリで、owner.jsonの契約・コンテナ名、実際のconfig mount、network none、ポート非公開を要求します。HBAの親ファイルは固定のUnix許可とincludeのみです。既存DBへの任意SQLや、ホストのファイアウォール設定を実行する入口はありません。

`approve` は差分のダイジェストと120秒の有効期限をローカルSQLiteへ記録します。同じ承認の再発行で期限を延長しません。復旧は別の操作・承認として `plan --restore-of close-1` を作成します。元の適用後スナップショットと現在状態が一致しなければ停止します。再閉鎖も新しい計画と承認を使います。

送信前にDispatchingをFULL synchronousの台帳へ保存します。設定競合は書き込み前に停止します。設定変更後に応答を失ったりプロセスが止まったりした場合、Unknown/Dispatchingを保持し、同じIDでも別IDでも再送しません。`status` は照会のみです。Appliedは設定の受付・読戻しで、出力の `effect_verified` はfalseです。実接続の証拠で別途判定します。

ローカル用の台帳・証拠契約です。下記の明示登録を通して共通v2と `--product` へ取り込めます。GCP source-bound v2の証拠へ自動昇格しません。

## 実測

| 段階 | 新規TCP直通 | 正規・復旧経路 |
| --- | --- | --- |
| 基準 | SQL成功 | 成功 |
| 閉鎖 | HBA拒否、SQLSTATE 28000 | 成功 |
| 別承認で復旧 | SQL成功 | 成功 |
| 新承認で再閉鎖 | HBA拒否、SQLSTATE 28000 | 成功 |

アプリは全段階を通してbackend PID 81を保持し、114回の合成書き込みを成功させました。DB側の件数・一意件数・ID範囲をアプリ記録と照合し、欠落・重複・処理失敗は0件でした。各段階で別の新しいUnix接続も確認しました。

最初の試行ではpsqlの接続エラー文にSQLSTATEが表示されず、判定をUnknownに保留しました。証拠を保存したうえで、PGプロトコルのErrorResponseからコードを取得する検証器へ修正し、別承認で基準状態へ戻して新しい操作IDで再試験しました。個々のtimeoutはUnknownです。

ホストnftablesの前後のルール構造は一致し、既存の稼働コンテナ一覧も一致しました。専用コンテナは停止し、専用ディレクトリのDBデータと操作台帳を保全しています。

## 共通v2と製品レポートへ取り込む

保存済みのローカル台帳と接続資料を、共通v2評価器で再評価できます。
通常のGCE/AWS source受入とは異なる、明示指定のローカル契約です。
クラウドの書き込み承認や、既存CLIの閉鎖判定には使いません。

```sh
veil-db-guard guard c3-work-report --product \
  --ledger "$ACCEPTANCE_DIR/operations.sqlite" \
  --archive "$ACCEPTANCE_DIR" \
  --local-hba-trust "$ACCEPTANCE_DIR/local-hba-trust.json"
```

`local-hba-trust.json` は、操作者が信頼するコントローラ資料を固定する登録ファイルです。
契約名は `local-controller-hba-archive-v1`、評価契約は `local_controller_hba_v2` です。
`source_id`、専用コンテナ名の `container_name`、コンテナIDの `container_id`、
対象世代の `generation`、閉鎖・復旧・再閉鎖の操作IDを順に並べる `operations` を指定します。
`files` には次の7ファイル名をキーに、各ファイルのSHA-256を指定します。

- `operations.sqlite`：計画・別承認・適用前後の設定版と操作結果。
- `checks.json`：PostgreSQLのネイティブ応答と、新規Unix接続のSQL結果。
- `app-events.json`：合成処理ID、backend PID、開始・完了時刻。
- `summary.json`：作業区間とDB側の件数照合値。ここにある宣言済みのPass/Failは使いません。
- `isolation.json`：対象コンテナID、network none、公開ポートなし、回収時の稼働状態。
- `errors.json`：処理失敗記録。
- `accepted-adapter.py`：取得時に固定したローカル変更アダプターの内容。

これは、**操作者が自分のローカルコントローラと回収資料を信頼する契約**です。
ハッシュは改変検出と参照固定に使います。ハッシュだけで送信元を認証したことにはなりません。
第三者のJSONや合成資料へハッシュを付けても、実機証拠にはなりません。
GCE/EC2の送信元認証や署名、TLS・IAMの検証済み証拠に読み替えません。
専用の境界名 `local_isolated_postgres_network` を使い、ホストネットワークとも区別します。

読込みは照会専用です。SQLiteの計画・承認と適用済み操作を照合し、
同じ対象世代、固定HBA親ファイル、操作IDを含む設定内容の版、復旧元操作、
前段の適用後状態と次段の適用前状態が一致することを要求します。
未解決操作、WAL/journalの残存、設定競合や証拠不整合はUnknownです。
接続証拠は適用後かつ各作業区間内にあるものだけを使います。

HBA拒否には、対象のloopback・DB・利用者に対するPostgreSQLの明示的な
`pg_hba.conf rejects connection` とSQLSTATE `28000`、適用したreject設定版が必要です。
設定受付だけ、一般的な認証失敗、タイムアウトだけではUnknownです。
同一区間に拒否と不明な試行が混在する場合も、成功した試行だけを選びません。
新規Unix接続は `current_user` とbackend PIDを照合します。
処理記録はPID継続・ID重複・3秒以内の応答と観測間隔・作業区間の被覆・DB件数を確認します。
Unix経路は中継を通らないDirect経路として、`local-unix` の経路IDでTCPと分けます。

出力は次の二つを区別します。

| 出力 | 意味 |
| --- | --- |
| `historical_verdict` と `historical_phases` | 保存された作業区間時点で、閉鎖・復旧・再閉鎖が受入条件を満たしていたか |
| `verdict` と `current` | 元の取得時刻から最大60秒以内の現在状態。再読込みで証拠の時刻を更新しない |

`local_admissions` は、このローカル契約で照合した操作ID・取得区間・証拠参照の記録です。
GCP/AWS用のEvidenceStoreへ登録する処理ではなく、再読込み時に元の資料を再検証します。

前回のhp-ubuntu資料では、過去3段階は共通v2でSatisfied、履歴の受入はPassです。
114件の継続処理も再照合できました。コンテナ停止済み・証拠の鮮度切れのため、
現在の製品判定はUnknown、終了コードは3です。過去のPassで現在の保護を代用しません。
この取込みのためにコンテナの起動や新たなDB変更は行っていません。

## 新しい実機証拠での稼働中Passと停止後Unknown

2026-11-06 JST、同じ専用コンテナを起動し、新しい操作IDで再検証しました。
前回の再閉鎖を別承認で復旧して基準を取り、その後に閉鎖・別承認の復旧・再閉鎖を実行しました。
すべての操作で新しい計画・承認を発行し、応答喪失時の再送は行いません。

| 段階 | 実測結果 |
| --- | --- |
| 基準 | TCP直通成功、新規Unix接続成功 |
| 閉鎖 | HBAの明示的拒否、SQLSTATE `28000`。新規Unix接続は成功 |
| 別承認で復旧 | TCP直通成功、新規Unix接続成功 |
| 再閉鎖 | HBAの明示的拒否、SQLSTATE `28000`。新規Unix接続は成功 |
| 稼働中の `--product` | **Pass、終了コード0**。共通v2の直通・アプリ・復旧の3行すべてSatisfied |
| コンテナ停止・状態再取得後の `--product` | **Unknown、終了コード3**。現在の3行はUnknown、過去の受入履歴はPassを維持 |

アプリはbackend PID 88を保持しました。受入資料の116件をDB側の件数・一意件数・ID範囲と照合し、
照合後も処理を続けたまま製品Passを確認しました。全体で136件のSQL成功記録があり、処理エラー記録は0件です。
製品判定の前後でコンテナが稼働中であることと、アプリプロセスの生存を確認しました。
実行はmacOSのコントローラからSSHでhp-ubuntuの専用PostgreSQLを操作し、製品判定もコントローラ上で行いました。

停止後の評価は、最後の接続証拠から3秒後、証拠の60秒の有効期限内です。
停止状態を新しく取り直したためUnknownとなり、鮮度切れだけに頼った判定ではありません。
CLIは指定資料を評価するため、停止後は新しい停止資料を指定します。
以前保存した稼働中スナップショットの停止を自動検出する常時監視機能ではありません。

実行前後でホストnftablesのルール構造と既存の稼働コンテナ一覧は一致しました。
専用コンテナは停止し、DBデータ・台帳・今回の証拠は保全しています。
既存サービス、ホストのファイアウォール設定、クラウド、GitHubへの変更は行っていません。

### 再実行する場合

次のハーネスは、既に存在する専用コンテナの起動と停止、および専用HBA一規則の変更を伴います。
対象と実行範囲の承認を得たときだけ使います。コンテナ・ネットワーク・DBの新規作成や、リソース削除はしません。

```sh
cargo run --locked --example local_postgres_acceptance -- \
  --ssh hp-ubuntu --root "$LAB_ROOT" --container "$LAB_CONTAINER" \
  --restore-of "$PREVIOUS_RECLOSE_OPERATION" --output "$NEW_ACCEPTANCE_DIR"
```

出力先は新規ディレクトリを指定します。`--restore-of` には、この専用台帳で現在状態に一致する
前回の再閉鎖操作IDを指定します。同じID・期限切れ承認・古い設定版を再利用しません。
稼働中の資料は出力先直下、停止後の資料はその `stopped/` に保存し、
各資料の登録・評価結果と全体の `SHA256SUMS` を残します。
取得失敗・不整合・タイムアウトは完了扱いにせず、取得済み資料を保存して専用コンテナを停止します。

## 判定整合と実poolアプリへの続編

[ローカルpool故障復旧](local-pool-recovery.md)で、確認済みSQL失敗・データ不整合のFailと、
タイムアウト・証拠不足・結果不明のUnknownを分離し、理由表示を追加しました。
K11の接続・貸出し・別セッションからの照合を共用するローカルpoolと小アプリを実装し、
別の専用PostgreSQL 17.7で連携を検証しています。上記のhp-ubuntu HBA受入資料へ別DBの記録は混ぜていません。
故障復旧計画の別承認とnonce付きcommitの結果確定・訓練区間の受入は、[C3-D3](c3-d3-recovery.md)で実装・専用実DB検証済みです。hp-ubuntuで閉鎖を維持する故障復旧は[C3-D4](c3-d4-hp-pool-recovery.md)で受け入れました。
