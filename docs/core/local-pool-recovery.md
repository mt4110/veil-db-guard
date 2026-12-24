# ローカルpoolアプリと、閉鎖を維持する故障復旧

## 今回の到達点

2026-11-06、ローカルHBAの処理判定を整合し、K11の接続・貸出し機構を共有する
ローカル専用poolと、小さな合成処理アプリを実装しました。専用の実PostgreSQL 17.7で連携を検証し、DBを停止しました。
この文書の故障復旧計画は次の受入の設計です。hp-ubuntuの故障注入やC3-D全体の受入を済ませた意味ではありません。

## 1. 判定の契約

| 観測 | 判定 | 出力理由の例 |
| --- | --- | --- |
| 正常処理、接続・拒否の全必須効果、処理記録・DB件数の照合が揃う | Pass | 処理理由は空、共通v2の効果はSatisfied |
| PostgreSQLが返した確定的なSQLエラー。例: 23505、40001 | Fail | `confirmed_sql_failure` |
| 書込成功記録よりDB実件数が少ない、DB件数と一意件数が矛盾する、アプリが読戻しの不整合を確認 | Fail | `data_integrity_mismatch` |
| timeout、接続例外、キャンセル、結果不明、古い形式の一般例外 | Unknown | `timed_out`、`cancelled`、`unclassified_error` |
| 記録欠落、観測間隔超過、PIDの不一致、DB側件数が処理記録より多い、照合値の欠落 | Unknown | `missing_evidence`、`observation_gap`、`session_changed` |
| エラーが取得区間外 | Unknown | `error_outside_capture` |
| 対象停止、証拠の鮮度切れ | 現在Unknown、履歴の結果は保持 | `target_stopped`、`stale_evidence` |

確認済みの失敗は、同じ受入区間の証拠不足によってUnknownへ薄まりません。
ただし停止済み・鮮度切れの過去の失敗を、現在進行中の失敗として表示することもありません。
`historical_work.verdict/reasons` と `current_reasons` を分けます。

処理の区分には既存の `core::c3_work::WorkOutcome` / `WorkVerdict` を使います。
接続・直通拒否の判定は既存の共通v2評価器を維持します。
SQLSTATEが接続例外の08、処理中断・shutdown等の57の場合は、結果が確定した処理失敗に昇格させません。
SQLSTATEがない例外文字列だけでもFailにしません。

`errors.json` の新しい記録は、例えば次の形です。
この記録は、操作者が信頼して回収・固定したローカル資料の中だけで扱います。
JSONへ値を書くだけでDB由来と認証されるものではありません。

```json
{"kind":"sql_error","sqlstate":"23505","at":1793946312.5}
```

## 2. K11の再利用と、ローカル型の境界

`binding::runtime::LocalConnectionBundle` は、DB・DB role・対象世代・pool世代を固定する別の型です。
GCP用のConnectionBundleを作ったり、IAM認証・TLS検証済みとして扱ったりしません。

K11から次を共用しています。

- AppSessionのUnixソケット所有者・mode・peer確認、実PostgreSQL接続、セッションの採取と破棄。
- 同時に一人だけが借りるセッションの所有管理、貸出し通番、pool世代、旧leaseの保持。
- 別の復旧セッションから、同じcheckoutのbackend PID・backend開始時刻・接続markerを照合する処理。
- WorkAttempt / WorkOutcomeと、既存の共通v2接続評価。

ローカルの `PoolCheckout<LocalConnectionBundle>` にはGCPのcutover/witness生成APIがありません。
セッション標本は診断資料で、GCE/EC2の署名付き証拠やRuntimeBindingの確認済み資料へ自動昇格しません。

socketは操作者と同じUIDが所有する私有ディレクトリ内のUnixソケットを使います。
既存K11の所有者検査を緩めていません。hp-ubuntuへ配置するときも先にowner・mode・mountを照合し、
専用領域の構成変更が必要なら、その範囲を次の実機計画と承認へ含めます。

## 3. 小さなアプリの動かし方

専用の検証DBに `veil_app` roleを用意し、管理者が [schema.sql](../../examples/local-pool/schema.sql) を適用します。
アプリ起動時にDDL、マイグレーション、クラウド設定変更は行いません。

設定の例です。パスは実際の私有ディレクトリへ置き換え、対象世代は検証対象のコントローラで固定します。
設定に世代を書いただけでは対象を独立に認証したことにはなりません。

```json
{
  "database": "postgres",
  "identity": "veil_app",
  "target_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "pool_generation": 1,
  "capacity": 2,
  "socket_directory": "/absolute/private/socket",
  "journal": "/absolute/private/app/work.sqlite"
}
```

```sh
cargo build --locked --offline --example local_pool_app
printf '%s\n' '{"work_id":"work-001","timeout_millis":2000}' |
  target/debug/examples/local_pool_app /absolute/private/app-config.json
```

poolから借りた実接続で、固定の合成INSERTと同じ接続での読戻しを行います。
work IDはSQLパラメーターとして渡し、任意SQLや業務データは入力しません。
出力の `observation` はK11のWorkAttempt・checkout標本・SQLSTATE等で、
`local_capture` はローカル受入のapp-events/errorsに対応する形です。
取得時刻・DB世代・変更区間・DB件数の照合と、信頼する取得元の固定はコントローラの仕事として維持します。
別DBで作った記録をhp-ubuntuの既存archiveへ混ぜません。

### 応答不明の非再送

専用の私有SQLiteへ、work IDをDispatchingとしてFULL synchronousで保存してからSQLを送ります。
同じIDは成功後でも再送しません。timeout・キャンセル・結果不明ではUnknownを保存し、
別IDの処理も止めます。同じjournalを使うアプリの再起動後もこの制限を維持します。

poolの世代切替だけでjournalのUnknownを解除しません。
journalを削除・差し替えて再開する方法も復旧手順にしません。
続編の[C3-D3](c3-d3-recovery.md)で、独立したDB照会によるcommit確認と復旧入口を実装しました。行不在や証明不足はUnknownを維持します。

## 4. 閉鎖を維持する故障復旧の計画

### 固定する入力

次の値を計画のダイジェストへ束縛し、注入前に承認します。
後続の[C3-D3](c3-d3-recovery.md)で、計画と目的別承認の発行、同じアプリプロセスのJSONL制御入口を実装しました。故障実行側は[C3-D4](c3-d4-hp-pool-recovery.md)で実装しました。

| 入力 | この設計での条件 |
| --- | --- |
| 対象 | 専用DBの世代、閉鎖操作ID、閉鎖後のHBA設定版、対象外設定のダイジェスト |
| アプリ | LocalConnectionBundleのscope digest、実行主体、専用pool、journalの固定先 |
| 復旧側 | アプリとは別のDB role・新規管理セッション・管理コントローラ。共有ホストの限界も明記 |
| 故障対象 | このアプリの接続/poolだけ。backend PIDだけでなくbackend開始時刻・markerも照合 |
| 世代 | 現行pool世代と、復旧後の新しい世代。競合時は停止 |
| 処理 | 通常前・故障中・復旧後のwork IDと区間を事前固定。通常処理の失敗を後から訓練扱いにしない |
| 時間 | 初回設計値は処理期限3秒、通常観測間隔3秒、復旧期限10秒。実機承認時に値を固定 |
| 承認 | 故障注入、pool復旧、HBAを戻す例外操作をそれぞれ区別。新しい承認なしに直通を開かない |

### 実行順と証拠

1. 閉鎖後のHBA版と直通拒否、正常なpool処理、新規checkout、独立管理接続を採る。
2. 管理セッションから対象のアプリ接続を照合する。対象範囲が特定できない場合はUnknownで止める。
3. 承認した故障だけを起こし、故障操作の結果と対象接続の状態を別々に記録する。HBAは変えない。
4. workのSQL結果・timeoutをそのまま保存する。故障操作の成功だけで処理結果を決めない。
5. Unknownの処理は元IDを再送せず、同じDB世代の主系へ独立照会する。行が一致して存在する場合はcommit結果の候補、行がないだけなら未適用を即断しない。元backend/transactionの終了と観測の完全性を確認する。証明できなければ停止を維持する。
6. 結果確定の資料と別承認を受け入れた後、世代CASでpoolを交換する。対象世代や設定版が変わっていれば停止する。
7. 新しいcheckoutと新しいwork IDで処理を再開し、復旧期限、DB整合性、独立管理経路、HBA版と直通拒否を再確認する。
8. 通常区間と訓練区間を別集計し、最後に専用環境を停止する。HBAを戻す必要がある場合は別承認の設定復旧・再閉鎖として扱う。

### 合否を混ぜない

通常区間の確認済み処理失敗は、訓練が成功してもFailです。
故障中の個々のtimeoutもUnknownのままで、期待した故障だという理由で成功へ変えません。
故障原因・旧処理の確定結果・復旧の証拠が不足すれば、訓練全体もUnknownです。

故障復旧の受入には専用の版付き契約が必要です。
現行のlocal-controller-hba-archive-v1に `expected_failure` を追記して、エラーを集計から外す方法は採りません。
通常のHBA受入契約と過去のPass条件は維持します。

## 5. 今回実行した検証と残作業

実PostgreSQL 17.7を、新規の専用dataディレクトリとUnixソケットだけで起動しました。
`listen_addresses` が空であることを確認し、既存DB・サービス・ホストのファイアウォールは変更していません。

実行記録は `runs/local-pool-integration-4pmtxrl6/` です。

- 実poolの容量2、同時checkoutの排他、旧leaseを保持した世代切替、世代競合・対象変更の拒否。
- 別の復旧roleから同じcheckoutをサーバー側で照合。
- 実アプリの正常INSERT/読戻し、23505のFail、テーブルロックによるtimeoutのUnknown、キャンセルのUnknown。
- 同じwork IDの非再送、Unknown後の別ID停止、journalを再読込した再起動後の停止。
- exampleバイナリの標準入出力とローカル取得形式。検証後のDB停止。

これは実poolと小アプリの連携試験です。直通の閉鎖を伴う故障復旧訓練ではありません。
後続のC3-D3で、故障復旧の計画/別承認・独立照会によるcommit確認・取得区間の受入を実装しました。
[C3-D4](c3-d4-hp-pool-recovery.md)では、hp-ubuntuの専用環境で故障実行側と別承認による復旧を受け入れました。
GCPのC3-B書き込みゲート、クラウド操作、pushは対象に含めません。

再現する場合は、明示的にPostgreSQLのbinディレクトリを渡します。Nix必須ではありません。
新規検証DBを作り、終了時に停止してデータを保持します。
このハーネスはcargoでビルドします。同じtargetを使う `mise run check` や別のビルドとは直列に実行してください。
今回、並行実行中にCLI/試験側のbuild ID不一致が1件発生しましたが、信頼検証を変更せず、
対象試験と全体チェックを直列に再実行して通過しました。

```sh
cargo run --locked --example local_pool_lab -- --pg-bin /absolute/postgresql/bin
```

## C3-D3の実装

[故障復旧計画・別承認・結果照会と区間受入](c3-d3-recovery.md)へ続きます。
新しい合成テーブルは、work IDに加えてrequest_nonceを必須にしています。
既存DBへDDLやマイグレーションを自動適用しません。旧journalのnonceがないUnknownも推測で確定しません。
