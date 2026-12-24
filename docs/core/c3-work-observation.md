# C3-Cの正規処理と新規接続の観測

C3-Bの復旧判定へ、登録sourceの受入済み証拠をつなぎました。作業時間だけアプリ処理を観測し、独立した復旧sourceとアプリsourceの新しい物理接続を確認します。常時監視は起動しません。

## 観測する処理を固定する

`WorkPlan` は操作ID、change hash、対象世代、現在設定のダイジェスト、アプリと復旧のsource、処理定義の `workload_digest`、観測区間、処理IDと期限、取得するrequest IDを固定します。初回は最大120秒・8処理・8runtime requestで、観測の最大空白は10秒です。予定枠と実際の処理間隔の両方を照合します。観測した処理集合と区間を超えた継続性は評価しません。

アプリ側は、レビュー済みの処理定義と `workload_digest` の対応を持ちます。管理対象 `PoolCheckout::observe_c3_work` のfuture内で通常の処理を実行し、処理固有の結果検証を終えた場合に成功を返します。業務データやSQLの本文は証拠へ記録しません。書き込み処理の成否やデータ整合性を確かめる場合、その検証もアプリ側の処理定義に含めます。今回のLinux受入で実行した処理は、合成上流への固定したセッション照会です。

この計測は既存の管理poolとK11の登録witnessを使います。アプリの実行ファイル、pool世代、checkout、DBセッション、コネクタ、IAM、TLSの独立照合を引き継ぎます。未計測のアプリや通常の接続プールへ自動的に観測を差し込む機能はありません。

## 登録sourceから受け入れる

1. v2のprepared changeと、アプリ・復旧sourceの登録を用意します。両sourceは異なるホストとIAM主体を使います。collector設定のダイジェストとwitness公開鍵を登録に固定します。
2. 作業に必要なrequestを発行し、そのIDを含む `WorkPlan` をアプリへ渡します。アプリは各処理の開始・終了・成否と同一checkoutを、登録pool鍵で署名します。通常のpool署名とは別の `veil-db-guard/c3/work/v1` 領域を使います。
3. 既存のruntime取得入力に `work` の署名配列を添えて `guard observe --runtime-witnesses` と `--runtime-collector-config` の取得・受入へ渡します。GCEの送信元確認、実カーネルのpeer、コネクタとpoolの独立署名を照合したcaptureだけがSQLite/archiveへ入ります。作業署名のcontextとcandidateも同じcheckoutに一致させます。 [既存の観測手順](local-usage.md)
4. アプリの新規接続と、復旧sourceの `TargetHealth` による新規接続を別requestで取得します。runtimeのcheckout番号が増えたことだけでは新規接続を確認済みにしません。
5. `RegisteredConnectionObserver` が毎回、現在のsource head、元のadmission、manifest、全archive内容、署名、対象・操作・区間を読み直します。古い成功やJSONの判定を代用しません。同じ接続条件の新しいrequestが未確定の場合も、古い成功への切替を拒否します。結果のadmission IDと処理区間をC3-Bの確認記録に保存します。

sourceの取得・受入は既存の明示的な手順を使います。observerのrefreshは、その回のrequest IDを選択または取得する組み込みコントローラです。外部入力は観測計画とIDを指定するだけで、肯定の判定を渡せません。

## C3-Bに渡す条件

復旧計画の `RecoveryScope.workload_digest` に、承認対象の処理定義を固定します。古い計画の欠落値を推定せず、実source observerではUnknownにします。設定版、世代、source、操作IDが違う回の証拠も使いません。

復旧前は、現在状態に対応する作業と新規接続の証拠を要求します。復旧後は、処理の観測区間が送信前の確認時点から操作完了確認後までを覆い、新規接続の試行も区間終了後に始まっていることを要求します。変更後に短く測り直した正例だけでは、変更中に処理が続いたという条件を満たしません。必要な回の証拠がまだなければ、操作IDの照会だけで待ちます。

| 観測 | 表示・扱い |
| --- | --- |
| 全処理が期限内に成功し、両sourceの新規接続も確認済み | 指定した区間と処理集合について `Pass` |
| 確認済みの処理失敗、同じ処理IDに対する複数の受入記録、成功したが期限超過 | `Fail` |
| タイムアウト、取消し、予定処理の欠落、観測間隔の超過 | `Unknown` |
| sourceの更新・失効、別世代、古い設定、archive改変、署名不一致 | `Unknown` としてC3-Bの完了を止める |

同じ登録プロセスでは、同じ計画と処理IDの再実行を拒否します。記録できる処理数はプロセスごとに1024件で、上限でもUnknownとして停止します。タイムアウト時は処理を再実行しません。futureを待つ期限が切れてもDBでの結果を確定できないため、成功にも確定失敗にも昇格しません。

## ローカルで報告を読む

```sh
veil-db-guard guard c3-work-report \
  --ledger operations.sqlite --archive runs/observations \
  --plan work-plan.json --collector-config app-collector.json
```

このコマンドは受入済みの元記録をローカルで読みます。終了コードはPassが0、Failが2、Unknownが3です。admission欠落もJSONのUnknownで報告します。構文が不正な計画は入力エラーです。C3-Bの実書き込みを有効にする権限は持ちません。

ここでのPassは正規処理と新規接続の観測結果です。直通拒否はC3-Aの証拠セットで確認し、最終的な保護成立と既存アプリでの受入はC3-Dで判断します。 [製品受入](existing-db-acceptance.md)

## ローカル検証の範囲

実SQLite・archive・登録source・署名・既存GCE verifierの経路を使い、C3-Bの単一PATCHまで結合しました。設定が変わったあとに変更前の成功を使い回しても、復旧を完了にしません。署名資料の欠落、timeout、明示失敗、source更新、期限切れ、archive改変も確認しました。この試験のホスト・DB応答はfixtureです。

Linux arm64の隔離コンテナでは、別UIDの管理コネクタとアプリpoolを動かし、実際の処理2回、署名、実カーネルのpeer、SQLite/archive受入と再読込を通しました。コンテナの外部ネットワークを無効にして実行しています。GCE認証と上流のCloud SQL応答はfixtureで、実GCPの稼働アプリの検証は未実施です。

製品全体の現在状態は `--product` で確認します。[製品判定とC3-Dの受入](c3-product-acceptance.md)を参照してください。
