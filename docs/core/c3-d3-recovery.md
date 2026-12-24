# C3-D3: ローカル故障復旧の計画・承認・証拠受入

## 今回できること

同じローカルpoolアプリを動かしたまま、訓練計画を固定し、目的ごとの別承認で
結果照会・pool復旧・訓練区間の受入を進められます。元のSQLは再送しません。

専用の実PostgreSQL 17.7で、commit確認後の復旧と訓練Pass、通常処理の失敗を残したFail、
nonceが一致しない行のUnknownを確認しました。検証DBは停止しています。
hp-ubuntuでの故障注入、クラウド操作、pushは行っていません。

C3-D4で行うhp-ubuntuの配置・故障実行・一連の受入は別です。
このAPIの `arm_fault` は承認済みの実行意図を台帳へ記録するだけで、故障を起こす機能ではありません。
`native_fault_execution_available` はfalseのままです。

## 計画で固定するもの

`core::local_recovery::RecoveryPlan` が版付き契約 `local-pool-recovery-training-v1` を表します。

| 項目 | 固定する内容 |
| --- | --- |
| 対象 | DB世代・system identifier・DB名・Unixソケットに対応するport・HBAルールのダイジェスト |
| アプリ | journal固有ID・起動ごとのapp instance ID・bundle scope digest・DB role・現行pool世代 |
| 故障対象 | 実際にpoolが持つbackend PID・backend開始時刻・接続marker |
| 復旧 | 別のDB role、交換後のpool世代、復旧期限 |
| 区間 | 通常前・故障中・通常後の順序、開始/終了時刻、各区間のwork ID |
| 範囲 | close操作への参照と、承認済み計画全体のダイジェスト |

初回契約の故障区間ではUnknownになるwork IDを1件に限定します。
通常区間は各1〜16件、計画全体の期限は最大120秒、復旧期限は1〜30秒です。
区間の重なり、重複work ID、既に送信したwork IDの登録、実際と異なるbackendは拒否します。
計画とwork IDの割当てはSQLiteへ一括保存し、後から通常の失敗を故障区間へ移せません。
区間内にある未割当てworkの失敗も、通常処理のFailとして残します。

`hba_digest` は管理接続で読んだ `pg_hba_file_rules` の正規化値のハッシュです。
従来のHBAファイルのバイト列の版と同じものではありません。
`close_operation_id` は計画が固定する参照で、Veilによる変更の所有を独立に証明するreceiptではありません。
今回のAPIにはHBAを変更・復元する経路がなく、この参照で設定を戻す権限を得ることはできません。

## 状態と別承認

```text
Planned → Baseline → FaultDispatchRecorded → Armed → Resolved
        → ResumeDispatching → Resumed → Admitted
```

| 承認の目的 | 許可する操作 | 成功条件 |
| --- | --- | --- |
| `fault_record` | 指定した故障実行の意図を記録 | 基準証拠・計画・区間と一致。故障実行自体はしない |
| `resolve` | 指定workの結果を独立照会し、証拠を受け入れる | 計画・nonce・対象・設定・終了した元backendと一致 |
| `resume` | 同じapp instanceのpoolを世代CASで交換 | 結果確定後、交換前後の対象・保護・新しいcheckoutを再確認 |
| `admit` | 閉じた訓練区間を評価し記録 | 通常後区間の終了後に証拠・workを再照合 |

承認は計画のダイジェスト、現在の台帳状態と証拠のダイジェスト、目的、有効期限に束縛します。
同じIDで発行し直しても期限は延びません。目的違い・古い状態・期限切れでは進めません。
承認は一度限りで、照会・pool交換の前にDispatchingを保存します。
途中で応答やプロセスを失った場合は、同じ承認で実行を再送しません。

これは私有journalを管理するローカル操作者の承認です。
`approver` の文字列やハッシュを、操作者本人の認証や別人による二者承認として扱いません。

## Unknownの結果をどう確定するか

アプリはSQL送信前に、work IDと256bit nonce、対象scope、pool世代、backendの識別値を保存します。
固定SQLはnonceを `veil_pool_events.request_nonce` にも書き込みます。
完了した観測は本文とハッシュを別表へ保存し、元のUnknown/timeout/cancel記録は書き換えません。

別の管理roleで新しいUnix接続を作り、READ ONLYトランザクションから次を照会します。

1. 主系であること、DB名・session/current user・system identifier・port・PostgreSQL 17系。
2. 承認時と同じHBAルールのダイジェストを、照会の前後で確認。
3. 有効なpg_read_all_stats権限で、元のPID・開始時刻・markerが一致するbackendの終了を確認。権限不足による非表示を不在と扱わない。
4. work ID・nonce・固定payloadが一致する行が、独立した接続に見えること。
5. 正規role・管理roleの新規接続と、loopback TCPへの明示的なHBA拒否。

揃った場合だけ `CommittedConfirmed` を別表へ追加します。
元のattemptのUnknownは保持し、元のwork IDも予約したままです。
結果確定だけでは通常処理を再開せず、別の `resume` 承認が必要です。

| 観測 | 扱い |
| --- | --- |
| 一致する行があり、対象・設定・元backendの終了と保護を確認 | CommittedConfirmed。原観測はUnknownのまま |
| 行がない | Unknown。未適用とは断定しない |
| work IDは同じでもnonceやpayloadが異なる | Unknown。別の処理の行として受け入れない |
| 元backendが生きている | Unknown。今回の契約では停止を維持 |
| 管理権限不足、standby、対象/設定差分、タイムアウト、証拠不足 | Unknown。再送しない |
| 古いjournalにnonceや送信コンテキストがない | Unknown。推測で補わない |

今回の版は「未適用」の確定を実装していません。行の不在と接続終了だけでは、
過去にcommitしてから消された可能性などを除外できないためです。
証明できない処理をNotAppliedに変えて再実行する入口もありません。

## poolの交換と、通常区間のFail

pool交換にはK11で共有する接続・貸出し・世代CAS・別接続からの照合を使います。
現行世代を確認してからResumeDispatchingを保存し、交換後にも新しいcheckoutを管理側から照合します。
失敗・応答喪失・設定差分ではUnknownを維持し、pool交換を再送しません。

元のアプリを再起動して別のpoolを作った場合、それを元の復旧操作へ帰属させません。
今回のresumeは同じapp instance内に限定し、新しいプロセスは旧計画を読み出せても再実行できません。
journalの削除・差し替えや、世代だけを変更してUnknownを解除する手順にはしません。

訓練の接続・直通拒否は既存の共通v2評価器へ正規化し、ローカルの別契約として扱います。
実行前・結果確定時・通常後の、同じ世代とHBA版の証拠が必要です。
GCE/EC2の認証済みsourceやTLS/IAMの証拠へは昇格しません。

訓練Passには、通常前後の全work成功、故障区間の元観測、commitの結果確定、
期限内のpool復旧、新しい世代、3段階の保護証拠が必要です。
通常区間に確認済み失敗があれば、復旧成功や保護証拠の不足に関係なくFailです。
故障区間のtimeout/cancelは個別にはUnknownのまま残し、訓練の別の結果確定記録と区別します。
未応答で原観測が保存されていない場合は、timeoutと推測して合格にせず訓練Unknownにします。

## 入口と保存先

入口は [LocalPoolAppの復旧API](../../src/binding/local_app/recovery.rs) と、
[小アプリ](../../examples/local_pool_app.rs) の標準入力JSONLです。
実poolを保持する**同じアプリプロセス**へ続けて要求します。各コマンドのたびに起動し直しません。

最初に、管理側の照会と、計画に固定するjournal/app/backend情報を取得します。

```json
{"command":"inspect_target","recovery_identity":"veil_recovery"}
```

以降の要求です。planは検証済み入力型RecoveryPlanの全フィールドを指定します。
`register` にrawの証拠や宣言済みverdictを渡すことはできません。

| command | 入力 |
| --- | --- |
| `register` | `plan` |
| `baseline` | `plan_id`, `capture_id` |
| `approve` | `plan_id`, `approval_id`, `purpose`, `approver`, `expires_at` |
| `arm_fault` | `plan_id`, `approval_id` |
| `resolve` | `plan_id`, `work_id`, `approval_id`, `capture_id` |
| `resume` | `plan_id`, `approval_id`, `capture_id` |
| `admit` | `plan_id`, `approval_id`, `capture_id` |
| `status` | `plan_id` |

通常の `work_id` / `timeout_millis` 入力も維持しています。
C3-D4で作る故障実行側は、計画の対象、直前の保護証拠、承認と実行意図を照合してから操作する必要があります。
`arm_fault` の成功だけを、故障を実行済み・実行してよい汎用権限として使いません。

計画・承認・work原観測・照会証拠・結果確定・復旧状態・受入レポートは、
同じ私有SQLiteへ保存します。照会証拠はハッシュとverifier build IDを検査して再読込します。
外部JSONファイルのPassや、自己申告のcommittedフラグを受け入れる経路はありません。
レポートは固定した訓練区間の履歴受入で、現在もDBが稼働・保護されているという常時判定ではありません。
現在の通常構成の判定には従来の `--product` と新しい接続資料を使います。

## ローカル検証と次に残ること

[専用ラボ](../../examples/local_pool_lab.rs)を `--recovery` 付きで実行します。
新規の専用DB・私有Unixソケットと、127.0.0.1の空きportだけを使います。
管理roleには、この検証DB内で必要なpg_control_system・pg_hba_file_rulesの参照権限だけを追加します。
ホストのファイアウォールや既存サービスは変更せず、最後に検証DBを停止しデータを保持します。

```sh
cargo run --locked --example local_pool_lab -- --recovery --pg-bin /absolute/postgresql/bin
```

- 実INSERTの応答を失った後に、nonce付きのcommitを独立照会して受け入れる。
- 結果確定までの停止、別承認でのpool交換、元IDの非再送、原観測Unknownの保持。
- 通常区間の23505を保持し、最後の保護照会が不足しても訓練Failを維持する。
- 行不在や別nonceの既存行、管理側のcatalog参照権限不足はUnknownにし、通常処理を再開しない。
- 承認の目的違い・期限・状態変更・再使用、区間重複・ID再分類、台帳と受入の再読込み。

今回の実測資料は `runs/local-pool-integration-2xv5madm/`、既存pool連携の回帰資料は
`runs/local-pool-integration-fjmgvujt/` に保存しました。

後続の[C3-D4](c3-d4-hp-pool-recovery.md)で、hp-ubuntuの専用環境への配置と故障復旧の実機受入を行いました。
