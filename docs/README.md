# ドキュメント

## やりたいことから探す

| やりたいこと | 読むページ |
| --- | --- |
| 資格情報なしでCLIを試す | [ローカル実行手順](local-usage.md) |
| 自分のDBが対象か確認する | [対応する構成と検証状況](support-matrix.md) |
| 正規アプリを止めずに既存DBを保護する設計を見る | [最初の一構成と製品の合格条件](core/existing-db-acceptance.md) |
| 既存DB向けの計画・承認・台帳を試す | [既存DB保護のローカル手順](core/local-usage.md) |
| GCPの接続結果と拒否理由を調べる | [GCPの接続確認CLI](gcp-cli.md) |
| 停止した導入で追加したIAM権限を戻す | [限定補償の操作手順](core/k12-owned-compensation.md#実装された操作) |
| マイグレーション後に接続保護を確認する | [RunBook](migration-verification-runbook.md) |
| ビルドやテストを実行する | [ビルド環境](build-environment.md) |

## 設計・検証・作業計画

- [要求と対象範囲](requirements.md)、[基本設計](basic-design.md)、[詳細設計](detailed-design.md)
- [既存DB保護の設計](core/README.md)、[検証設計](verification.md)、[ローカル検証記録](local-validation.md)
- [GCPの初回実機試験](gcp-feasibility.md)、[直通制限とIAM拒否の追試](gcp-rejection-validation.md)
- [接続試験の検証](probe-validation.md)、[判定器の検証](evaluator-validation.md)、[依存と実行環境の選定](dependency-decisions.md)
- [タスク一覧](tasks.md)、[マイルストーン](milestones.md)、[作業パッケージ](work-packages/README.md)

各試験記録は実施時点の対象と結果を示します。現在の実装と検証範囲は対応表とタスク一覧を参照してください。
