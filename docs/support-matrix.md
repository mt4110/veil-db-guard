# 初期対象行列（T01）

次の表は既存DB保護の実装対象です。対応する構成はバージョンや認証方式を限定しています。

| 構成 | 確認できている範囲 |
| --- | --- |
| [GCP Cloud SQL PostgreSQL 16.15](core/k05-native.md) | 導入とK12の限定補償はローカル検証。専用環境では接続確認CLIと拒否試験を実施 |
| [AWS RDS PostgreSQL 16.15](core/k07-aws.md) | 導入とK11の同一接続証拠受入はローカル検証。実RDS Proxyは未検証 |
| [AWS RDS MySQL 8.0.43](core/k08-mysql.md) | 限定した導入・接続経路はローカル検証。実RDS Proxyと同一接続の独立照合は未確認 |

実環境で既存DBへの導入を一通り終えた構成はありません。Linuxの確認範囲は[ビルド環境](build-environment.md)を参照してください。

以下は初期AWS観測CLI（T01）の対象と当時の確認記録です。

## 固定する対象

| 項目 | 初期対象 | 根拠・状態 |
| --- | --- | --- |
| 開発環境 | macOS ARM64 | ローカル`uname -m`でarm64確認。OSの配布互換性全体は未検証 |
| Rust/Cargo | 1.98.1 | ローカル`rustc --version`/`cargo --version`で確認。Rust toolchain変更は行っていない |
| AWS inventory backend | AWS CLI v2の固定read-onlyコマンド | 手元は2.36.50、arm64。確認したのは`aws --version`のみ。認証/API未実行 |
| engine | `postgres` / RDS PostgreSQL | Auroraや自己管理PostgreSQLとは区別 |
| engine version | `16.15` | 公開資料に基づく実装・サンドボックス候補。実リージョンでの作成可能性はT16 |
| region | `ap-northeast-1`（東京） | 対応表でPG16のProxy対応を確認。CLI設定で明示限定 |
| 認証 | `end_to_end_iam`のみ | 初期実装はStandardIamをUnsupportedTargetとして拒否。将来の標準IAM対応は別検証 |
| TLS | チェーン・ホスト名検証を伴うTLS、通常のPostgreSQL SSL negotiation | direct SSL negotiationは対象外 |
| Proxy | `POSTGRESQL`、5432、対象DB一つ、`target.proxy_name`必須 | ARNのresource IDからProxy名は導けないため名前を明示。API構成と接続観測を分離 |
| 試験元 | `sources[]`のid/kindとpath.source_id | kindはvpc_host/vpn/tunnel/local_lab。descriptionは入力専用で保存・表示・hashに含めない |
| 実証runner | Linux候補 | 具体的OS/arch/ホストはT16で固定。今回の動作確認対象ではない |
| 今回の接続先 | ローカルfixture/loopbackのみ | AWS認証、AWS API、実RDS/Proxy、VPN/SSM操作は今回実行しない |

RDSのrelease calendarは16.15のRDS公開日を2026-08-25、minorの標準サポート期限を2027年9月と記載しています。Proxy対応表は東京のPG16をall available versions、IAM対応表はPG16を全リージョンのall available versionsとしています。これは対象リージョンの現在のorderableな構成をAPI確認した結果ではありません。[RDS release calendar](https://docs.aws.amazon.com/AmazonRDS/latest/PostgreSQLReleaseNotes/postgresql-release-calendar.html)、[Proxy対応表](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.RDS_Fea_Regions_DB-eng.Feature.RDSProxy.html)、[IAM対応表](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.RDS_Fea_Regions_DB-eng.Feature.IamDatabaseAuthentication.html)。

E2E IAMの公式発表ではMySQL/PostgreSQLとProxy対応リージョンが対象です。実構成では`DefaultAuthScheme=IAM_AUTH`に加えDB側IAMとユーザー設定が必要です。[E2E IAM発表](https://aws.amazon.com/about-aws/whats-new/2025/09/amazon-rds-proxy-end-to-end-iam-authentication/)、[設定手順](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-proxy-iam-migration.html)。

## 受け入れる版と非対象

初期の接続試験対象版は16.15へ固定します。別minorのsnapshotを無条件に同等と評価せず、対象設定との不一致として扱います。将来のsecurity update等で固定版を変更する場合は、この表・設定例・fixture・試験条件を合わせて更新します。現在の実装進捗とローカル検証結果は別の検証記録に置きます。

標準IAM、PostgreSQL 17/18、MySQL/MariaDB/SQL Server、Aurora、Windows配布、Linuxでの実行、実AWS防御、既存DBへの導入、性能上限、デコイ、継続運用は今回のローカル検証では未確認です。別エンジン・版・リージョンを入力して、対応済みに見せる推測はしません。

## T16まで残す条件

| 未決事項 | AWS着手前の確認 |
| --- | --- |
| account ID、DB/Proxy ARN、endpoint | 明示対象と実行主体を照合。未設定のままAWSを探索しない |
| 16.15のリージョン内availability | 承認後にDescribeDBEngineVersionsと作成可能なinstance class等を確認。公開表だけで保証しない |
| instance class、AZ/subnet、費用 | IAMのメモリ負担、Proxy対応、実行時間・費用上限を固定 |
| 実行元・管理例外 | アプリと同じ経路の試験元、VPN/SSM利用の影響、復旧経路を固定 |
| 最小IAM/DB権限 | inventoryと接続を分離し、権限の許可/拒否を確認 |
| TLS/driver/プール | 実証に用いる版、信頼ストア、再接続・取消し・pinningの試験条件を固定 |
| 構築・片付け | CFN、SQL bootstrap、保持/削除対象、復旧と停止条件をレビュー |

`DescribeDBEngineVersions`はengine/version/statusを条件にでき、既定では利用可能な版だけを返します。T16で実行する候補であり、今回は呼びません。[公式API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBEngineVersions.html)。

synthetic account ID `000000000000`は例示用で、実CLIを起動するinspectでは認証処理前に拒否します。fixture用runnerとローカル検証はsynthetic IDを受け入れ、AWS実証へ昇格させません。

実行直前にも対応表・release calendar・料金を確認し、サンドボックス結果を既存本番DBの検証へ昇格させません。TLS・IAM・ネットワーク・証拠の詳しい限界は[AWS調査](aws-findings.md)を参照します。
