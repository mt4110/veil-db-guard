# Contributing

不具合報告には、OSとCPUアーキテクチャ、対象コミット、再現手順、期待結果と実際の結果を添えてください。認証情報と実環境の識別子は伏せてください。脆弱性の報告は [SECURITY.md](SECURITY.md) を参照してください。

## ローカル検証

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
npx --yes markdownlint-cli2@0.18.1
```

Rustは `rust-toolchain.toml` で固定しています。既定のテストはクラウド環境を作成しません。Markdown lintの対象は `.markdownlint-cli2.yaml` に記載しています。
