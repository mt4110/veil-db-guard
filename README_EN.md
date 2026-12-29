# Veil DB Guard

[日本語](README.md)

**Veil DB Guard is a CLI for developers and operators who manage PostgreSQL or MySQL access.** It helps you check whether database access controls work on real connections.

Suppose your app should connect through an approved route while direct access should be blocked. Veil DB Guard evaluates successful access through the approved route and rejection through the prohibited route separately. A timeout alone leaves the result `Unknown`. By separating configuration acceptance from observed protection, it gives you evidence to decide when a change is complete.

Veil DB Guard runs alongside your database. It does not host the database, proxy application traffic, or apply changes during planning.

## Try it locally

With Rust installed through rustup, run this from the repository root. The toolchain version is pinned in `rust-toolchain.toml`. The example generates a plan using synthetic input and requires no cloud credentials.

```sh
mkdir -p runs
out="$(mktemp -d runs/quickstart.XXXXXX)"
cargo run --locked -- plan --config examples/local.yaml --sandbox --out "$out/plan"
cat "$out/plan/plan.json"
```

The generated plan describes the sample sandbox. Follow the [offline walkthrough](docs/local-usage.md) to replay observations and read a report.

### Agent SQL Guard (`sql-guard`)

Fail-closed SQL screening and SQLite authorizer-enforced execution for coding agents and MCP tools (blocks destructive DDL/DML, `ATTACH`/`PRAGMA`, unallowlisted tables, and unbounded `SELECT`):

```sh
cargo run --locked -- sql-guard check \
  --sql "SELECT id, name FROM public.items LIMIT 20" \
  --allow-table public.items --max-limit 100 --json

cargo run --locked -- sql-guard exec-sqlite \
  --db ./app.sqlite \
  --sql "SELECT id, name FROM items LIMIT 10" \
  --allow-table items --max-limit 100 --json
```

## Supported profiles and validation

Target release: `v0.1.0`. The bounded profiles cover GCP Cloud SQL PostgreSQL and AWS RDS PostgreSQL or MySQL. Native changes require approval and `--allow-native-changes`. See the [support matrix](docs/support-matrix.md) for local results, earlier limited Cloud SQL trials, and the remaining cloud validation.

Observation connections are read-only. A transaction probe against a real database creates a schema and tables and writes synthetic data within a dedicated test scope. Review the [probe scope](docs/probe-validation.md) before running it.

## Reading a report

This illustrative example shows how different evidence leads to different outcomes.

| Check | Result | Evidence |
| --- | --- | --- |
| Authorized application connection | Pass | Authentication and SQL execution succeeded on the approved route |
| Prohibited direct connection | Fail | The prohibited route accepted a connection |
| Unauthorized IAM principal | Unknown | A timeout alone cannot identify the rejection cause |

See the [post-migration verification runbook](docs/migration-verification-runbook.md) for the local PostgreSQL workflow.

## Project information

- [Local usage](docs/local-usage.md) and [design and validation documents](docs/README.md)
- [Contributing](CONTRIBUTING.md) and [security reporting](SECURITY.md)
- [Apache-2.0 license](LICENSE) and [licensing notes](LICENSE.md)
