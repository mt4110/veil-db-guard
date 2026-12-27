# Veil DB Guard Open-Core Product Model

This document defines the boundary between the open-source core (`Apache-2.0`) and commercial Enterprise offerings for `veil-db-guard`.

## 1. Open-Source Core (Free, Self-Hosted)

- PostgreSQL least-privilege, sensitive-column, and RLS audit (`audit`)
- Offline database protection planner (`guard`) and isolated RLS verification suites (`bench-rls`, `agent-db-suite`)
- Single-command onboarding (`init`), deterministic policy/SQL diagnostics (`doctor`), and OTel JSON / CEF SIEM export (`export-siem`)
- Cross-platform release binaries with SHA-256 checksums and `Cargo.lock` dependency SBOM

## 2. Commercial Enterprise Tier

- Continuous multi-database fleet drift monitoring (PostgreSQL, Cloud SQL, AWS RDS) with automatic `veil-proxy` Kill-Switch triggers on `SQLSTATE 42501` spikes
- Native SIEM/SOAR streaming connectors and signed compliance evidence bundles (`veil-arena` BFT quorum certificates)
- Contracted SLA, migration gate CI integration support, and custom policy packs

## 3. 5-Minute Quickstart

```bash
veil-db-guard init --dir ./veil-db-home --database app_db --app-role app_agent_ro
veil-db-guard doctor --dir ./veil-db-home
```
