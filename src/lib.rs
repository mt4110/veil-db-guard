pub mod adapters;
pub mod aws_inventory;
pub mod config;
pub mod core;
pub mod deferred_route_store;
pub mod domain;
pub mod evaluator;
pub mod evidence_store;
pub mod gcp;
pub mod operation_store;
pub mod planner;
pub mod probe;
pub mod report;
pub mod store;

pub const BUILD_ID: &str = env!("VDG_BUILD_ID");

pub mod guard_cli;
mod observation_cli;

pub mod binding;

pub mod native_cli;

pub mod aws_native_cli;

mod qualification_cli;

mod k11_cli;
mod migration_cli;

mod c3_cli;

pub mod agent_db_suite;
pub mod local_postgres_cli;
pub mod onboarding;
pub mod pg_audit;
pub mod pg_rls_bench;
