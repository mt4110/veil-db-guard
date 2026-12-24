CREATE SCHEMA veil_k13;
CREATE TABLE veil_k13.seed_marker (
    change_id text NOT NULL,
    seed_version text NOT NULL,
    run_marker text PRIMARY KEY,
    seeded_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
GRANT USAGE ON SCHEMA veil_k13 TO veil_app;
GRANT SELECT ON veil_k13.seed_marker TO veil_app;
