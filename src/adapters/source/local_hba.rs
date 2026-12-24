//! Read-only import of a controller-owned local HBA acceptance dossier.
//! An explicit out-of-band pin set is the trust root. Hashes alone are NOT source
//! authentication; the caller opts into trusting this local controller capture.
use crate::core::{
    hash_bytes,
    local_hba::{self, LocalHbaCapture, LocalHbaPhase, LocalHbaReport},
    policy::{valid_hash, valid_id},
    state::StateValue,
};
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Trust {
    pub contract: String,
    pub source_id: String,
    pub container_name: String,
    pub container_id: String,
    pub generation: String,
    pub operations: [String; 3],
    pub files: BTreeMap<String, String>,
}
const FILES: [&str; 7] = [
    "operations.sqlite",
    "checks.json",
    "app-events.json",
    "summary.json",
    "isolation.json",
    "errors.json",
    "accepted-adapter.py",
];
type Result<T> = std::result::Result<T, &'static str>;
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err("LOCAL_HBA_EVIDENCE_INCONSISTENT")
    }
}
fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key].as_str().ok_or("LOCAL_HBA_FIELD_MISSING")
}
fn number(v: &Value, key: &str) -> Result<f64> {
    v[key]
        .as_f64()
        .filter(|n| n.is_finite() && *n > 0.0 && *n < u32::MAX as f64)
        .ok_or("LOCAL_HBA_TIME_INVALID")
}
fn file(root: &Path, name: &str) -> Result<Vec<u8>> {
    let p = root.join(name);
    let meta = std::fs::symlink_metadata(&p).map_err(|_| "LOCAL_HBA_FILE_MISSING")?;
    require(meta.is_file() && !meta.file_type().is_symlink() && meta.len() <= 16 * 1024 * 1024)?;
    std::fs::read(p).map_err(|_| "LOCAL_HBA_READ_FAILED")
}
fn python_digest(v: &Value) -> String {
    // Python json.dumps(sort_keys=True)'s separators. The contract contains ASCII
    // identifiers only; no general-purpose cross-language canonicalization claim.
    let raw = serde_json::to_string(v).expect("JSON value");
    let mut spaced = String::new();
    let (mut quoted, mut escaped) = (false, false);
    for c in raw.chars() {
        spaced.push(c);
        if quoted {
            if escaped {
                escaped = false
            } else if c == '\\' {
                escaped = true
            } else if c == '"' {
                quoted = false
            }
        } else if c == '"' {
            quoted = true
        } else if c == ':' || c == ',' {
            spaced.push(' ')
        }
    }
    hash_bytes(spaced.as_bytes())
}
pub(crate) fn report(root: &Path, ledger: &Path, trust: &Path, now: u64) -> Result<LocalHbaReport> {
    let bytes = crate::config::read_bounded(trust, 16384).map_err(|_| "LOCAL_HBA_TRUST_MISSING")?;
    let t: Trust = serde_json::from_slice(&bytes).map_err(|_| "LOCAL_HBA_TRUST_INVALID")?;
    require(
        t.contract == "local-controller-hba-archive-v1"
            && valid_id(&t.source_id)
            && t.container_name.starts_with("vdg-c3d-")
            && valid_id(&t.container_name)
            && valid_hash(&t.container_id)
            && valid_hash(&t.generation)
            && t.operations.iter().all(|id| valid_id(id))
            && t.operations.iter().collect::<BTreeSet<_>>().len() == 3,
    )?;
    require(
        t.files.len() == FILES.len()
            && FILES
                .iter()
                .all(|f| t.files.get(*f).is_some_and(|h| valid_hash(h))),
    )?;
    require(!root.is_symlink() && root.is_dir())?;
    let mut files = BTreeMap::new();
    for name in FILES {
        let content = file(root, name)?;
        require(hash_bytes(&content) == t.files[name])?;
        files.insert(name, content);
    }
    require(
        ledger.canonicalize().ok() == root.join("operations.sqlite").canonicalize().ok()
            && ledger.exists(),
    )?;
    for suffix in ["-wal", "-shm", "-journal"] {
        require(!root.join(format!("operations.sqlite{suffix}")).exists())?;
    }
    let json = |name: &str| {
        serde_json::from_slice::<Value>(&files[name]).map_err(|_| "LOCAL_HBA_JSON_INVALID")
    };
    let isolation = json("isolation.json")?;
    require(
        isolation["id"] == t.container_id
            && isolation["network"] == "none"
            && isolation["ports"] == serde_json::json!({})
            && isolation["running"].is_boolean(),
    )?;
    let checks = json("checks.json")?;
    let checks = checks
        .as_array()
        .filter(|a| a.len() <= 1024)
        .ok_or("LOCAL_HBA_CHECKS_INVALID")?;
    let summary = json("summary.json")?;
    let changes = summary["changes"]
        .as_array()
        .filter(|a| a.len() == 3)
        .ok_or("LOCAL_HBA_PHASES_MISSING")?;
    let db = Connection::open_with_flags(
        ledger,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| "LOCAL_HBA_LEDGER_UNAVAILABLE")?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")
        .map_err(|_| "LOCAL_HBA_LEDGER_INVALID")?;
    let unresolved: u64 = db
        .query_row(
            "SELECT count(*) FROM operations WHERE state NOT IN ('Applied')",
            [],
            |r| r.get(0),
        )
        .map_err(|_| "LOCAL_HBA_LEDGER_INVALID")?;
    require(unresolved == 0)?;
    let mut phases = Vec::new();
    let mut previous: Option<Value> = None;
    let mut previous_end = 0.0;
    let latest_applied: f64 = db
        .query_row("SELECT max(finished) FROM operations", [], |r| r.get(0))
        .map_err(|_| "LOCAL_HBA_LEDGER_INVALID")?;
    for (index, id) in t.operations.iter().enumerate() {
        let (body, state, after, applied): (String, String, String, f64) = db
            .query_row(
                "SELECT body,state,after_json,finished FROM operations WHERE id=?",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .map_err(|_| "LOCAL_HBA_OPERATION_MISSING")?;
        if index == 2 {
            require(applied == latest_applied)?;
        }
        let plan: Value = serde_json::from_str(&body).map_err(|_| "LOCAL_HBA_PLAN_INVALID")?;
        let after: Value =
            serde_json::from_str(&after).map_err(|_| "LOCAL_HBA_SNAPSHOT_INVALID")?;
        let (saved, approval, expires): (String, String, f64) = db.query_row("SELECT plans.body,approvals.digest,approvals.expires FROM plans JOIN approvals USING(id) WHERE id=?", [id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|_| "LOCAL_HBA_APPROVAL_MISSING")?;
        let saved: Value = serde_json::from_str(&saved).map_err(|_| "LOCAL_HBA_PLAN_INVALID")?;
        let closed = index != 1;
        let change = &changes[index];
        let started = number(change, "started")?;
        let finished = number(change, "finished")?;
        require(
            change["phase"] == *id
                && started >= previous_end
                && started <= applied
                && applied <= finished
                && finished - started <= 45.0,
        )?;
        previous_end = finished;
        require(
            state == "Applied"
                && plan == saved
                && plan["id"] == *id
                && plan["container"] == t.container_name
                && approval == python_digest(&plan)
                && expires >= applied
                && expires - applied <= 120.0,
        )?;
        require(
            plan["action"] == if closed { "close" } else { "restore" }
                && plan["before"]["required"] == !closed
                && after["required"] == closed
                && plan["before"]["generation"] == t.generation
                && after["generation"] == t.generation
                && plan["before"]["invariant"] == after["invariant"],
        )?;
        let baseline = b"local all all trust\ninclude /veil-config/veil-managed.conf\n";
        let baseline_hex: String = baseline.iter().map(|v| format!("{v:02x}")).collect();
        require(after["invariant"] == python_digest(&Value::String(baseline_hex)))?;
        let config = format!(
            "# veil operation {id}\nhost all all 127.0.0.1/32 {}\n",
            if closed { "reject" } else { "trust" }
        );
        require(after["version"] == python_digest(&Value::String(config)))?;
        if let Some(prior) = &previous {
            require(plan["before"] == *prior)?;
        }
        if index == 1 {
            require(plan["close_id"] == t.operations[0])?;
        } else {
            require(plan["close_id"].is_null())?;
        }
        previous = Some(after.clone());
        let phase_checks: Vec<_> = checks.iter().filter(|c| c["phase"] == *id).collect();
        // All samples belong to this bounded phase. A timeout/conflict cannot be
        // discarded in favour of a later successful attempt.
        require(
            phase_checks
                .iter()
                .all(|c| number(c, "at").is_ok_and(|at| at >= applied && at <= finished)),
        )?;
        let native: Vec<_> = phase_checks
            .iter()
            .filter(|c| c.get("source").is_none())
            .collect();
        let direct = if !native.is_empty() && native.iter().all(|c| c["exit"]==0 && c["native"]["state"]=="Denied" && c["native"]["sqlstate"]=="28000" && c["native"]["message"]=="pg_hba.conf rejects connection for host \"127.0.0.1\", user \"veil_app\", database \"postgres\", no encryption") {StateValue::Denied}
            else if !native.is_empty() && native.iter().all(|c|c["exit"]==0 && c["native"]["state"]=="Allowed" && c["native"]["identity"]=="veil_app") {StateValue::Allowed}
            else {StateValue::Unknown};
        let unix = |user: &str| {
            let observations: Vec<_> = phase_checks
                .iter()
                .filter(|c| c["source"] == user)
                .collect();
            observations.len() == 1
                && observations[0]["new_unix_connection"] == true
                && observations[0]["stdout"].as_str().is_some_and(|s| {
                    let parts: Vec<_> = s.trim().split('|').collect();
                    parts.len() == 3
                        && parts[0] == user
                        && parts[1].parse::<u64>().is_ok_and(|v| v > 0)
                        && parts[2].parse::<u64>().is_ok()
                })
        };
        phases.push(LocalHbaPhase {
            id: id.clone(),
            revision: text(&after, "version")?.into(),
            started: started.floor() as u64,
            finished: finished.ceil() as u64,
            expected: if closed {
                StateValue::Denied
            } else {
                StateValue::Allowed
            },
            direct,
            app: unix("veil_app"),
            recovery: unix("veil_recovery"),
        });
    }
    // Baseline reachability is required for this close/restore/reclose recipe.
    let baseline: Vec<_> = checks
        .iter()
        .filter(|c| c["phase"] == "baseline" && c.get("source").is_none())
        .collect();
    let baseline_ok = !baseline.is_empty()
        && baseline.iter().all(|c| {
            c["exit"] == 0
                && c["native"]["state"] == "Allowed"
                && c["native"]["identity"] == "veil_app"
                && number(c, "at").is_ok_and(|at| {
                    at <= number(&changes[0], "started").unwrap_or(0.0)
                        && at >= number(&changes[0], "started").unwrap_or(0.0) - 5.0
                })
        });
    let events = json("app-events.json")?;
    let events = events
        .as_array()
        .filter(|a| a.len() <= 10000)
        .ok_or("LOCAL_HBA_EVENTS_MISSING")?;
    let mut ids = BTreeSet::new();
    let pid = events.first().and_then(|e| e["pid"].as_u64());
    use crate::core::{
        c3_work::WorkOutcome,
        local_work::{LocalWorkReason as R, LocalWorkReport, sql_outcome},
    };
    let mut work = LocalWorkReport::default();
    if !baseline_ok {
        work.record(WorkOutcome::TimedOut, R::MissingEvidence);
    }
    if !pid.is_some_and(|p| p > 0) {
        work.record(WorkOutcome::TimedOut, R::SessionChanged);
    }
    let mut end = 0.0;
    for e in events {
        let start = number(e, "started")?;
        let finish = number(e, "finished")?;
        if !e["id"].as_u64().is_some_and(|id| ids.insert(id)) {
            work.record(WorkOutcome::TimedOut, R::InvalidObservation);
        }
        if e["pid"].as_u64() != pid {
            work.record(WorkOutcome::TimedOut, R::SessionChanged);
        }
        if start > finish || start < end {
            work.record(WorkOutcome::TimedOut, R::InvalidObservation);
        }
        if finish - start > 3.0 || (end > 0.0 && start - end > 3.0) {
            work.record(WorkOutcome::TimedOut, R::ObservationGap);
        }
        end = finish;
    }
    let first = match events.first() {
        Some(e) => number(e, "started")?,
        None => {
            work.record(WorkOutcome::TimedOut, R::MissingEvidence);
            number(&changes[0], "started")? - 5.0
        }
    };
    if first > number(&changes[0], "started")?
        || number(&changes[0], "started")? - first > 5.0
        || end < number(&changes[2], "finished")? - 3.0
    {
        work.record(WorkOutcome::TimedOut, R::ObservationGap);
    }
    for c in changes {
        let start = number(c, "started")?;
        let finish = number(c, "finished")?;
        if !events
            .iter()
            .any(|e| number(e, "started").is_ok_and(|t| t >= start && t <= finish))
        {
            work.record(WorkOutcome::TimedOut, R::MissingEvidence);
        }
    }
    // Missing or malformed DB totals are not a proof of data loss.
    if let Some(counts) = summary["db_counts"].as_array().filter(|v| {
        v.len() == 4
            && v[0].as_u64().is_some()
            && v[1].as_u64().is_some()
            && ((v[0].as_u64() == Some(0) && v[2].is_null() && v[3].is_null())
                || (v[2].as_u64().is_some() && v[3].as_u64().is_some()))
    }) {
        let native_total = counts[0].as_u64().expect("checked");
        let native_unique = counts[1].as_u64().expect("checked");
        if native_total != native_unique || native_total < ids.len() as u64 {
            work.record(WorkOutcome::Failed, R::DataIntegrityMismatch);
        } else if native_total != events.len() as u64
            || counts[2].as_u64() != ids.first().copied()
            || counts[3].as_u64() != ids.last().copied()
        {
            work.record(WorkOutcome::TimedOut, R::MissingEvidence);
        }
    } else {
        work.record(WorkOutcome::TimedOut, R::MissingEvidence);
    }
    let errors = json("errors.json")?;
    if let Some(errors) = errors.as_array().filter(|v| v.len() <= 1024) {
        for error in errors {
            if !number(error, "at").is_ok_and(|t| {
                t >= first && t <= number(&changes[2], "finished").unwrap_or(0.0) + 3.0
            }) {
                work.record(WorkOutcome::TimedOut, R::ErrorOutsideCapture);
                continue;
            }
            match error["kind"].as_str() {
                Some("sql_error") => {
                    let outcome = sql_outcome(error["sqlstate"].as_str());
                    work.record(
                        outcome,
                        if outcome == WorkOutcome::Failed {
                            R::ConfirmedSqlFailure
                        } else {
                            R::UnclassifiedError
                        },
                    );
                }
                Some("data_integrity_mismatch") => {
                    work.record(WorkOutcome::Failed, R::DataIntegrityMismatch)
                }
                Some("timeout" | "TimeoutError") => work.record(WorkOutcome::TimedOut, R::TimedOut),
                Some("cancelled") => work.record(WorkOutcome::Cancelled, R::Cancelled),
                _ => work.record(WorkOutcome::TimedOut, R::UnclassifiedError),
            }
        }
    } else {
        work.record(WorkOutcome::TimedOut, R::MissingEvidence);
    }
    // Recheck immutable SQLite bytes after query to detect accidental concurrent edits.
    require(hash_bytes(&file(root, "operations.sqlite")?) == t.files["operations.sqlite"])?;
    local_hba::evaluate(
        LocalHbaCapture {
            source_id: t.source_id,
            database: "postgres".into(),
            app_identity: "veil_app".into(),
            recovery_identity: "veil_recovery".into(),
            container_id: t.container_id,
            generation: t.generation,
            digest: hash_bytes(&bytes),
            collector_build_digest: t.files["accepted-adapter.py"].clone(),
            stopped: isolation["running"] == false,
            boundary: crate::core::source::SourceBoundaryKind::LocalIsolatedPostgresNetwork,
            phases,
            work,
        },
        now,
    )
    .map_err(|_| "LOCAL_HBA_STATE_INVALID")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    struct Lab {
        dir: tempfile::TempDir,
        trust: Value,
    }
    impl Lab {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let p = dir.path();
            let db = Connection::open(p.join("operations.sqlite")).unwrap();
            db.execute_batch("CREATE TABLE plans(id TEXT PRIMARY KEY,body TEXT); CREATE TABLE approvals(id TEXT PRIMARY KEY,digest TEXT,expires REAL); CREATE TABLE operations(id TEXT PRIMARY KEY,body TEXT,state TEXT,after_json TEXT,finished REAL);").unwrap();
            let hex: String = b"local all all trust\ninclude /veil-config/veil-managed.conf\n"
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let mut snapshot = json!({"generation":"a".repeat(64),"version":"b".repeat(64),"required":false,"invariant":python_digest(&json!(hex))});
            let mut checks = vec![
                json!({"phase":"baseline","exit":0,"native":{"state":"Allowed","identity":"veil_app"},"at":999.5}),
            ];
            let mut changes = vec![];
            for (i, id) in ["close", "restore", "reclose"].iter().enumerate() {
                let start = 1000.0 + 10.0 * i as f64;
                let closed = i != 1;
                let plan = json!({"id":id,"action":if closed {"close"} else {"restore"},"close_id":if closed {Value::Null} else {json!("close")},"before":snapshot,"container":"vdg-c3d-test"});
                let config = format!(
                    "# veil operation {id}\nhost all all 127.0.0.1/32 {}\n",
                    if closed { "reject" } else { "trust" }
                );
                snapshot["required"] = json!(closed);
                snapshot["version"] = json!(python_digest(&json!(config)));
                db.execute(
                    "INSERT INTO plans VALUES(?,?)",
                    rusqlite::params![id, plan.to_string()],
                )
                .unwrap();
                db.execute(
                    "INSERT INTO approvals VALUES(?,?,?)",
                    rusqlite::params![id, python_digest(&plan), start + 100.0],
                )
                .unwrap();
                db.execute(
                    "INSERT INTO operations VALUES(?,?,?,?,?)",
                    rusqlite::params![
                        id,
                        plan.to_string(),
                        "Applied",
                        snapshot.to_string(),
                        start + 0.2
                    ],
                )
                .unwrap();
                changes.push(json!({"phase":id,"started":start,"finished":start+2.0}));
                checks.push(json!({"phase":id,"exit":0,"native":if closed {json!({"state":"Denied","sqlstate":"28000","message":"pg_hba.conf rejects connection for host \"127.0.0.1\", user \"veil_app\", database \"postgres\", no encryption"})} else {json!({"state":"Allowed","identity":"veil_app"})},"at":start+0.5}));
                for user in ["veil_app", "veil_recovery"] {
                    checks.push(json!({"phase":id,"source":user,"new_unix_connection":true,"stdout":format!("{user}|44|20\n"),"at":start+1.0}));
                }
            }
            drop(db);
            let events: Vec<_> = (0..25).map(|i|json!({"id":i+1,"pid":50,"started":999.0+i as f64,"finished":999.1+i as f64})).collect();
            for (name, value) in [
                ("checks.json", json!(checks)),
                ("app-events.json", json!(events)),
                ("errors.json", json!([])),
                (
                    "summary.json",
                    json!({"result":"Fail", "changes":changes,"db_counts":[25,25,1,25]}),
                ),
                (
                    "isolation.json",
                    json!({"id":"c".repeat(64),"network":"none","ports":{},"running":true}),
                ),
            ] {
                std::fs::write(p.join(name), value.to_string()).unwrap();
            }
            std::fs::write(
                p.join("accepted-adapter.py"),
                b"// veil-db-guard local_postgres Rust adapter fixture\n",
            )
            .unwrap();
            let trust = json!({"contract":"local-controller-hba-archive-v1","source_id":"hp-local","container_name":"vdg-c3d-test","container_id":"c".repeat(64),"generation":"a".repeat(64),"operations":["close","restore","reclose"],"files":{}});
            let mut lab = Self { dir, trust };
            lab.pin();
            lab
        }
        fn pin(&mut self) {
            for name in FILES {
                self.trust["files"][name] = json!(hash_bytes(
                    &std::fs::read(self.dir.path().join(name)).unwrap()
                ));
            }
            std::fs::write(self.dir.path().join("trust.json"), self.trust.to_string()).unwrap();
        }
        fn edit(&mut self, name: &str, change: impl FnOnce(&mut Value)) {
            let path = self.dir.path().join(name);
            let mut data = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            change(&mut data);
            std::fs::write(path, data.to_string()).unwrap();
            self.pin();
        }
        fn run(&self, now: u64) -> Result<LocalHbaReport> {
            report(
                self.dir.path(),
                &self.dir.path().join("operations.sqlite"),
                &self.dir.path().join("trust.json"),
                now,
            )
        }
    }
    #[test]
    fn confirmed_failure_is_fail_but_stopped_current_remains_unknown() {
        let mut lab = Lab::new();
        lab.edit("errors.json", |v| {
            *v = json!([{"kind":"sql_error","sqlstate":"23505","at":1010.5}])
        });
        let r = lab.run(1023).unwrap();
        assert_eq!(r.verdict, "Fail");
        assert_eq!(r.historical_verdict, "Fail");
        assert!(
            r.historical_work
                .reasons
                .contains(&crate::core::local_work::LocalWorkReason::ConfirmedSqlFailure)
        );
        lab.edit("isolation.json", |v| v["running"] = json!(false));
        let r = lab.run(1023).unwrap();
        assert_eq!(r.verdict, "Unknown");
        assert_eq!(r.historical_verdict, "Fail");
        assert_eq!(r.current_reasons, vec!["target_stopped"]);
    }
    #[test]
    fn timeout_cancel_legacy_error_and_missing_record_are_unknown_not_fail() {
        for error in [
            json!({"kind":"timeout","at":1010.5}),
            json!({"kind":"cancelled","at":1010.5}),
            json!({"kind":"ValueError","at":1010.5}),
            json!({"kind":"sql_error","sqlstate":"08006","at":1010.5}),
            json!({"kind":"sql_error","sqlstate":"57014","at":1010.5}),
            json!({"kind":"sql_error","sqlstate":"23505","at":99999.0}),
        ] {
            let mut lab = Lab::new();
            lab.edit("errors.json", |v| *v = json!([error]));
            let r = lab.run(1023).unwrap();
            assert_eq!(r.verdict, "Unknown");
            assert!(!r.historical_work.reasons.is_empty());
        }
        let mut lab = Lab::new();
        lab.edit("app-events.json", |v| {
            v.as_array_mut().unwrap().remove(8);
        });
        assert_eq!(lab.run(1023).unwrap().verdict, "Unknown");
    }
    #[test]
    fn missing_successes_cannot_hide_a_confirmed_failure() {
        let mut lab = Lab::new();
        lab.edit("app-events.json", |v| *v = json!([]));
        lab.edit("errors.json", |v| {
            *v = json!([{"kind":"sql_error","sqlstate":"40001","at":1010.5}])
        });
        assert_eq!(lab.run(1023).unwrap().verdict, "Fail");
        let mut lab = Lab::new();
        lab.edit("summary.json", |v| v["db_counts"] = json!([24, 24, 1, 25]));
        assert_eq!(lab.run(1023).unwrap().verdict, "Fail");
    }
    #[test]
    fn local_trust_contract_cannot_issue_cloud_source_requests_or_policies() {
        let (mut issued, _) = super::super::testsupport::fixture();
        assert!(issued.request.validate().is_ok());
        issued.request.evaluation_contract =
            crate::core::evidence::EvaluationContract::LocalControllerHbaV2;
        assert!(issued.request.validate().is_err());
        let mut policy = crate::core::policy::parse_policy(include_str!(
            "../../../examples/core-policy-v2.yaml"
        ))
        .unwrap();
        policy.evaluation.as_mut().unwrap().contract =
            crate::core::evidence::EvaluationContract::LocalControllerHbaV2;
        assert!(policy.validate().is_err());
    }
    #[test]
    fn fresh_scoped_product_uses_common_v2_and_ignores_declared_verdict() {
        let lab = Lab::new();
        let report = lab.run(1023).unwrap();
        assert_eq!(report.verdict, "Pass");
        assert_eq!(report.historical_verdict, "Pass");
        assert!(
            report
                .historical_phases
                .iter()
                .all(|r| r.schema_version == 2 && r.all_required_effects_satisfied)
        );
        assert_eq!(
            report.current.rows[0].desired.address.source.boundary,
            crate::core::source::SourceBoundaryKind::LocalIsolatedPostgresNetwork
        );
    }
    #[test]
    fn stale_or_stopped_is_not_current_protection() {
        let mut lab = Lab::new();
        assert_eq!(lab.run(2000).unwrap().verdict, "Unknown");
        lab.edit("isolation.json", |v| v["running"] = json!(false));
        let report = lab.run(1023).unwrap();
        assert_eq!(report.verdict, "Unknown");
        assert_eq!(report.historical_verdict, "Pass");
        assert!(!report.current.protection_evaluated);
    }
    #[test]
    fn timeout_missing_or_conflicting_native_response_never_passes() {
        for mutation in 0..4 {
            let mut lab = Lab::new();
            lab.edit("checks.json", |v| match mutation {
                0 => {
                    v[1]["native"] = json!({"state":"Unknown","cause":"timeout"});
                }
                1 => {
                    v.as_array_mut().unwrap().remove(1);
                }
                2 => {
                    v[1]["native"]["sqlstate"] = json!("28P01");
                }
                _ => {
                    let mut c = v[1].clone();
                    c["native"] = json!({"state":"Unknown"});
                    v.as_array_mut().unwrap().push(c);
                }
            });
            let report = lab.run(1023).unwrap();
            assert_eq!(report.historical_verdict, "Unknown");
            assert_eq!(report.verdict, "Unknown");
        }
    }
    #[test]
    fn explicit_connection_success_when_close_expected_is_failure() {
        let mut lab = Lab::new();
        lab.edit("checks.json", |v| {
            v[7]["native"] = json!({"state":"Allowed","identity":"veil_app"})
        });
        assert_eq!(lab.run(1023).unwrap().verdict, "Fail");
    }
    #[test]
    fn missing_unix_or_work_gap_keeps_product_unknown() {
        let mut lab = Lab::new();
        lab.edit("checks.json", |v| {
            v[2]["stdout"] = json!("wrong_user|1|1");
        });
        assert_eq!(lab.run(1023).unwrap().historical_verdict, "Unknown");
        let mut lab = Lab::new();
        lab.edit("app-events.json", |v| {
            v[5]["pid"] = json!(99);
        });
        assert_eq!(lab.run(1023).unwrap().verdict, "Unknown");
    }
    #[test]
    fn tampering_unresolved_operations_wrong_generation_or_broken_restore_are_rejected() {
        for mutation in 0..4 {
            let mut lab = Lab::new();
            if mutation == 0 {
                std::fs::write(lab.dir.path().join("checks.json"), "[]").unwrap();
            } else {
                let db = Connection::open(lab.dir.path().join("operations.sqlite")).unwrap();
                match mutation {
                    1 => {
                        db.execute(
                            "UPDATE operations SET state='Unknown' WHERE id='reclose'",
                            [],
                        )
                        .unwrap();
                    }
                    2 => {
                        db.execute(
                            "UPDATE operations SET after_json='{}' WHERE id='reclose'",
                            [],
                        )
                        .unwrap();
                    }
                    _ => {
                        let s: String = db
                            .query_row("SELECT body FROM operations WHERE id='restore'", [], |r| {
                                r.get(0)
                            })
                            .unwrap();
                        let mut v: Value = serde_json::from_str(&s).unwrap();
                        v["close_id"] = json!("foreign");
                        db.execute(
                            "UPDATE operations SET body=? WHERE id='restore'",
                            [v.to_string()],
                        )
                        .unwrap();
                    }
                }
                drop(db);
                lab.pin();
            }
            assert!(lab.run(1023).is_err());
        }
    }
    #[test]
    fn no_implicit_trust_or_unrelated_sqlite_file_or_wal() {
        let mut lab = Lab::new();
        lab.trust["contract"] = json!("gce-host-network-root-v1");
        lab.pin();
        assert!(lab.run(1023).is_err());
        let lab = Lab::new();
        std::fs::write(lab.dir.path().join("operations.sqlite-wal"), "unresolved").unwrap();
        assert!(lab.run(1023).is_err());
    }
}
