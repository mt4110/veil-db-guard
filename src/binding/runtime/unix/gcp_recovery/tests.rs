use super::*;

fn signer() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[19; 32]).unwrap()
}

fn snapshot() -> Snapshot {
    Snapshot {
        generation: "a".repeat(64),
        invariant_digest: "b".repeat(64),
        version: 7,
        required: Some(true),
    }
}

fn scope(now: u64) -> FaultScope {
    let snapshot = snapshot();
    let source = |id: &str| SourceSnapshotRef {
        source_id: id.into(),
        registration_id: id.into(),
        revision_digest: "3".repeat(64),
        boundary: SourceBoundaryKind::GceHostNetwork,
    };
    FaultScope {
        app_bundle_digest: "1".repeat(64),
        target_generation: snapshot.generation.clone(),
        target_native_id: "training-target".into(),
        database: "veil_training".into(),
        app_role: "veil_app".into(),
        app_source: source("app"),
        recovery_source: source("recovery"),
        recovery_role: "veil_recovery".into(),
        recovery_request_digest: "2".repeat(64),
        change_hash: "3".repeat(64),
        close_operation_id: "closed".into(),
        settings_digest: settings_digest(&snapshot),
        target_marker: "4".repeat(64),
        recovery_key: signer().public_key().as_ref().try_into().unwrap(),
        issued_at: now - 10,
        expires_at: now + 40,
    }
}

fn request(scope: &FaultScope, now: u64) -> ResolutionRequest {
    ResolutionRequest {
        plan: FaultPlan {
            scope_digest: scope.digest(),
            app_instance: "5".repeat(64),
            checkout: CheckoutIdentity {
                pool_generation: 2,
                checkout_sequence: 1,
                socket_inode: 10,
                socket_cookie: Some(11),
                backend: BackendRef {
                    pid: 5,
                    started_at_micros: 123,
                    marker: "vdg-test".into(),
                },
            },
            work: WorkSlot {
                id: "fault-work".into(),
                not_before: now - 1,
                deadline: now + 10,
            },
            normal_before: "6".repeat(64),
            normal_after: "7".repeat(64),
            replacement_generation: 3,
            expires_at: now + 30,
        },
        nonce: "8".repeat(64),
        dispatched_at: now,
    }
}

fn temp_journal() -> (tempfile::TempDir, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let journal = dir.path().join("fault.sqlite3");
    (dir, journal)
}

fn offline_pool(journal: Connection, scope: FaultScope, instance: String) -> GcpRecoveryPool {
    GcpRecoveryPool {
        pool: None,
        journal: Mutex::new(journal),
        scope,
        app_instance: instance,
        directory: "/unused".into(),
    }
}

fn insert_plan(db: &Connection, plan: &FaultPlan) {
    db.execute(
        "INSERT INTO fault_plan(id, body, digest, state) VALUES (1, ?1, ?2, 'planned')",
        params![encode(plan).unwrap(), plan.digest()],
    )
    .unwrap();
}

#[test]
fn dispatch_intent_survives_reopen_and_missing_resolution_stays_unknown() {
    let now = crate::domain::now();
    let scope = scope(now);
    let request = request(&scope, now);
    let (_dir, path) = temp_journal();
    let (db, created) = open_journal(&path, &scope).unwrap();
    assert!(created);
    insert_plan(&db, &request.plan);
    let app = offline_pool(db, scope.clone(), request.plan.app_instance.clone());
    let baseline = signed_check(&signer(), RecoveryProbe::Baseline(&request.plan), now, true);
    app.approve(
        &request.plan.digest(),
        "approved",
        "operator",
        ApprovalPhase::Fault,
        now + 10,
    )
    .unwrap();
    {
        let mut db = app.journal.lock().unwrap();
        assert!(begin_fault(&mut db, &request, "wrong-approval", &baseline).is_err());
        assert_eq!(stored(&db).unwrap().unwrap().1, RecoveryState::Planned);
        begin_fault(&mut db, &request, "approved", &baseline).unwrap();
    }
    drop(app);

    let (db, created) = open_journal(&path, &scope).unwrap();
    assert!(!created);
    let restarted = offline_pool(db, scope.clone(), "9".repeat(64));
    assert_eq!(
        restarted.resolution_request().unwrap().digest(),
        request.digest()
    );
    assert!(restarted.checkout().is_err());
    assert_eq!(
        restarted.status().unwrap().original_outcome,
        Some(WorkVerdict::Unknown)
    );
    {
        let mut db = restarted.journal.lock().unwrap();
        assert!(begin_fault(&mut db, &request, "approved", &baseline).is_err());
    }
    let negative = signed_check(&signer(), RecoveryProbe::Resolve(&request), now, false);
    let positive = signed_check(&signer(), RecoveryProbe::Resolve(&request), now, true);
    assert_eq!(
        restarted.admit_resolution(&negative).unwrap().state,
        RecoveryState::Unknown
    );
    assert!(restarted.admit_resolution(&positive).is_err());
    assert!(
        restarted
            .approve(
                &request.plan.digest(),
                "replace",
                "operator",
                ApprovalPhase::Resume,
                now + 10,
            )
            .is_err()
    );
}

#[test]
fn signatures_reject_different_nonce_stale_time_and_other_key() {
    let now = crate::domain::now();
    let scope = scope(now);
    let request = request(&scope, now);
    let probe = RecoveryProbe::Resolve(&request);
    let signed = signed_check(&signer(), probe, now, true);
    assert!(signed.verify(&scope, probe, now).is_ok());
    let stale = signed_check(&signer(), probe, now - 1, true);
    assert!(stale.verify(&scope, probe, now).is_err());
    let wrong = Ed25519KeyPair::from_seed_unchecked(&[25; 32]).unwrap();
    let foreign = signed_check(&wrong, probe, now, true);
    assert!(foreign.verify(&scope, probe, now).is_err());
    let different = ResolutionRequest {
        plan: request.plan.clone(),
        nonce: "9".repeat(64),
        dispatched_at: now,
    };
    assert!(
        signed
            .verify(&scope, RecoveryProbe::Resolve(&different), now)
            .is_err()
    );
    assert!(
        signed
            .verify(&scope, RecoveryProbe::Baseline(&request.plan), now)
            .is_err()
    );
    assert!(
        signed
            .verify(&scope, probe, request.plan.expires_at)
            .is_err()
    );

    let mut snapshot = snapshot();
    assert!(
        scope
            .check_closure(
                CheckedClosure {
                    snapshot: &snapshot,
                    observed_at: now
                },
                now
            )
            .is_ok()
    );
    assert!(
        scope
            .check_closure(
                CheckedClosure {
                    snapshot: &snapshot,
                    observed_at: now - 1
                },
                now
            )
            .is_err()
    );
    snapshot.version += 1;
    assert!(
        scope
            .check_closure(
                CheckedClosure {
                    snapshot: &snapshot,
                    observed_at: now
                },
                now
            )
            .is_err()
    );
}

fn completed_journal(
    db: &Connection,
    request: &ResolutionRequest,
) -> (RecoveryStatement, RecoveryStatement) {
    let at = request.dispatched_at;
    let plan = &request.plan;
    let baseline = signed_check(&signer(), RecoveryProbe::Baseline(plan), at, true);
    let resolution = signed_check(&signer(), RecoveryProbe::Resolve(request), at + 2, true);
    let resolution_json = encode(&resolution).unwrap();
    insert_plan(db, plan);
    db.execute(
        "UPDATE fault_plan SET state='resumed', request=?1, baseline=?2, resolution=?3 WHERE id=1",
        params![
            encode(request).unwrap(),
            encode(&baseline).unwrap(),
            resolution_json
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO fault_approvals VALUES ('fault-id','fault',?1,'operator',?2,NULL,1),
         ('resume-id','resume',?1,'operator',?2,?3,1)",
        params![plan.digest(), at + 10, resolution_json],
    )
    .unwrap();
    record_completion(db, plan, ApprovalPhase::Fault, at + 1).unwrap();
    record_completion(db, plan, ApprovalPhase::Resume, at + 3).unwrap();
    (baseline, resolution)
}

#[test]
fn receipt_rereads_historical_evidence_without_writing_or_opening_a_pool() {
    let at = crate::domain::now() - 60;
    let scope = scope(at);
    let request = request(&scope, at);
    let (_dir, path) = temp_journal();
    assert!(RecoveryReceipt::read(&scope, &path).is_err());
    assert!(!path.exists());
    let (db, _) = open_journal(&path, &scope).unwrap();
    completed_journal(&db, &request);
    drop(db);
    let before = std::fs::read(&path).unwrap();
    let receipt = RecoveryReceipt::read(&scope, &path).unwrap();
    let uid = unsafe { libc::geteuid() };
    assert!(RecoveryReceipt::read_for_app(&scope, &path, uid ^ 1).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(receipt.target_native_id(), scope.target_native_id);
    assert_eq!(receipt.target_generation(), scope.target_generation);
    assert_eq!(receipt.settings_digest(), scope.settings_digest);
    assert_eq!(receipt.close_operation_id(), scope.close_operation_id);
    assert_eq!(receipt.change_hash(), scope.change_hash);
    assert_eq!(receipt.plan_digest(), request.plan.digest());
    assert_eq!(receipt.normal_before_digest(), request.plan.normal_before);
    assert_eq!(receipt.normal_after_digest(), request.plan.normal_after);
    assert_eq!(receipt.dispatched_at(), at);
    assert_eq!(receipt.fault_at(), at + 1);
    assert_eq!(receipt.resumed_at(), at + 3);
    assert_eq!(receipt.original_outcome(), WorkVerdict::Unknown);
    assert_eq!(receipt.state(), RecoveryState::Resumed);

    let mut foreign = scope.clone();
    foreign.close_operation_id = "other-close".into();
    assert!(RecoveryReceipt::read(&foreign, &path).is_err());
    let symlink = path.with_extension("link");
    std::os::unix::fs::symlink(&path, &symlink).unwrap();
    assert!(RecoveryReceipt::read(&scope, &symlink).is_err());
}

#[test]
fn receipt_requires_signed_positive_resolution_and_completed_ordered_phases() {
    let at = crate::domain::now() - 60;
    let scope = scope(at);
    let request = request(&scope, at);
    let (_dir, path) = temp_journal();
    let (db, _) = open_journal(&path, &scope).unwrap();
    let (baseline, resolution) = completed_journal(&db, &request);
    let read = || RecoveryReceipt::read(&scope, &path);

    db.execute("UPDATE fault_plan SET state='resolved' WHERE id=1", [])
        .unwrap();
    assert!(read().is_err());
    db.execute("UPDATE fault_plan SET state='resumed' WHERE id=1", [])
        .unwrap();
    db.execute(
        "UPDATE fault_completion SET observed_at=?1 WHERE phase='resume'",
        [at],
    )
    .unwrap();
    assert!(read().is_err());
    db.execute(
        "UPDATE fault_completion SET observed_at=?1 WHERE phase='resume'",
        [at + 3],
    )
    .unwrap();
    db.execute(
        "UPDATE fault_approvals SET consumed=0 WHERE phase='resume'",
        [],
    )
    .unwrap();
    assert!(read().is_err());
    db.execute(
        "UPDATE fault_approvals SET consumed=1 WHERE phase='resume'",
        [],
    )
    .unwrap();

    let negative = signed_check(&signer(), RecoveryProbe::Resolve(&request), at + 2, false);
    let forged = RecoveryStatement {
        confirmed: true,
        ..negative
    };
    db.execute(
        "UPDATE fault_plan SET resolution=?1 WHERE id=1",
        [encode(&forged).unwrap()],
    )
    .unwrap();
    assert!(read().is_err());
    db.execute(
        "UPDATE fault_plan SET resolution=?1, baseline=NULL WHERE id=1",
        [encode(&resolution).unwrap()],
    )
    .unwrap();
    assert!(read().is_err());
    db.execute(
        "UPDATE fault_plan SET baseline=?1 WHERE id=1",
        [encode(&baseline).unwrap()],
    )
    .unwrap();
    assert!(read().is_ok());
    db.execute(
        "UPDATE fault_completion SET plan='foreign' WHERE phase='fault'",
        [],
    )
    .unwrap();
    assert!(read().is_err());
}

#[tokio::test]
#[ignore = "requires a dedicated private Unix PostgreSQL instance with the C3-D synthetic schema"]
async fn dedicated_postgres_fault_and_independent_resolution() {
    let dir = std::path::PathBuf::from(std::env::var_os("VDG_C3_TEST_SOCKET").unwrap());
    let cancel = CancellationToken::new();
    let now = crate::domain::now();
    let snapshot = snapshot();
    let mut scope = scope(now);
    let change = crate::core::source_execution::tests::change();
    let mut bundle = ConnectionBundle::prepare(
        &change,
        "billing-access",
        "billing-runtime",
        "app-connector",
        2,
    )
    .unwrap();
    bundle.profile.database = scope.database.clone();
    bundle.profile.database_identity = scope.app_role.clone();
    bundle.target_generation = scope.target_generation.clone();
    scope.app_bundle_digest = bundle.digest();

    let (_temp, path) = temp_journal();
    #[cfg(target_os = "linux")]
    let reserved = std::env::var_os("VDG_C3_TEST_RESERVED")
        .map(|_| Arc::new(ReservedConnectorFd::new().unwrap()));
    #[cfg(target_os = "linux")]
    let access = reserved.as_ref().map(|_| {
        let metadata = std::fs::symlink_metadata(&dir).unwrap();
        UnixConnectorAccess {
            peer_uid: metadata.uid(),
            socket_gid: metadata.gid(),
        }
    });
    #[cfg(not(target_os = "linux"))]
    let access = None;
    let pool = if let Some(access) = access {
        let mut previous = bundle.clone();
        previous.pool_generation = 1;
        SessionPool::open_with_connector_access(previous, &dir, 1, access, &cancel)
            .await
            .unwrap()
    } else {
        SessionPool::open(bundle.clone(), &dir, 1, &cancel)
            .await
            .unwrap()
    };
    #[cfg(target_os = "linux")]
    if let Some(reserved) = reserved.as_ref() {
        pool.switch_with_reserved_connector_fd(1, bundle, &dir, reserved, &cancel)
            .await
            .unwrap();
    }
    let checkout = pool.checkout().unwrap();
    #[cfg(target_os = "linux")]
    let adopted = reserved.is_some();
    #[cfg(not(target_os = "linux"))]
    let adopted = false;
    let app = if adopted {
        #[cfg(target_os = "linux")]
        {
            GcpRecoveryPool::adopt(scope.clone(), pool, &checkout, &dir, &path).unwrap()
        }
        #[cfg(not(target_os = "linux"))]
        unreachable!()
    } else {
        let (db, _) = open_journal(&path, &scope).unwrap();
        GcpRecoveryPool {
            pool: Some(pool),
            journal: Mutex::new(db),
            scope: scope.clone(),
            app_instance: new_nonce().unwrap(),
            directory: dir.clone(),
        }
    };
    let mut request = request(&scope, now);
    let normal = |id: &str, started_at| WorkPlan {
        operation_id: scope.close_operation_id.clone(),
        change_hash: scope.change_hash.clone(),
        target_native_id: scope.target_native_id.clone(),
        target_generation: scope.target_generation.clone(),
        settings_digest: scope.settings_digest.clone(),
        app_source: scope.app_source.source_id.clone(),
        recovery_source: scope.recovery_source.source_id.clone(),
        workload_digest: "6".repeat(64),
        started_at,
        finished_at: started_at + 3,
        max_gap_seconds: 5,
        slots: vec![WorkSlot {
            id: id.into(),
            not_before: started_at + 1,
            deadline: started_at + 2,
        }],
        runtime_requests: vec![format!("{id}-runtime")],
        app_connection_request: format!("{id}-app"),
        recovery_connection_request: format!("{id}-recovery"),
    };
    let before = normal("pre-fault", now - 5);
    let after = normal("post-fault", now + 11);
    let plan = app
        .plan_fault(
            &checkout,
            request.plan.work.clone(),
            [&before, &after],
            3,
            request.plan.expires_at,
        )
        .unwrap();
    request.plan = plan.clone();

    let mut recovery = AppSession::connect_parameters(
        &SessionParameters {
            digest: scope.digest(),
            generation: 2,
            database: scope.database.clone(),
            identity: scope.recovery_role.clone(),
            socket_port: 5432,
        },
        &dir,
        access,
        &cancel,
    )
    .await
    .unwrap();
    assert!(
        query_recovery(&mut recovery.client, &scope, RecoveryProbe::Baseline(&plan))
            .await
            .unwrap()
    );
    assert!(
        !query_recovery(
            &mut recovery.client,
            &scope,
            RecoveryProbe::Resolve(&request)
        )
        .await
        .unwrap()
    );
    let baseline = signed_check(
        &signer(),
        RecoveryProbe::Baseline(&plan),
        crate::domain::now(),
        true,
    );
    app.approve(
        &plan.digest(),
        "fault-approval",
        "operator",
        ApprovalPhase::Fault,
        now + 10,
    )
    .unwrap();
    let closure = || CheckedClosure {
        snapshot: &snapshot,
        observed_at: crate::domain::now(),
    };

    // Even the same physical connection under a new lease is stale.
    drop(checkout);
    let stale_checkout = app.checkout().unwrap();
    assert!(
        app.dispatch_fault(
            &plan,
            "fault-approval",
            stale_checkout,
            &baseline,
            closure(),
            &cancel
        )
        .await
        .is_err()
    );
    assert_eq!(app.status().unwrap().state, RecoveryState::Planned);

    // The next dedicated lease has a new plan and fresh baseline. Resetting the
    // local fixture here only removes the unexecuted test plan.
    let checkout = app.checkout().unwrap();
    let mut plan = plan;
    plan.checkout = app.identity(&checkout).unwrap();
    {
        let db = app.journal.lock().unwrap();
        db.execute(
            "UPDATE fault_plan SET body=?1,digest=?2 WHERE id=1",
            params![encode(&plan).unwrap(), plan.digest()],
        )
        .unwrap();
    }
    let baseline = signed_check(
        &signer(),
        RecoveryProbe::Baseline(&plan),
        crate::domain::now(),
        true,
    );
    app.approve(
        &plan.digest(),
        "fresh-fault",
        "operator",
        ApprovalPhase::Fault,
        now + 10,
    )
    .unwrap();
    let dispatched = app
        .dispatch_fault(
            &plan,
            "fresh-fault",
            checkout,
            &baseline,
            closure(),
            &cancel,
        )
        .await
        .unwrap();
    #[cfg(target_os = "linux")]
    if let Some(reserved) = reserved.as_ref() {
        assert_ne!(
            live_socket_inode(reserved.fd() as i32).unwrap(),
            plan.checkout.socket_inode
        );
    }
    assert!(app.checkout().is_err());
    assert!(
        app.resume_pool("fresh-fault", closure(), &cancel)
            .await
            .is_err()
    );

    // Socket close propagation is asynchronous. Wait on the local test server
    // before taking the one planned resolution sample.
    for _ in 0..100 {
        let pid = i32::try_from(plan.checkout.backend.pid).unwrap();
        let present = recovery
            .client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid=$1)",
                &[&pid],
            )
            .await
            .unwrap()
            .get::<_, bool>(0);
        if !present {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let wrong = ResolutionRequest {
        plan: plan.clone(),
        nonce: "f".repeat(64),
        dispatched_at: dispatched.dispatched_at,
    };
    assert!(
        !query_recovery(&mut recovery.client, &scope, RecoveryProbe::Resolve(&wrong))
            .await
            .unwrap()
    );
    let confirmed = query_recovery(
        &mut recovery.client,
        &scope,
        RecoveryProbe::Resolve(&dispatched),
    )
    .await
    .unwrap();
    assert!(confirmed);
    let proof = signed_check(
        &signer(),
        RecoveryProbe::Resolve(&dispatched),
        crate::domain::now(),
        confirmed,
    );
    assert_eq!(
        app.admit_resolution(&proof).unwrap().state,
        RecoveryState::Resolved
    );
    assert!(app.admit_resolution(&proof).is_err());
    app.approve(
        &plan.digest(),
        "replace",
        "operator",
        ApprovalPhase::Resume,
        now + 10,
    )
    .unwrap();
    #[cfg(target_os = "linux")]
    let fresh = if let Some(reserved) = reserved.as_ref() {
        app.resume_with_reserved_fd("replace", closure(), reserved, &cancel)
            .await
            .unwrap()
    } else {
        app.resume_pool("replace", closure(), &cancel)
            .await
            .unwrap();
        app.checkout().unwrap()
    };
    #[cfg(not(target_os = "linux"))]
    let fresh = {
        app.resume_pool("replace", closure(), &cancel)
            .await
            .unwrap();
        app.checkout().unwrap()
    };
    assert!(
        app.resume_pool("replace", closure(), &cancel)
            .await
            .is_err()
    );
    #[cfg(target_os = "linux")]
    if let Some(reserved) = reserved.as_ref() {
        let sample = fresh.session.sample().unwrap();
        assert_eq!(sample.socket_fd, reserved.fd() as i32);
        let recorded: String = app
            .journal
            .lock()
            .unwrap()
            .query_row(
                "SELECT body FROM fault_replacement WHERE plan=?1",
                [plan.digest()],
                |row| row.get(0),
            )
            .unwrap();
        let identity: CheckoutIdentity = serde_json::from_str(&recorded).unwrap();
        assert_eq!(identity.checkout_sequence, fresh.record.sequence);
        assert_eq!(identity.socket_inode, sample.socket_inode);
        assert_eq!(identity.socket_cookie, sample.socket_cookie);
        assert_eq!(identity.backend, fresh.backend_ref().unwrap());
    }
    assert_eq!(fresh.generation(), 3);
    assert_ne!(fresh.backend_ref().unwrap(), plan.checkout.backend);
    assert_eq!(
        app.status().unwrap().original_outcome,
        Some(WorkVerdict::Unknown)
    );
    let receipt = RecoveryReceipt::read(&scope, &path).unwrap();
    assert_eq!(receipt.dispatched_at(), dispatched.dispatched_at);
    assert!(receipt.dispatched_at() <= receipt.fault_at());
    assert!(receipt.fault_at() <= receipt.resumed_at());
}
