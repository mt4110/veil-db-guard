//! Dedicated C3-D training pool. The private app journal authorizes the
//! single dispatch. Recovery statements authenticate the separately provisioned
//! observer key; registered source declarations alone are not live GCE proof.
use super::*;
use crate::core::{
    admission::{IssuedObservation, validate_request_scope, validate_source_actor_binding},
    c3_work::{WorkPlan, WorkSlot, WorkVerdict},
    evidence::FixedObservationCase,
    local_recovery::BackendRef,
    policy::{PlacementKind, valid_id},
};
use crate::operation_store::connector_change::Snapshot;
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;

mod receipt;
pub use receipt::RecoveryReceipt;

const CONTRACT: &str = "gcp-c3-d-pool-recovery-v1";
const TARGET_MARKER_ID: &str = "veil-target-marker";
const RESOLUTION_DOMAIN: &[u8] = b"veil-db-guard/c3-d/recovery/v1\0";
const APPLICATION_ID: i64 = 0x56444752;
const MAX_WORK_SECONDS: u64 = 3;
const MAX_RECOVERY_SECONDS: u64 = 30;
const MAX_CLOCK_SKEW: u64 = 5;

#[derive(Clone, Serialize)]
pub struct FaultScope {
    app_bundle_digest: String,
    target_generation: String,
    target_native_id: String,
    database: String,
    app_role: String,
    app_source: SourceSnapshotRef,
    recovery_source: SourceSnapshotRef,
    recovery_role: String,
    recovery_request_digest: String,
    change_hash: String,
    close_operation_id: String,
    settings_digest: String,
    target_marker: String,
    recovery_key: [u8; 32],
    issued_at: u64,
    expires_at: u64,
}

pub struct RecoveryRegistration<'a> {
    pub application: &'a IssuedObservation,
    pub recovery: &'a IssuedObservation,
    pub recovery_case_id: &'a str,
    pub target_marker: &'a str,
    /// Trusted controller readback after the approved close finished.
    pub closed_snapshot: &'a Snapshot,
    /// Provisioned out of band to this dedicated recovery producer and app.
    pub observer_public_key: [u8; 32],
}

impl FaultScope {
    /// Both issued requests come from the trusted controller's registered-source
    /// ledger. The target marker is the nonce of the administrator-seeded row
    /// with work ID 'veil-target-marker' in the existing synthetic event table.
    pub fn prepare(
        change: &PreparedChange,
        bundle: &ConnectionBundle,
        registration: RecoveryRegistration<'_>,
    ) -> Result<Self, BindingError> {
        let RecoveryRegistration {
            application,
            recovery,
            recovery_case_id,
            target_marker,
            closed_snapshot,
            observer_public_key,
        } = registration;
        for issued in [application, recovery] {
            validate_request_scope(&issued.request, change).map_err(|_| BindingError::Invalid)?;
            validate_source_actor_binding(issued, change).map_err(|_| BindingError::Invalid)?;
        }
        let (app_gce, recovery_gce) = application
            .snapshot
            .gce()
            .zip(recovery.snapshot.gce())
            .ok_or(BindingError::Invalid)?;
        let case = recovery
            .request
            .cases
            .iter()
            .find(|case| case.id == recovery_case_id)
            .ok_or(BindingError::Invalid)?;
        let address = &case.address;
        let app_address = application.request.cases.iter().find(|case| {
            let a = &case.address;
            case.purpose == SourcePurpose::Application
                && a.source == bundle.source
                && a.target == address.target
                && a.route.kind == RouteKind::NativeConnector
                && a.route.id == bundle.route_id
                && a.subject_id == bundle.profile.subject_id
                && a.grant_id == bundle.profile.grant_id
                && a.db_identity == bundle.profile.database_identity
        });
        if application.snapshot.same_host(&recovery.snapshot)
            || app_gce.gce_host.is_none()
            || recovery_gce.gce_host.is_none()
            || app_gce.native_identity.service_account_id
                == recovery_gce.native_identity.service_account_id
            || app_gce.native_identity.service_account
                == recovery_gce.native_identity.service_account
            || bundle.change_hash != change.change_hash
            || application.request.operation_id != recovery.request.operation_id
            || app_address.is_none()
            || case.kind != FixedObservationCase::TargetHealth
            || case.purpose != SourcePurpose::Recovery
            || address.route.kind != RouteKind::NativeConnector
            || address.target.placement.kind != PlacementKind::GcpCloudSql
            || address.target.native_ref.generation_fingerprint.as_ref()
                != Some(&bundle.target_generation)
            || address.target.engine_binding.database != bundle.profile.database
            || address.target.engine_binding.family != EngineFamily::PostgreSql
            || address.source.source_id == bundle.source.source_id
            || address.db_identity == bundle.profile.database_identity
            || closed_snapshot.required != Some(true)
            || closed_snapshot.generation != bundle.target_generation
            || !valid_hash(&closed_snapshot.invariant_digest)
            || closed_snapshot.version == 0
            || !valid_hash(target_marker)
            || observer_public_key == [0; 32]
        {
            return Err(BindingError::Invalid);
        }
        let issued_at = application
            .request
            .issued_at
            .max(recovery.request.issued_at);
        let expires_at = application
            .request
            .expires_at
            .min(recovery.request.expires_at);
        if expires_at <= issued_at {
            return Err(BindingError::Invalid);
        }
        Ok(Self {
            app_bundle_digest: bundle.digest(),
            target_generation: bundle.target_generation.clone(),
            target_native_id: address.target.native_ref.native_id.clone(),
            database: bundle.profile.database.clone(),
            app_role: bundle.profile.database_identity.clone(),
            app_source: bundle.source.clone(),
            recovery_source: address.source.clone(),
            recovery_role: address.db_identity.clone(),
            recovery_request_digest: recovery
                .request
                .digest()
                .map_err(|_| BindingError::Invalid)?,
            change_hash: change.change_hash.clone(),
            close_operation_id: recovery.request.operation_id.clone(),
            settings_digest: settings_digest(closed_snapshot),
            target_marker: target_marker.into(),
            recovery_key: observer_public_key,
            issued_at,
            expires_at,
        })
    }

    fn check_closure(
        &self,
        closure: CheckedClosure<'_>,
        not_before: u64,
    ) -> Result<(), BindingError> {
        let now = crate::domain::now();
        if closure.observed_at < not_before
            || closure.observed_at > now
            || now - closure.observed_at > MAX_CLOCK_SKEW
            || settings_digest(closure.snapshot) != self.settings_digest
        {
            return Err(BindingError::Pending);
        }
        Ok(())
    }

    fn digest(&self) -> String {
        crate::binding::hash(&(CONTRACT, self))
    }
}

/// Fresh authenticated provider readback supplied by the trusted controller.
/// Callers must establish the successful close and direct-route checks separately.
#[derive(Clone, Copy)]
pub struct CheckedClosure<'a> {
    pub snapshot: &'a Snapshot,
    pub observed_at: u64,
}

fn settings_digest(snapshot: &Snapshot) -> String {
    crate::adapters::source::c3_work::settings_digest(snapshot)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckoutIdentity {
    pool_generation: u64,
    checkout_sequence: u64,
    socket_inode: u64,
    socket_cookie: Option<u64>,
    backend: BackendRef,
}

impl CheckoutIdentity {
    fn is_replacement_for(&self, plan: &FaultPlan) -> bool {
        let old = &plan.checkout;
        self.pool_generation == plan.replacement_generation
            && self.checkout_sequence > old.checkout_sequence
            && self.socket_inode != 0
            && match (old.socket_cookie, self.socket_cookie) {
                (Some(previous), Some(replacement)) => replacement != 0 && replacement != previous,
                (None, None) => true,
                _ => false,
            }
            && self.backend.pid != 0
            && self.backend.started_at_micros > 0
            && (self.backend.pid, self.backend.started_at_micros)
                != (old.backend.pid, old.backend.started_at_micros)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaultPlan {
    scope_digest: String,
    app_instance: String,
    checkout: CheckoutIdentity,
    work: WorkSlot,
    normal_before: String,
    normal_after: String,
    replacement_generation: u64,
    expires_at: u64,
}

impl FaultPlan {
    pub fn digest(&self) -> String {
        crate::binding::hash(&(CONTRACT, self))
    }

    fn valid_for(&self, scope: &FaultScope) -> bool {
        self.scope_digest == scope.digest()
            && valid_hash(&self.app_instance)
            && valid_id(&self.work.id)
            && self.work.id != TARGET_MARKER_ID
            && self.work.not_before >= scope.issued_at
            && self.work.deadline > self.work.not_before
            && self.work.deadline <= self.expires_at
            && self.expires_at <= scope.expires_at
            && self.expires_at - self.work.deadline <= MAX_RECOVERY_SECONDS
            && self.checkout.pool_generation > 0
            && self.checkout.checkout_sequence > 0
            && self.checkout.socket_inode > 0
            && self.checkout.backend.pid > 0
            && self.checkout.backend.started_at_micros > 0
            && self.checkout.backend.marker.starts_with("vdg-")
            && self.checkout.backend.marker.len() <= 80
            && self.replacement_generation > self.checkout.pool_generation
            && valid_hash(&self.normal_before)
            && valid_hash(&self.normal_after)
            && self.normal_before != self.normal_after
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalPhase {
    Fault,
    Resume,
}
impl ApprovalPhase {
    fn name(self) -> &'static str {
        match self {
            Self::Fault => "fault",
            Self::Resume => "resume",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryState {
    Planned,
    Dispatching,
    Unknown,
    Resolved,
    ResumeDispatching,
    Resumed,
}

impl RecoveryState {
    fn from_db(state: &str) -> Result<Self, BindingError> {
        match state {
            "planned" => Ok(Self::Planned),
            "dispatching" => Ok(Self::Dispatching),
            "unknown" => Ok(Self::Unknown),
            "resolved" => Ok(Self::Resolved),
            "resume_dispatching" => Ok(Self::ResumeDispatching),
            "resumed" => Ok(Self::Resumed),
            _ => Err(BindingError::Invalid),
        }
    }

    fn can_serve(self) -> bool {
        matches!(self, Self::Planned | Self::Resumed)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryStatus {
    pub state: RecoveryState,
    pub original_outcome: Option<WorkVerdict>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolutionRequest {
    plan: FaultPlan,
    nonce: String,
    dispatched_at: u64,
}
impl ResolutionRequest {
    fn digest(&self) -> String {
        crate::binding::hash(&(CONTRACT, self))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryStatement {
    request_digest: String,
    observed_at: u64,
    confirmed: bool,
    signature: String,
}

impl RecoveryStatement {
    fn message(request_digest: &str, observed_at: u64, confirmed: bool) -> Vec<u8> {
        let mut bytes = RESOLUTION_DOMAIN.to_vec();
        bytes.extend(
            serde_json::to_vec(&(request_digest, observed_at, confirmed))
                .expect("resolution statement serializes"),
        );
        bytes
    }

    fn verify(
        &self,
        scope: &FaultScope,
        probe: RecoveryProbe<'_>,
        now: u64,
    ) -> Result<(), BindingError> {
        if now >= probe.plan().expires_at {
            return Err(BindingError::Pending);
        }
        self.verify_at(scope, probe, now.saturating_add(MAX_CLOCK_SKEW))
    }

    fn verify_at(
        &self,
        scope: &FaultScope,
        probe: RecoveryProbe<'_>,
        latest_observation: u64,
    ) -> Result<(), BindingError> {
        if self.request_digest != probe.digest()
            || self.signature.len() != 88
            || self.observed_at < probe.not_before(scope)
            || self.observed_at >= probe.plan().expires_at
            || self.observed_at > latest_observation
        {
            return Err(BindingError::Pending);
        }
        let signature = STANDARD
            .decode(&self.signature)
            .map_err(|_| BindingError::Invalid)?;
        UnparsedPublicKey::new(&ED25519, scope.recovery_key)
            .verify(
                &Self::message(&self.request_digest, self.observed_at, self.confirmed),
                &signature,
            )
            .map_err(|_| BindingError::Invalid)
    }
}

/// The same independent observer proves the old session is visible before
/// dispatch and proves the exact session is gone when resolving the work.
#[derive(Clone, Copy)]
pub enum RecoveryProbe<'a> {
    Baseline(&'a FaultPlan),
    Resolve(&'a ResolutionRequest),
}

impl<'a> RecoveryProbe<'a> {
    fn plan(self) -> &'a FaultPlan {
        match self {
            Self::Baseline(plan) => plan,
            Self::Resolve(request) => &request.plan,
        }
    }

    fn not_before(self, scope: &FaultScope) -> u64 {
        match self {
            Self::Baseline(_) => scope.issued_at,
            Self::Resolve(request) => request.dispatched_at,
        }
    }

    fn digest(self) -> String {
        match self {
            Self::Baseline(plan) => crate::binding::hash(&(CONTRACT, "baseline", plan)),
            Self::Resolve(request) => request.digest(),
        }
    }
}

/// Run only on the separately registered recovery GCE under its IAM DB role.
/// The signer is pinned in the plan. The private key remains on that producer.
pub async fn capture_recovery_check(
    scope: &FaultScope,
    probe: RecoveryProbe<'_>,
    directory: &Path,
    access: UnixConnectorAccess,
    signing_pkcs8: &[u8],
    cancel: &CancellationToken,
) -> Result<RecoveryStatement, BindingError> {
    let now = crate::domain::now();
    let plan = probe.plan();
    if !plan.valid_for(scope)
        || now < probe.not_before(scope)
        || now >= plan.expires_at
        || signing_pkcs8.len() > 4096
    {
        return Err(BindingError::Invalid);
    }
    if let RecoveryProbe::Resolve(request) = probe
        && (!valid_hash(&request.nonce)
            || request.dispatched_at < plan.work.not_before
            || request.dispatched_at >= plan.work.deadline)
    {
        return Err(BindingError::Invalid);
    }
    let signer = Ed25519KeyPair::from_pkcs8(signing_pkcs8).map_err(|_| BindingError::Invalid)?;
    if signer.public_key().as_ref() != scope.recovery_key {
        return Err(BindingError::Invalid);
    }
    let parameters = SessionParameters {
        digest: scope.digest(),
        generation: plan.checkout.pool_generation,
        database: scope.database.clone(),
        identity: scope.recovery_role.clone(),
        socket_port: 5432,
    };
    let query = async {
        let mut recovery =
            AppSession::connect_parameters(&parameters, directory, Some(access), cancel).await?;
        query_recovery(&mut recovery.client, scope, probe).await
    };
    let confirmed = tokio::select! {
        biased;
        _ = cancel.cancelled() => false,
        result = tokio::time::timeout(Duration::from_secs(MAX_WORK_SECONDS), query) =>
            matches!(result, Ok(Ok(true))),
    };
    let observed_at = crate::domain::now();
    if observed_at >= plan.expires_at {
        return Err(BindingError::Pending);
    }
    Ok(signed_check(&signer, probe, observed_at, confirmed))
}

fn signed_check(
    signer: &Ed25519KeyPair,
    probe: RecoveryProbe<'_>,
    observed_at: u64,
    confirmed: bool,
) -> RecoveryStatement {
    let request_digest = probe.digest();
    let signature = STANDARD.encode(
        signer
            .sign(&RecoveryStatement::message(
                &request_digest,
                observed_at,
                confirmed,
            ))
            .as_ref(),
    );
    RecoveryStatement {
        request_digest,
        observed_at,
        confirmed,
        signature,
    }
}

async fn query_recovery(
    client: &mut Client,
    scope: &FaultScope,
    probe: RecoveryProbe<'_>,
) -> Result<bool, BindingError> {
    let tx = client
        .build_transaction()
        .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await
        .map_err(|_| BindingError::Pending)?;
    let plan = probe.plan();
    let backend = &plan.checkout.backend;
    let pid = i32::try_from(backend.pid).map_err(|_| BindingError::Invalid)?;
    let nonce = match probe {
        RecoveryProbe::Baseline(_) => None,
        RecoveryProbe::Resolve(request) => Some(request.nonce.as_str()),
    };
    // Baseline checks the exact visible checkout. Resolution checks the old
    // PID and backend start regardless of application_name. An invisible or
    // renamed live session cannot be mistaken for an ended one.
    let row = tx
        .query_one(
            "SELECT NOT pg_catalog.pg_is_in_recovery(), pg_catalog.current_database()::text,
                session_user::text, current_user::text,
                pg_catalog.pg_has_role(current_user,'pg_read_all_stats','USAGE'),
                CASE WHEN $4::text IS NULL THEN
                    EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid=$1
                        AND ((extract(epoch FROM backend_start)*1000000)::bigint)=$2
                        AND application_name=$5 AND datname=pg_catalog.current_database()
                        AND usename=$6)
                ELSE
                    NOT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid=$1
                        AND (backend_start IS NULL OR
                             ((extract(epoch FROM backend_start)*1000000)::bigint)=$2))
                END,
                (SELECT count(*) FROM public.veil_pool_events WHERE work_id=$3),
                (SELECT count(*) FROM public.veil_pool_events WHERE work_id=$3
                    AND request_nonce=$4 AND payload='synthetic'),
                (SELECT count(*) FROM public.veil_pool_events WHERE work_id=$7
                    AND request_nonce=$8 AND payload='synthetic')",
            &[
                &pid,
                &backend.started_at_micros,
                &plan.work.id,
                &nonce,
                &backend.marker,
                &scope.app_role,
                &TARGET_MARKER_ID,
                &scope.target_marker,
            ],
        )
        .await
        .map_err(|_| BindingError::Pending)?;
    let boolean = |column| row.try_get::<_, bool>(column).ok() == Some(true);
    let string = |column, expected| row.try_get::<_, &str>(column).ok() == Some(expected);
    let count = |column| row.try_get::<_, i64>(column).ok();
    let expected_rows = i64::from(nonce.is_some());
    let confirmed = boolean(0)
        && string(1, scope.database.as_str())
        && string(2, scope.recovery_role.as_str())
        && string(3, scope.recovery_role.as_str())
        && boolean(4)
        && boolean(5)
        && count(6) == Some(expected_rows)
        && count(7) == Some(expected_rows)
        && count(8) == Some(1);
    tx.commit().await.map_err(|_| BindingError::Pending)?;
    Ok(confirmed)
}

pub struct GcpRecoveryPool {
    pool: Option<SessionPool>,
    journal: Mutex<Connection>,
    scope: FaultScope,
    app_instance: String,
    directory: std::path::PathBuf,
}

impl GcpRecoveryPool {
    /// Adopt the application-owned capacity-one pool with its lease still
    /// checked out. Recovery never opens a substitute for the fault target.
    #[cfg(target_os = "linux")]
    pub(crate) fn adopt(
        scope: FaultScope,
        pool: SessionPool,
        checkout: &PoolCheckout,
        directory: &Path,
        journal: &Path,
    ) -> Result<Self, BindingError> {
        {
            let active = pool.active.lock().map_err(|_| BindingError::Pending)?;
            if active.sessions.len() != 1
                || active.connector_access.is_none()
                || checkout.session._reserved_fd.is_none()
            {
                return Err(BindingError::Invalid);
            }
        }
        let (journal, created) = open_journal(journal, &scope)?;
        if !created {
            return Err(BindingError::Pending);
        }
        let adopted = Self {
            pool: Some(pool),
            journal: Mutex::new(journal),
            scope,
            app_instance: new_nonce()?,
            directory: directory.into(),
        };
        adopted.identity(checkout)?;
        Ok(adopted)
    }

    /// Opt-in, capacity-one training pool with no direct switch or shared pool
    /// access. Reopening the same journal permits status and resolution only.
    /// It cannot start serving or resume a previous application instance.
    pub async fn open(
        scope: FaultScope,
        bundle: ConnectionBundle,
        directory: &Path,
        access: UnixConnectorAccess,
        journal: &Path,
        cancel: &CancellationToken,
    ) -> Result<Self, BindingError> {
        if bundle.digest() != scope.app_bundle_digest {
            return Err(BindingError::Invalid);
        }
        let (journal, created) = open_journal(journal, &scope)?;
        let pool = if created {
            Some(
                SessionPool::open_with_connector_access(bundle, directory, 1, access, cancel)
                    .await?,
            )
        } else {
            None
        };
        Ok(Self {
            pool,
            journal: Mutex::new(journal),
            scope,
            app_instance: new_nonce()?,
            directory: directory.into(),
        })
    }

    pub fn checkout(&self) -> Result<PoolCheckout, BindingError> {
        let db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        if let Some((_, state, _, _)) = stored(&db)?
            && !state.can_serve()
        {
            return Err(BindingError::Pending);
        }
        self.live_pool()?.checkout()
    }

    /// Bind a dedicated work ID to the application-held lease. The before/after
    /// C3-C plans must cover the same settings and have distinct normal IDs.
    pub fn plan_fault(
        &self,
        checkout: &PoolCheckout,
        work: WorkSlot,
        normal: [&WorkPlan; 2],
        replacement_generation: u64,
        expires_at: u64,
    ) -> Result<FaultPlan, BindingError> {
        let db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        let mut ids = std::collections::BTreeSet::from([work.id.as_str(), TARGET_MARKER_ID]);
        if normal[0].finished_at > work.not_before
            || normal[1].started_at < work.deadline
            || normal.iter().any(|plan| {
                !plan.validate()
                    || plan.settings_digest != self.scope.settings_digest
                    || plan.change_hash != self.scope.change_hash
                    || plan.operation_id != self.scope.close_operation_id
                    || plan.target_native_id != self.scope.target_native_id
                    || plan.target_generation != self.scope.target_generation
                    || plan.app_source != self.scope.app_source.source_id
                    || plan.recovery_source != self.scope.recovery_source.source_id
                    || plan.slots.iter().any(|slot| !ids.insert(&slot.id))
            })
        {
            return Err(BindingError::Invalid);
        }
        let plan = FaultPlan {
            scope_digest: self.scope.digest(),
            app_instance: self.app_instance.clone(),
            checkout: self.identity(checkout)?,
            work,
            normal_before: normal[0].digest(),
            normal_after: normal[1].digest(),
            replacement_generation,
            expires_at,
        };
        if !plan.valid_for(&self.scope) || crate::domain::now() >= plan.work.deadline {
            return Err(BindingError::Invalid);
        }
        db.execute(
            "INSERT INTO fault_plan(id, body, digest, state) VALUES (1, ?1, ?2, 'planned')",
            params![encode(&plan)?, plan.digest()],
        )
        .map_err(|_| BindingError::Pending)?;
        Ok(plan)
    }

    /// Invoke only through the trusted local operator surface. Approval IDs and
    /// phase state are persisted and consumed transactionally before dispatch.
    pub fn approve(
        &self,
        plan_digest: &str,
        approval_id: &str,
        approver: &str,
        phase: ApprovalPhase,
        expires_at: u64,
    ) -> Result<(), BindingError> {
        if !valid_id(approval_id) || !valid_id(approver) {
            return Err(BindingError::Invalid);
        }
        let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| BindingError::Pending)?;
        let (plan, state, _, resolution) = stored(&tx)?.ok_or(BindingError::Pending)?;
        let now = crate::domain::now();
        let expected = match phase {
            ApprovalPhase::Fault => RecoveryState::Planned,
            ApprovalPhase::Resume => RecoveryState::Resolved,
        };
        if plan.digest() != plan_digest
            || plan.app_instance != self.app_instance
            || state != expected
            || expires_at <= now
            || expires_at > plan.expires_at
            || expires_at - now > MAX_RECOVERY_SECONDS
        {
            return Err(BindingError::Pending);
        }
        tx.execute(
            "INSERT INTO fault_approvals VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
            params![
                approval_id,
                phase.name(),
                plan_digest,
                approver,
                expires_at,
                resolution
            ],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.commit().map_err(|_| BindingError::Pending)
    }

    pub async fn dispatch_fault(
        &self,
        plan: &FaultPlan,
        approval_id: &str,
        checkout: PoolCheckout,
        baseline: &RecoveryStatement,
        closure: CheckedClosure<'_>,
        cancel: &CancellationToken,
    ) -> Result<ResolutionRequest, BindingError> {
        if self.identity(&checkout)? != plan.checkout
            || !plan.valid_for(&self.scope)
            || plan.app_instance != self.app_instance
        {
            return Err(BindingError::Pending);
        }
        let now = crate::domain::now();
        baseline.verify(&self.scope, RecoveryProbe::Baseline(plan), now)?;
        if !baseline.confirmed || now.saturating_sub(baseline.observed_at) > MAX_CLOCK_SKEW {
            return Err(BindingError::Pending);
        }
        self.scope.check_closure(closure, self.scope.issued_at)?;
        check_target(checkout.client(), &self.scope, cancel).await?;
        let request = ResolutionRequest {
            plan: plan.clone(),
            nonce: new_nonce()?,
            dispatched_at: crate::domain::now(),
        };
        if request.dispatched_at < plan.work.not_before
            || request.dispatched_at >= plan.work.deadline
            || cancel.is_cancelled()
            || self.identity(&checkout)? != plan.checkout
        {
            return Err(BindingError::Pending);
        }
        {
            let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
            self.scope.check_closure(closure, self.scope.issued_at)?;
            if crate::domain::now().saturating_sub(baseline.observed_at) > MAX_CLOCK_SKEW {
                return Err(BindingError::Pending);
            }
            begin_fault(&mut db, &request, approval_id, baseline)?;
        }
        // From here, cancelling or dropping the future still closes precisely
        // the owned connection, and the durable journal still blocks replay.
        let mut armed = ArmedCheckout(checkout);
        let values: &[&(dyn tokio_postgres::types::ToSql + Sync)] =
            &[&plan.work.id, &request.nonce];
        let sql = armed.0.client().query_one(
            "INSERT INTO public.veil_pool_events(work_id,payload,request_nonce)
             VALUES($1,'synthetic',$2) RETURNING id",
            values,
        );
        let remaining = plan.work.deadline.saturating_sub(request.dispatched_at);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {},
            _ = tokio::time::timeout(Duration::from_secs(remaining.min(MAX_WORK_SECONDS)), sql) => {},
        }
        armed.0.session.task.abort();
        #[cfg(target_os = "linux")]
        drop(armed.0.session._reserved_fd.take());
        let _ = (&mut armed.0.session.task).await;
        let fault_at = crate::domain::now();
        let db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        record_completion(&db, plan, ApprovalPhase::Fault, fault_at)?;
        Ok(request)
    }

    pub fn resolution_request(&self) -> Result<ResolutionRequest, BindingError> {
        let db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        let (plan, state, request, _) = stored(&db)?.ok_or(BindingError::Pending)?;
        if state != RecoveryState::Dispatching || crate::domain::now() > plan.expires_at {
            return Err(BindingError::Pending);
        }
        request.ok_or(BindingError::Pending)
    }

    /// Admit one authenticated read-only result. An authentic negative capture
    /// is terminal Unknown. It cannot be replaced with a later result.
    pub fn admit_resolution(
        &self,
        statement: &RecoveryStatement,
    ) -> Result<RecoveryStatus, BindingError> {
        let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| BindingError::Pending)?;
        let (_, state, request, _) = stored(&tx)?.ok_or(BindingError::Pending)?;
        let request = request.ok_or(BindingError::Pending)?;
        if state != RecoveryState::Dispatching {
            return Err(BindingError::Pending);
        }
        statement.verify(
            &self.scope,
            RecoveryProbe::Resolve(&request),
            crate::domain::now(),
        )?;
        let (label, state) = if statement.confirmed {
            ("resolved", RecoveryState::Resolved)
        } else {
            ("unknown", RecoveryState::Unknown)
        };
        tx.execute(
            "UPDATE fault_plan SET state=?1, resolution=?2 WHERE id=1",
            params![label, encode(statement)?],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.commit().map_err(|_| BindingError::Pending)?;
        Ok(RecoveryStatus {
            state,
            original_outcome: Some(WorkVerdict::Unknown),
        })
    }

    pub async fn resume_pool(
        &self,
        approval_id: &str,
        closure: CheckedClosure<'_>,
        cancel: &CancellationToken,
    ) -> Result<(), BindingError> {
        self.resume_selected(approval_id, closure, None, cancel)
            .await
            .map(drop)
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn resume_with_reserved_fd(
        &self,
        approval_id: &str,
        closure: CheckedClosure<'_>,
        reserved_fd: &Arc<ReservedConnectorFd>,
        cancel: &CancellationToken,
    ) -> Result<PoolCheckout, BindingError> {
        self.resume_selected(approval_id, closure, Some(reserved_fd), cancel)
            .await
    }

    async fn resume_selected(
        &self,
        approval_id: &str,
        closure: CheckedClosure<'_>,
        reserved_fd: Option<&Arc<ReservedConnectorFd>>,
        cancel: &CancellationToken,
    ) -> Result<PoolCheckout, BindingError> {
        let plan = {
            let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|_| BindingError::Pending)?;
            let (plan, state, request, resolution) = stored(&tx)?.ok_or(BindingError::Pending)?;
            if state != RecoveryState::Resolved
                || !plan.valid_for(&self.scope)
                || plan.app_instance != self.app_instance
                || cancel.is_cancelled()
                || crate::domain::now() >= plan.expires_at
            {
                return Err(BindingError::Pending);
            }
            self.scope
                .check_closure(closure, request.ok_or(BindingError::Pending)?.dispatched_at)?;
            consume_approval(
                &tx,
                &plan,
                approval_id,
                ApprovalPhase::Resume,
                resolution.as_deref(),
            )?;
            tx.execute(
                "UPDATE fault_plan SET state='resume_dispatching' WHERE id=1",
                [],
            )
            .map_err(|_| BindingError::Pending)?;
            tx.commit().map_err(|_| BindingError::Pending)?;
            plan
        };
        let pool = self.live_pool()?;
        let mut replacement = pool
            .active
            .lock()
            .map_err(|_| BindingError::Pending)?
            .bundle
            .clone();
        if replacement.digest() != self.scope.app_bundle_digest {
            return Err(BindingError::Pending);
        }
        replacement.pool_generation = plan.replacement_generation;
        let replacement_digest = replacement.digest();
        pool.switch_selected(
            plan.checkout.pool_generation,
            replacement,
            &self.directory,
            reserved_fd,
            cancel,
        )
        .await?;
        let fresh = pool.checkout()?;
        let replacement_identity = self.identity_for_bundle(&fresh, &replacement_digest)?;
        if !replacement_identity.is_replacement_for(&plan) {
            return Err(BindingError::Pending);
        }
        check_target(fresh.client(), &self.scope, cancel).await?;
        if self.identity_for_bundle(&fresh, &replacement_digest)? != replacement_identity {
            return Err(BindingError::Pending);
        }
        let resumed_at = crate::domain::now();
        if resumed_at > plan.expires_at {
            return Err(BindingError::Pending);
        }
        let mut db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| BindingError::Pending)?;
        let changed = tx
            .execute(
                "UPDATE fault_plan SET state='resumed' WHERE id=1 AND state='resume_dispatching'",
                [],
            )
            .map_err(|_| BindingError::Pending)?;
        if changed != 1 {
            return Err(BindingError::Pending);
        }
        record_completion(&tx, &plan, ApprovalPhase::Resume, resumed_at)?;
        tx.execute(
            "INSERT INTO fault_replacement(plan, body) VALUES (?1, ?2)",
            params![plan.digest(), encode(&replacement_identity)?],
        )
        .map_err(|_| BindingError::Pending)?;
        tx.commit().map_err(|_| BindingError::Pending)?;
        Ok(fresh)
    }

    pub fn status(&self) -> Result<RecoveryStatus, BindingError> {
        let db = self.journal.lock().map_err(|_| BindingError::Pending)?;
        let (plan, state, request, _) = stored(&db)?.ok_or(BindingError::Pending)?;
        Ok(RecoveryStatus {
            state: if state == RecoveryState::Dispatching && crate::domain::now() > plan.expires_at
            {
                RecoveryState::Unknown
            } else {
                state
            },
            original_outcome: request.is_some().then_some(WorkVerdict::Unknown),
        })
    }

    fn live_pool(&self) -> Result<&SessionPool, BindingError> {
        self.pool.as_ref().ok_or(BindingError::Pending)
    }

    fn identity(&self, checkout: &PoolCheckout) -> Result<CheckoutIdentity, BindingError> {
        self.identity_for_bundle(checkout, &self.scope.app_bundle_digest)
    }

    fn identity_for_bundle(
        &self,
        checkout: &PoolCheckout,
        bundle_digest: &str,
    ) -> Result<CheckoutIdentity, BindingError> {
        let pool = self.live_pool()?;
        if !checkout.pool.ptr_eq(&Arc::downgrade(&pool.active)) {
            return Err(BindingError::Invalid);
        }
        let active = pool.active.lock().map_err(|_| BindingError::Pending)?;
        let sample = checkout.session.sample().ok_or(BindingError::Pending)?;
        let socket_inode = live_socket_inode(sample.socket_fd)?;
        #[cfg(target_os = "linux")]
        let socket_cookie = {
            let cookie =
                u64::from_ne_bytes(linux_socket_option::<8>(sample.socket_fd, libc::SO_COOKIE)?);
            if Some(cookie) != sample.socket_cookie || cookie == 0 {
                return Err(BindingError::Pending);
            }
            Some(cookie)
        };
        #[cfg(not(target_os = "linux"))]
        let socket_cookie = None;
        if active.bundle.digest() != bundle_digest
            || checkout.generation() != active.bundle.pool_generation
            || socket_inode != sample.socket_inode
        {
            return Err(BindingError::Pending);
        }
        Ok(CheckoutIdentity {
            pool_generation: checkout.generation(),
            checkout_sequence: checkout.record.sequence,
            socket_inode,
            socket_cookie,
            backend: checkout.backend_ref()?,
        })
    }
}

struct ArmedCheckout(PoolCheckout);
impl Drop for ArmedCheckout {
    fn drop(&mut self) {
        self.0.session.task.abort();
        #[cfg(target_os = "linux")]
        drop(self.0.session._reserved_fd.take());
    }
}

async fn check_target(
    client: &Client,
    scope: &FaultScope,
    cancel: &CancellationToken,
) -> Result<(), BindingError> {
    let values: &[&(dyn tokio_postgres::types::ToSql + Sync)] =
        &[&TARGET_MARKER_ID, &scope.target_marker];
    let query = client.query_one(
        "SELECT NOT pg_catalog.pg_is_in_recovery(), pg_catalog.current_database()::text,
                session_user::text, current_user::text,
                (SELECT count(*) FROM public.veil_pool_events WHERE work_id=$1
                    AND request_nonce=$2 AND payload='synthetic')",
        values,
    );
    let row = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(BindingError::Pending),
        result = tokio::time::timeout(Duration::from_secs(MAX_WORK_SECONDS), query) =>
            result.map_err(|_| BindingError::Pending)?.map_err(|_| BindingError::Pending)?,
    };
    if row.try_get::<_, bool>(0).ok() == Some(true)
        && row.try_get::<_, &str>(1).ok() == Some(&scope.database)
        && row.try_get::<_, &str>(2).ok() == Some(&scope.app_role)
        && row.try_get::<_, &str>(3).ok() == Some(&scope.app_role)
        && row.try_get::<_, i64>(4).ok() == Some(1)
    {
        Ok(())
    } else {
        Err(BindingError::Pending)
    }
}

fn new_nonce() -> Result<String, BindingError> {
    let mut bytes = [0; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| BindingError::Pending)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn encode(value: &impl Serialize) -> Result<String, BindingError> {
    serde_json::to_string(value).map_err(|_| BindingError::Invalid)
}

fn check_journal_parent(path: &Path, uid: u32) -> Result<(), BindingError> {
    let parent = path.parent().ok_or(BindingError::Invalid)?;
    let parent = std::fs::symlink_metadata(parent).map_err(|_| BindingError::Invalid)?;
    if !path.is_absolute() || !parent.is_dir() || parent.uid() != uid || parent.mode() & 0o077 != 0
    {
        return Err(BindingError::Invalid);
    }
    Ok(())
}

fn private_journal_file(meta: &std::fs::Metadata, uid: u32) -> bool {
    meta.is_file() && meta.uid() == uid && meta.mode() & 0o077 == 0
}

fn open_journal(path: &Path, scope: &FaultScope) -> Result<(Connection, bool), BindingError> {
    use std::os::unix::fs::OpenOptionsExt;
    let uid = unsafe { libc::geteuid() };
    check_journal_parent(path, uid)?;
    let created = match std::fs::symlink_metadata(path) {
        Ok(meta) if private_journal_file(&meta, uid) => false,
        Ok(_) => return Err(BindingError::Invalid),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|_| BindingError::Pending)?;
            true
        }
        Err(_) => return Err(BindingError::Pending),
    };
    let mut db = Connection::open(path).map_err(|_| BindingError::Pending)?;
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;")
        .map_err(|_| BindingError::Pending)?;
    if !created
        && db
            .query_row("PRAGMA application_id", [], |row| row.get::<_, i64>(0))
            .map_err(|_| BindingError::Pending)?
            != APPLICATION_ID
    {
        return Err(BindingError::Invalid);
    }
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| BindingError::Pending)?;
    tx.pragma_update(None, "application_id", APPLICATION_ID)
        .map_err(|_| BindingError::Pending)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS fault_scope(id INTEGER PRIMARY KEY CHECK(id=1), digest TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS fault_plan(
            id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL, digest TEXT NOT NULL,
            state TEXT NOT NULL, request TEXT, baseline TEXT, resolution TEXT);
         CREATE TABLE IF NOT EXISTS fault_approvals(
            id TEXT PRIMARY KEY, phase TEXT NOT NULL, plan TEXT NOT NULL, approver TEXT NOT NULL,
            expires INTEGER NOT NULL, resolution TEXT, consumed INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS fault_completion(
            phase TEXT PRIMARY KEY CHECK(phase IN ('fault', 'resume')),
            plan TEXT NOT NULL, observed_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS fault_replacement(
            plan TEXT PRIMARY KEY, body TEXT NOT NULL);",
    ).map_err(|_| BindingError::Pending)?;
    let digest = scope.digest();
    tx.execute("INSERT OR IGNORE INTO fault_scope VALUES(1, ?1)", [&digest])
        .map_err(|_| BindingError::Pending)?;
    if tx
        .query_row("SELECT digest FROM fault_scope WHERE id=1", [], |row| {
            row.get::<_, String>(0)
        })
        .map_err(|_| BindingError::Pending)?
        != digest
    {
        return Err(BindingError::Invalid);
    }
    tx.commit().map_err(|_| BindingError::Pending)?;
    Ok((db, created))
}

type Stored = (
    FaultPlan,
    RecoveryState,
    Option<ResolutionRequest>,
    Option<String>,
);

fn stored(db: &Connection) -> Result<Option<Stored>, BindingError> {
    let row = db
        .query_row(
            "SELECT body,digest,state,request,resolution FROM fault_plan WHERE id=1",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                ))
            },
        )
        .optional()
        .map_err(|_| BindingError::Pending)?;
    row.map(|(body, digest, state, request, resolution)| {
        let plan: FaultPlan = serde_json::from_str(&body).map_err(|_| BindingError::Invalid)?;
        let request = request
            .map(|raw| serde_json::from_str::<ResolutionRequest>(&raw))
            .transpose()
            .map_err(|_| BindingError::Invalid)?;
        if plan.digest() != digest || request.as_ref().is_some_and(|request| request.plan != plan) {
            return Err(BindingError::Invalid);
        }
        Ok((plan, RecoveryState::from_db(&state)?, request, resolution))
    })
    .transpose()
}

fn consume_approval(
    db: &Connection,
    plan: &FaultPlan,
    id: &str,
    phase: ApprovalPhase,
    resolution: Option<&str>,
) -> Result<(), BindingError> {
    let changed = db
        .execute(
            "UPDATE fault_approvals SET consumed=1 WHERE id=?1 AND phase=?2 AND plan=?3
          AND expires>?4 AND resolution IS ?5 AND consumed=0",
            params![
                id,
                phase.name(),
                plan.digest(),
                crate::domain::now(),
                resolution
            ],
        )
        .map_err(|_| BindingError::Pending)?;
    if changed == 1 {
        Ok(())
    } else {
        Err(BindingError::Pending)
    }
}

fn begin_fault(
    db: &mut Connection,
    request: &ResolutionRequest,
    approval: &str,
    baseline: &RecoveryStatement,
) -> Result<(), BindingError> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| BindingError::Pending)?;
    let (plan, state, _, _) = stored(&tx)?.ok_or(BindingError::Pending)?;
    if plan != request.plan
        || state != RecoveryState::Planned
        || crate::domain::now() >= plan.work.deadline
    {
        return Err(BindingError::Pending);
    }
    consume_approval(&tx, &plan, approval, ApprovalPhase::Fault, None)?;
    tx.execute(
        "UPDATE fault_plan SET state='dispatching', request=?1, baseline=?2 WHERE id=1",
        params![encode(request)?, encode(baseline)?],
    )
    .map_err(|_| BindingError::Pending)?;
    tx.commit().map_err(|_| BindingError::Pending)
}

fn record_completion(
    db: &Connection,
    plan: &FaultPlan,
    phase: ApprovalPhase,
    observed_at: u64,
) -> Result<(), BindingError> {
    db.execute(
        "INSERT INTO fault_completion(phase, plan, observed_at) VALUES (?1, ?2, ?3)",
        params![phase.name(), plan.digest(), observed_at],
    )
    .map_err(|_| BindingError::Pending)?;
    Ok(())
}

#[cfg(test)]
mod tests;
