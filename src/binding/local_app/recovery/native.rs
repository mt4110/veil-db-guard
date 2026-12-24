//! Live read-only local source. No shell commands, credentials, SQL mutation,
//! fault injection, or deserialization of externally declared proof outcomes.
use super::*;
use crate::core::{
    local_hba::{LocalHbaCapture, LocalHbaPhase},
    local_work::LocalWorkReport,
    source::SourceBoundaryKind,
    state::StateValue,
    state_v2::StateReportV2,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Context {
    pub work_id: String,
    pub nonce: String,
    pub backend: BackendRef,
    pub started: f64,
    pub finished: Option<f64>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetInfo {
    pub system_identifier: String,
    pub hba_digest: String,
    pub port: u16,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    plan_digest: String,
    build_id: String,
    started: u64,
    finished: u64,
    system_identifier: String,
    hba_digest: String,
    port: u16,
    backend_gone: bool,
    committed: bool,
    work_id: Option<String>,
    nonce: Option<String>,
    direct: StateValue,
    app: bool,
    recovery: bool,
    pool_generation: u64,
}
#[derive(Serialize)]
pub(super) struct Capture {
    raw: Raw,
    pub backend_gone: bool,
    pub committed: bool,
    pub protection: StateReportV2,
}
impl Capture {
    pub fn finished(&self) -> u64 {
        self.raw.finished
    }
    pub fn started(&self) -> u64 {
        self.raw.started
    }
    pub fn pool_generation(&self) -> u64 {
        self.raw.pool_generation
    }
    pub fn matches(&self, c: &Context) -> bool {
        self.raw.work_id.as_deref() == Some(c.work_id.as_str())
            && self.raw.nonce.as_deref() == Some(c.nonce.as_str())
    }
}
async fn manager(
    app: &LocalPoolApp,
    identity: &str,
    cancel: &CancellationToken,
) -> Result<LocalSessionPool, BindingError> {
    let b = app.pool.bundle()?;
    if identity == b.identity() {
        return Err(BindingError::Invalid);
    }
    let b = LocalConnectionBundle::new(
        b.database().into(),
        identity.into(),
        b.target_generation().into(),
        b.generation(),
    )?
    .with_port(b.port())?;
    LocalSessionPool::open(b, &app.socket_directory, 1, cancel).await
}
async fn target(
    client: &tokio_postgres::Client,
    identity: &str,
    database: &str,
) -> Result<TargetInfo, BindingError> {
    let row=client.query_one("SELECT pg_is_in_recovery(),current_database()::text,session_user::text,current_user::text,current_setting('server_version_num')::int,current_setting('port')::int,(SELECT system_identifier::text FROM pg_control_system()),current_setting('transaction_read_only')::text,pg_has_role(current_user,'pg_read_all_stats','USAGE')",&[]).await.map_err(|_|BindingError::Pending)?;
    let primary = !row
        .try_get::<_, bool>(0)
        .map_err(|_| BindingError::Pending)?;
    if !primary
        || row
            .try_get::<_, String>(1)
            .map_err(|_| BindingError::Pending)?
            != database
        || row
            .try_get::<_, String>(2)
            .map_err(|_| BindingError::Pending)?
            != identity
        || row
            .try_get::<_, String>(3)
            .map_err(|_| BindingError::Pending)?
            != identity
        || row
            .try_get::<_, i32>(4)
            .map_err(|_| BindingError::Pending)?
            / 10000
            != 17
        || row
            .try_get::<_, String>(7)
            .map_err(|_| BindingError::Pending)?
            != "on"
    {
        return Err(BindingError::Pending);
    }
    if !row
        .try_get::<_, bool>(8)
        .map_err(|_| BindingError::Pending)?
    {
        return Err(BindingError::Pending);
    }
    let rows = client
        .query(
            "SELECT row_to_json(r)::text FROM pg_catalog.pg_hba_file_rules r ORDER BY line_number",
            &[],
        )
        .await
        .map_err(|_| BindingError::Pending)?;
    if rows.is_empty() || rows.len() > 1024 {
        return Err(BindingError::Pending);
    }
    let mut values = vec![];
    for row in rows {
        let s: String = row.try_get(0).map_err(|_| BindingError::Pending)?;
        if s.len() > 16384 {
            return Err(BindingError::Pending);
        }
        let v: serde_json::Value = decode(&s)?;
        if !v["error"].is_null() {
            return Err(BindingError::Pending);
        }
        values.push(v);
    }
    Ok(TargetInfo {
        system_identifier: row.try_get(6).map_err(|_| BindingError::Pending)?,
        hba_digest: digest(&values)?,
        port: u16::try_from(
            row.try_get::<_, i32>(5)
                .map_err(|_| BindingError::Pending)?,
        )
        .map_err(|_| BindingError::Pending)?,
    })
}
pub(super) async fn inspect_target(
    app: &LocalPoolApp,
    identity: &str,
    cancel: &CancellationToken,
) -> Result<TargetInfo, BindingError> {
    let action = async {
        let pool = manager(app, identity, cancel).await?;
        let c = pool.checkout()?;
        c.client()
            .batch_execute("BEGIN READ ONLY")
            .await
            .map_err(|_| BindingError::Pending)?;
        target(c.client(), identity, app.pool.bundle()?.database()).await
    };
    tokio::select! {biased;_=cancel.cancelled()=>Err(BindingError::Pending),r=tokio::time::timeout(Duration::from_secs(5),action)=>r.map_err(|_|BindingError::Pending)?}
}
fn rebuild(raw: Raw, p: &RecoveryPlan) -> Result<Capture, BindingError> {
    if raw.plan_digest != p.digest()
        || raw.build_id != crate::BUILD_ID
        || raw.system_identifier != p.system_identifier
        || raw.hba_digest != p.hba_digest
        || raw.port != p.port
        || raw.finished < raw.started
        || raw.finished - raw.started > 5
        || raw.started < p.created_at
        || raw.finished > p.expires_at
    {
        return Err(BindingError::Pending);
    }
    let capture = LocalHbaCapture {
        source_id: p.source_id.clone(),
        database: p.database.clone(),
        app_identity: p.app_identity.clone(),
        recovery_identity: p.recovery_identity.clone(),
        container_id: hash_bytes(p.system_identifier.as_bytes()),
        generation: p.target_generation.clone(),
        digest: digest(&raw)?,
        collector_build_digest: crate::BUILD_ID.into(),
        stopped: false,
        boundary: SourceBoundaryKind::SelfManagedHostNetwork,
        phases: vec![],
        work: LocalWorkReport::default(),
    };
    let phase = LocalHbaPhase {
        id: p.id.clone(),
        revision: p.hba_digest.clone(),
        started: raw.started,
        finished: raw.finished,
        expected: StateValue::Denied,
        direct: raw.direct,
        app: raw.app,
        recovery: raw.recovery,
    };
    let protection = crate::core::local_hba::state(&capture, &phase, raw.finished, false)
        .map_err(|_| BindingError::Pending)?
        .0;
    Ok(Capture {
        backend_gone: raw.backend_gone,
        committed: raw.committed,
        raw,
        protection,
    })
}
pub(super) fn stored(body: &str, p: &RecoveryPlan) -> Result<Capture, BindingError> {
    let v: serde_json::Value = decode(body)?;
    let raw: Raw = serde_json::from_value(v["raw"].clone()).map_err(|_| BindingError::Invalid)?;
    rebuild(raw, p)
}
pub(super) async fn capture(
    app: &LocalPoolApp,
    p: &RecoveryPlan,
    ctx: Option<&Context>,
    cancel: &CancellationToken,
) -> Result<Capture, BindingError> {
    let action = async {
        let started = crate::domain::now();
        let pool = manager(app, &p.recovery_identity, cancel).await?;
        let c = pool.checkout()?;
        c.client()
            .batch_execute("BEGIN READ ONLY ISOLATION LEVEL READ COMMITTED")
            .await
            .map_err(|_| BindingError::Pending)?;
        let before = target(c.client(), &p.recovery_identity, &p.database).await?;
        if before.system_identifier != p.system_identifier
            || before.hba_digest != p.hba_digest
            || before.port != p.port
        {
            return Err(BindingError::Pending);
        }
        let pid = i32::try_from(p.backend.pid).map_err(|_| BindingError::Invalid)?;
        let row=c.client().query_one("SELECT count(*),pg_has_role(current_user,'pg_read_all_stats','USAGE') FROM pg_stat_activity WHERE pid=$1 AND ((extract(epoch FROM backend_start)*1000000)::bigint)=$2 AND application_name=$3",&[&pid,&p.backend.started_at_micros,&p.backend.marker]).await.map_err(|_|BindingError::Pending)?;
        if !row
            .try_get::<_, bool>(1)
            .map_err(|_| BindingError::Pending)?
        {
            return Err(BindingError::Pending);
        }
        let backend_gone = row
            .try_get::<_, i64>(0)
            .map_err(|_| BindingError::Pending)?
            == 0;
        let committed = if let Some(ctx) = ctx {
            let rows=c.client().query("SELECT work_id,payload,request_nonce FROM public.veil_pool_events WHERE work_id=$1",&[&ctx.work_id]).await.map_err(|_|BindingError::Pending)?;
            rows.len() == 1
                && rows[0]
                    .try_get::<_, String>(0)
                    .map_err(|_| BindingError::Pending)?
                    == ctx.work_id
                && rows[0]
                    .try_get::<_, String>(1)
                    .map_err(|_| BindingError::Pending)?
                    == "synthetic"
                && rows[0]
                    .try_get::<_, String>(2)
                    .map_err(|_| BindingError::Pending)?
                    == ctx.nonce
        } else {
            false
        };
        let b = app.pool.bundle()?;
        let probe = LocalConnectionBundle::new(
            p.database.clone(),
            p.app_identity.clone(),
            p.target_generation.clone(),
            b.generation(),
        )?
        .with_port(p.port)?;
        let fresh = LocalSessionPool::open(probe, &app.socket_directory, 1, cancel).await?;
        let a = fresh.checkout()?;
        let app_ok = a
            .client()
            .query_one("SELECT current_user::text,current_database()::text", &[])
            .await
            .map_err(|_| BindingError::Pending)?
            .try_get::<_, String>(0)
            .map_err(|_| BindingError::Pending)?
            == p.app_identity;
        let direct = direct(p).await.unwrap_or(StateValue::Unknown);
        if b.generation() == p.replacement_generation {
            let active = app.pool.checkout()?;
            crate::binding::runtime::inspect_session_from_recovery(
                c.client(),
                &p.recovery_identity,
                &active,
                cancel,
            )
            .await?;
        }
        let after = target(c.client(), &p.recovery_identity, &p.database).await?;
        if before.hba_digest != after.hba_digest
            || before.system_identifier != after.system_identifier
        {
            return Err(BindingError::Pending);
        }
        let finished = crate::domain::now();
        rebuild(
            Raw {
                plan_digest: p.digest(),
                build_id: crate::BUILD_ID.into(),
                started,
                finished,
                system_identifier: before.system_identifier,
                hba_digest: before.hba_digest,
                port: before.port,
                backend_gone,
                committed,
                work_id: ctx.map(|c| c.work_id.clone()),
                nonce: ctx.map(|c| c.nonce.clone()),
                direct,
                app: app_ok,
                recovery: true,
                pool_generation: b.generation(),
            },
            p,
        )
    };
    tokio::select! {biased;_=cancel.cancelled()=>Err(BindingError::Pending),r=tokio::time::timeout(Duration::from_secs(5),action)=>r.map_err(|_|BindingError::Pending)?}
}
async fn direct(p: &RecoveryPlan) -> Result<StateValue, BindingError> {
    let mut stream = tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, p.port))
        .await
        .map_err(|_| BindingError::Pending)?;
    let mut payload = 196608u32.to_be_bytes().to_vec();
    payload.extend(format!("user\0{}\0database\0{}\0\0", p.app_identity, p.database).as_bytes());
    stream
        .write_u32((payload.len() + 4) as u32)
        .await
        .map_err(|_| BindingError::Pending)?;
    stream
        .write_all(&payload)
        .await
        .map_err(|_| BindingError::Pending)?;
    let mut queried = false;
    let mut identity = None;
    for _ in 0..64 {
        let tag = stream.read_u8().await.map_err(|_| BindingError::Pending)?;
        let size = stream.read_u32().await.map_err(|_| BindingError::Pending)?;
        if !(4..=65536).contains(&size) {
            return Err(BindingError::Pending);
        }
        let mut body = vec![0; (size - 4) as usize];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|_| BindingError::Pending)?;
        if tag == b'E' {
            let mut code = None;
            let mut message = None;
            for f in body.split(|b| *b == 0).filter(|s| !s.is_empty()) {
                if f[0] == b'C' {
                    code = std::str::from_utf8(&f[1..]).ok();
                }
                if f[0] == b'M' {
                    message = std::str::from_utf8(&f[1..]).ok();
                }
            }
            let expected = format!(
                "pg_hba.conf rejects connection for host \"127.0.0.1\", user \"{}\", database \"{}\", no encryption",
                p.app_identity, p.database
            );
            return Ok(
                if code == Some("28000") && message == Some(expected.as_str()) {
                    StateValue::Denied
                } else {
                    StateValue::Unknown
                },
            );
        }
        if tag == b'R' && body != [0, 0, 0, 0] {
            return Ok(StateValue::Unknown);
        }
        if tag == b'Z' {
            if queried {
                return Ok(if identity.as_deref() == Some(p.app_identity.as_str()) {
                    StateValue::Allowed
                } else {
                    StateValue::Unknown
                });
            }
            let query = b"SELECT current_user\0";
            stream
                .write_u8(b'Q')
                .await
                .map_err(|_| BindingError::Pending)?;
            stream
                .write_u32((query.len() + 4) as u32)
                .await
                .map_err(|_| BindingError::Pending)?;
            stream
                .write_all(query)
                .await
                .map_err(|_| BindingError::Pending)?;
            queried = true;
        }
        if tag == b'D' && body.len() >= 6 && u16::from_be_bytes([body[0], body[1]]) == 1 {
            let n = i32::from_be_bytes(body[2..6].try_into().map_err(|_| BindingError::Pending)?);
            if n >= 0 && n as usize == body.len() - 6 {
                identity = std::str::from_utf8(&body[6..]).ok().map(str::to_owned);
            }
        }
    }
    Ok(StateValue::Unknown)
}
