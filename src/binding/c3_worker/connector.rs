use super::{BindingError, PrepareFailure, read_secret};
use crate::{
    adapters::{
        deployment::gcp::c3_runtime::WitnessJob,
        source::{
            gce_host::{RuntimeUnixBinding, SourceError},
            postgres::C3PublicConnectorBinding,
            runtime_witness::{RuntimeWitnessRole, RuntimeWitnessSigner, SignedStatement},
        },
    },
    binding::gcp_connector_witness::{
        ConnectorSetupFailure, ConnectorWitnessConfig, ConnectorWitnessControl, replace_fd,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, chown},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::UnixListener, sync::oneshot, task::JoinHandle};
use tokio_util::sync::CancellationToken;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorConfig {
    pub socket_path: PathBuf,
    pub witness_key_path: PathBuf,
    pub rsa_key_path: PathBuf,
}

pub(super) struct ConnectorWorker {
    config: ConnectorConfig,
    data: Arc<DataSocket>,
    reserved: Arc<OwnedFd>,
    active: Option<Active>,
    healthy: bool,
    #[cfg(test)]
    loopback: Option<Loopback>,
    #[cfg(test)]
    loopback_postgres: Option<PathBuf>,
}

struct Active {
    control: Option<ConnectorWitnessControl>,
    cancel: CancellationToken,
    task: JoinHandle<Result<(), SourceError>>,
    setup_failure: Arc<Mutex<Option<ConnectorSetupFailure>>>,
}

impl ConnectorWorker {
    pub(super) fn new(config: ConnectorConfig) -> Result<Self, BindingError> {
        if unsafe { libc::geteuid() } == 0 {
            return Err(BindingError::Invalid);
        }
        let data = Arc::new(DataSocket::bind(&config.socket_path)?);
        let reserved = data
            .listener
            .as_fd()
            .try_clone_to_owned()
            .map_err(|_| BindingError::Pending)?;
        Ok(Self {
            config,
            data,
            reserved: Arc::new(reserved),
            active: None,
            healthy: true,
            #[cfg(test)]
            loopback: None,
            #[cfg(test)]
            loopback_postgres: None,
        })
    }

    #[cfg(test)]
    pub(super) fn new_loopback(
        config: ConnectorConfig,
        old: Option<(PathBuf, String, String)>,
        fail_work: bool,
    ) -> Result<Self, BindingError> {
        let mut worker = Self::new(config)?;
        let old = old
            .map(|(path, database, user)| -> Result<_, BindingError> {
                let data = DataSocket::bind(&path)?;
                Ok(tokio::spawn(async move {
                    let _ = crate::binding::gcp_connector_witness::fixture_old_postgres(
                        &data.listener,
                        database,
                        user,
                    )
                    .await;
                }))
            })
            .transpose()?;
        worker.loopback = Some(Loopback {
            next_pid: 302,
            old,
            fail_work,
        });
        Ok(worker)
    }

    pub(super) fn reserved_fd(&self) -> u32 {
        self.reserved.as_raw_fd() as u32
    }

    #[cfg(test)]
    pub(super) fn new_loopback_postgres(
        config: ConnectorConfig,
        upstream: PathBuf,
    ) -> Result<Self, BindingError> {
        let mut worker = Self::new(config)?;
        worker.loopback_postgres = Some(upstream);
        Ok(worker)
    }

    pub(super) async fn prepare(
        &mut self,
        job: &WitnessJob,
        binding: &RuntimeUnixBinding,
        public: Option<&C3PublicConnectorBinding>,
        cancel: &CancellationToken,
    ) -> Result<(), PrepareFailure> {
        use PrepareFailure::Connector;
        let [case] = job.issued.request.cases.as_slice() else {
            return Err(Connector);
        };
        let selection = &binding.selection;
        if self.active.is_some()
            || !binding.matches(&case.address)
            || Path::new(&selection.socket_path) != self.config.socket_path
            || selection.connector.fd != self.reserved_fd()
        {
            return Err(Connector);
        }
        let remaining = job
            .issued
            .request
            .expires_at
            .saturating_sub(crate::domain::now());
        if !self.healthy || remaining == 0 || cancel.is_cancelled() {
            return Err(Connector);
        }
        let policy = binding.witnesses.clone().ok_or(Connector)?;
        let signer = RuntimeWitnessSigner::from_pkcs8(
            &read_secret(&self.config.witness_key_path).map_err(|_| Connector)?,
            &policy,
            RuntimeWitnessRole::Connector,
        )
        .map_err(|_| Connector)?;
        #[cfg(test)]
        let loopback = self.loopback.as_mut().map(|fixture| {
            let pid = fixture.next_pid;
            fixture.next_pid += 1;
            (pid, fixture.fail_work)
        });
        #[cfg(test)]
        let loopback_postgres = self.loopback_postgres.clone();
        #[cfg(test)]
        let rsa_key = if loopback.is_some() || loopback_postgres.is_some() {
            Vec::new()
        } else {
            read_secret(&self.config.rsa_key_path).map_err(|_| Connector)?
        };
        #[cfg(not(test))]
        let rsa_key = read_secret(&self.config.rsa_key_path).map_err(|_| Connector)?;

        let issued = job.issued.clone();
        let case = case.clone();
        let public = public.cloned();
        let selection = selection.clone();
        let data = self.data.clone();
        let reserved = self.reserved.clone();
        let job_cancel = cancel.child_token();
        let task_cancel = job_cancel.clone();
        let setup_failure = Arc::new(Mutex::new(None));
        let task_failure = setup_failure.clone();
        let (ready, prepared) = oneshot::channel();
        let task = tokio::spawn(async move {
            let connector = ConnectorWitnessConfig {
                issued: &issued,
                case: &case,
                selection: &selection,
                policy: &policy,
                signer: &signer,
                rsa_key_pkcs8: &rsa_key,
            };
            let serve = async {
                #[cfg(test)]
                if let Some(upstream) = loopback_postgres.as_deref() {
                    let (witness, control) = connector
                        .prepare_loopback_postgres(upstream, &task_cancel)
                        .await?;
                    ready
                        .send(Ok(control))
                        .map_err(|_| SourceError::Cancelled)?;
                    return witness
                        .serve_loopback_once_at(&data.listener, reserved.as_fd(), &task_cancel)
                        .await;
                }
                #[cfg(test)]
                if let Some((pid, fail_work)) = loopback {
                    let (witness, control) = connector
                        .prepare_loopback(pid, fail_work, &task_cancel)
                        .await?;
                    ready
                        .send(Ok(control))
                        .map_err(|_| SourceError::Cancelled)?;
                    return witness
                        .serve_loopback_once_at(&data.listener, reserved.as_fd(), &task_cancel)
                        .await;
                }
                let mut failure = Connector;
                let prepared = connector
                    .prepare_for(public.as_ref(), &task_cancel, |check| {
                        failure = PrepareFailure::ConnectorIdentity(check.into());
                    })
                    .await;
                let (witness, control) = match prepared {
                    Ok(prepared) => prepared,
                    Err(error) => {
                        let _ = ready.send(Err(failure));
                        return Err(error);
                    }
                };
                ready
                    .send(Ok(control))
                    .map_err(|_| SourceError::Cancelled)?;
                witness
                    .serve_once_at_with_setup_failure(
                        &data.listener,
                        reserved.as_fd(),
                        &task_cancel,
                        |failure| {
                            if let Ok(mut slot) = task_failure.lock() {
                                *slot = Some(failure);
                            }
                        },
                    )
                    .await
            };
            // Cancellation drops the bridge first. Restoring the placeholder
            // then closes the reserved copy of the accepted socket as well.
            tokio::select! {
                biased;
                _ = task_cancel.cancelled() => {},
                _ = tokio::time::sleep(Duration::from_secs(remaining)) => {},
                _ = serve => {},
            }
            task_cancel.cancel();
            replace_fd(data.listener.as_fd(), reserved.as_fd())
        });
        let active = self.active.insert(Active {
            control: None,
            cancel: job_cancel,
            task,
            setup_failure,
        });
        match prepared.await.unwrap_or(Err(Connector)) {
            Ok(control) => {
                active.control = Some(control);
                Ok(())
            }
            Err(failure) => {
                self.release().await;
                Err(failure)
            }
        }
    }

    pub(super) fn setup_failure(&self) -> Option<ConnectorSetupFailure> {
        *self.active.as_ref()?.setup_failure.lock().ok()?
    }

    pub(super) async fn observe(
        &mut self,
        cancel: &CancellationToken,
    ) -> Result<SignedStatement, BindingError> {
        let control = self
            .active
            .as_mut()
            .and_then(|active| active.control.take())
            .ok_or(BindingError::Pending)?;
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(BindingError::Pending),
            proof = control.observe_after_checkout() => proof.map_err(source_error),
        }
    }

    pub(super) async fn release(&mut self) {
        if let Some(active) = self.active.as_mut() {
            active.cancel.cancel();
            self.healthy = (&mut active.task).await.is_ok_and(|result| result.is_ok());
            self.active = None;
        }
    }
}

impl Drop for ConnectorWorker {
    fn drop(&mut self) {
        if let Some(active) = self.active.as_ref() {
            active.cancel.cancel();
        }
    }
}

#[cfg(test)]
struct Loopback {
    next_pid: u32,
    old: Option<JoinHandle<()>>,
    fail_work: bool,
}

#[cfg(test)]
impl Drop for Loopback {
    fn drop(&mut self) {
        if let Some(old) = self.old.as_ref() {
            old.abort();
        }
    }
}

pub(super) struct DataSocket {
    pub(super) listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
}

impl DataSocket {
    fn bind(path: &Path) -> Result<Self, BindingError> {
        Self::bind_checked(path, None)
    }

    pub(super) fn bind_control(path: &Path, gid: u32) -> Result<Self, BindingError> {
        Self::bind_checked(path, Some(gid))
    }

    fn bind_checked(path: &Path, group: Option<u32>) -> Result<Self, BindingError> {
        let name = path.to_str().ok_or(BindingError::Invalid)?;
        if name.len() > 107
            || name.chars().any(char::is_control)
            || name
                .strip_prefix('/')
                .is_none_or(|name| name.split('/').any(|part| matches!(part, "" | "." | "..")))
        {
            return Err(BindingError::Invalid);
        }
        let uid = unsafe { libc::geteuid() };
        let parent = path.parent().ok_or(BindingError::Invalid)?;
        for ancestor in parent.ancestors() {
            let info = std::fs::symlink_metadata(ancestor).map_err(|_| BindingError::Pending)?;
            let writable = info.mode() & 0o022 != 0;
            if !info.is_dir()
                || (info.uid() != 0 && info.uid() != uid)
                || (ancestor == parent && (info.uid() != uid || info.mode() & 0o007 != 0))
                || (writable
                    && (ancestor == parent || info.mode() & 0o1000 == 0 || info.uid() != 0))
            {
                return Err(BindingError::Invalid);
            }
        }
        let listener = UnixListener::bind(path).map_err(|_| BindingError::Pending)?;
        let info = std::fs::symlink_metadata(path).map_err(|_| BindingError::Pending)?;
        if !info.file_type().is_socket() || info.uid() != uid {
            return Err(BindingError::Invalid);
        }
        let socket = Self {
            listener,
            path: path.to_owned(),
            identity: (info.dev(), info.ino()),
        };
        if let Some(gid) = group {
            chown(path, None, Some(gid)).map_err(|_| BindingError::Pending)?;
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
            .map_err(|_| BindingError::Pending)?;
        Ok(socket)
    }
}

impl Drop for DataSocket {
    fn drop(&mut self) {
        if std::fs::symlink_metadata(&self.path).is_ok_and(|info| {
            info.file_type().is_socket() && self.identity == (info.dev(), info.ino())
        }) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn source_error(error: SourceError) -> BindingError {
    match error {
        SourceError::Invalid | SourceError::Limit => BindingError::Invalid,
        SourceError::Unsupported => BindingError::Unsupported,
        _ => BindingError::Pending,
    }
}
