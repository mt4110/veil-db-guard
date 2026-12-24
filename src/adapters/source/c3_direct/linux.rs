use super::{ATTEMPTS_PER_PHASE, Binding, Outcome, Record, Sample, SourceError, TCP_MILLIS};
use crate::adapters::source::cloud_sql_tls::with_instance_roots;
use crate::adapters::source::collector::{private_root_file, root_file};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::{
    io,
    net::{SocketAddr, SocketAddrV4},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    time::Duration,
};
use tokio::{
    io::unix::AsyncFd,
    net::{TcpSocket, TcpStream},
    time::Instant,
};
use tokio_postgres::{Config, config::SslMode, tls::MakeTlsConnect};
use tokio_postgres_rustls::MakeRustlsConnect;
use tokio_util::sync::CancellationToken;

const CA_PATH: &str = "/etc/veil-db-guard/c3-direct-ca.pem";
const PASSWORD_PATH: &str = "/etc/veil-db-guard/c3-direct-password";
const SQL: &str = "SELECT current_database()::text, session_user::text, marker::text FROM veil_c3.probe_identity LIMIT 2";

struct Credential {
    tls: MakeRustlsConnect,
    password: Vec<u8>,
}
impl Credential {
    fn read(binding: &Binding) -> Result<Self, SourceError> {
        let ca = root_file(Path::new(CA_PATH), 32_768)?;
        if crate::core::hash_bytes(&ca) != binding.ca_sha256 {
            return Err(SourceError::Integrity);
        }
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(&ca).map_err(|_| SourceError::Invalid)?)
            .map_err(|_| SourceError::Invalid)?;
        let builder = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| SourceError::Invalid)?;
        let tls = with_instance_roots(builder, roots, &binding.tls_hostname).with_no_client_auth();
        let password = private_root_file(Path::new(PASSWORD_PATH), 1024)?;
        if password.len() < 32 || !password.iter().all(|b| b.is_ascii_graphic()) {
            return Err(SourceError::Invalid);
        }
        Ok(Self {
            tls: MakeRustlsConnect::new(tls),
            password,
        })
    }

    async fn sql(&self, binding: &Binding, stream: TcpStream) -> bool {
        let mut tls = self.tls.clone();
        let Ok(tls) = <MakeRustlsConnect as MakeTlsConnect<TcpStream>>::make_tls_connect(
            &mut tls,
            &binding.tls_hostname,
        );
        let Ok((client, conn)) = Config::new()
            .user(&binding.role)
            .dbname(&binding.database)
            .password(&self.password)
            .ssl_mode(SslMode::Require)
            .options("-c default_transaction_read_only=on -c search_path=pg_catalog -c statement_timeout=1200")
            .application_name("veil-db-guard-c3-direct")
            .connect_raw(stream, tls)
            .await
        else {
            return false;
        };
        let query = async {
            let rows = client.query(SQL, &[]).await.ok()?;
            let [row] = rows.as_slice() else {
                return None;
            };
            Some(
                row.try_get::<_, &str>(0).ok()? == binding.database
                    && row.try_get::<_, &str>(1).ok()? == binding.role
                    && row.try_get::<_, &str>(2).ok()? == binding.fixture_marker,
            )
        };
        tokio::pin!(conn);
        tokio::select! {
            result = query => result.unwrap_or(false),
            _ = &mut conn => false,
        }
    }
}

pub(in crate::adapters::source) async fn collect(
    binding: &Binding,
    budget_seconds: u64,
    cancel: &CancellationToken,
) -> Result<Record, SourceError> {
    let mut record = Record {
        binding: binding.clone(),
        samples: vec![],
    };
    let Ok(credential) = Credential::read(binding) else {
        return Ok(record);
    };
    let stop = Instant::now() + Duration::from_secs(budget_seconds);
    for ordinal in 0..ATTEMPTS_PER_PHASE {
        if stop.saturating_duration_since(Instant::now())
            < Duration::from_millis(TCP_MILLIS + 2_050)
        {
            break;
        }
        let sample = attempt(binding, &credential, ordinal, cancel).await?;
        if sample.local_port.is_some()
            && record
                .samples
                .iter()
                .any(|s| s.local_port == sample.local_port)
        {
            break;
        }
        record.samples.push(sample);
    }
    Ok(record)
}

async fn attempt(
    b: &Binding,
    credential: &Credential,
    ordinal: usize,
    cancel: &CancellationToken,
) -> Result<Sample, SourceError> {
    if cancel.is_cancelled() {
        return Err(SourceError::Cancelled);
    }
    let start = Instant::now();
    let mut sample = Sample {
        ordinal,
        started_at: crate::domain::now(),
        ended_at: 0,
        local_port: None,
        syn_elapsed_millis: None,
        elapsed_millis: 0,
        outcome: Outcome::Unknown,
    };
    let elapsed = || start.elapsed().as_millis().try_into().unwrap_or(u64::MAX);
    if let Ok(socket) = TcpSocket::new_v4()
        && socket.bind(SocketAddrV4::new(b.local_ip, 0).into()).is_ok()
        && let Ok(SocketAddr::V4(local)) = socket.local_addr()
        && *local.ip() == b.local_ip
        && local.port() != 0
    {
        let peer = SocketAddrV4::new(b.target_public_ip, 5432);
        sample.local_port = Some(local.port());
        let mut tap = Tap::new(local, peer).ok();
        let connect = socket.connect(peer.into());
        let deadline = tokio::time::sleep_until(start + Duration::from_millis(TCP_MILLIS));
        tokio::pin!(connect, deadline);
        loop {
            tokio::select! { biased;
                _ = cancel.cancelled() => return Err(SourceError::Cancelled),
                result = &mut connect => {
                    if let Ok(stream) = result
                        && stream.local_addr().ok() == Some(local.into())
                        && stream.peer_addr().ok() == Some(peer.into())
                    {
                        sample.outcome = Outcome::TcpEstablished;
                        // The same stream supplies TLS and SQL. Authentication
                        // or marker failure preserves the earlier TCP result.
                        tokio::select! { biased;
                            _ = cancel.cancelled() => return Err(SourceError::Cancelled),
                            verified = tokio::time::timeout(Duration::from_secs(2), credential.sql(b, stream)) => {
                                if matches!(verified, Ok(true)) {
                                    sample.outcome = Outcome::SqlVerified;
                                }
                            }
                        }
                    }
                    break;
                }
                _ = &mut deadline => {
                    sample.outcome = Outcome::DeadlineElapsed;
                    break;
                }
                result = async { tap.as_ref().expect("enabled tap").syn().await }, if tap.is_some() => {
                    let at = elapsed();
                    if result.is_ok() && at <= TCP_MILLIS {
                        sample.syn_elapsed_millis = Some(at);
                    }
                    tap = None;
                }
            }
        }
    }
    sample.ended_at = crate::domain::now();
    sample.elapsed_millis = elapsed();
    Ok(sample)
}

struct Tap(AsyncFd<OwnedFd>);
impl Tap {
    fn new(local: SocketAddrV4, peer: SocketAddrV4) -> io::Result<Self> {
        // ETH_P_ALL is required for outgoing copies. Attach a kernel filter
        // for this socket's tuple before waiting or sending any data.
        let raw = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a successful socket returned one owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        const LD_ABS_W: u16 = 0x20;
        const LD_ABS_H: u16 = 0x28;
        const LD_ABS_B: u16 = 0x30;
        const LDX_MSH_B: u16 = 0xb1;
        const LD_IND_H: u16 = 0x48;
        const LD_IND_B: u16 = 0x50;
        const JEQ_K: u16 = 0x15;
        const AND_K: u16 = 0x54;
        const RET_K: u16 = 0x06;
        const SKF_AD_PKTTYPE: u32 = (-4092_i32) as u32;
        const SKF_AD_PROTOCOL: u32 = (-4096_i32) as u32;
        let ins = |code, k| libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        };
        let mut program = [
            ins(LD_ABS_B, SKF_AD_PKTTYPE),
            ins(JEQ_K, libc::PACKET_OUTGOING as u32),
            ins(LD_ABS_H, SKF_AD_PROTOCOL),
            ins(JEQ_K, libc::ETH_P_IP as u32),
            ins(LD_ABS_B, 9),
            ins(JEQ_K, libc::IPPROTO_TCP as u32),
            ins(LD_ABS_H, 6),
            ins(AND_K, 0x3fff), // excludes fragments, permits DF
            ins(JEQ_K, 0),
            ins(LD_ABS_W, 12),
            ins(JEQ_K, u32::from_be_bytes(local.ip().octets())),
            ins(LD_ABS_W, 16),
            ins(JEQ_K, u32::from_be_bytes(peer.ip().octets())),
            ins(LDX_MSH_B, 0), // IPv4 header length
            ins(LD_IND_H, 0),
            ins(JEQ_K, local.port().into()),
            ins(LD_IND_H, 2),
            ins(JEQ_K, peer.port().into()),
            ins(LD_IND_B, 13),
            ins(AND_K, 0x17), // ACK, RST, SYN, FIN. Allow ECN.
            ins(JEQ_K, 0x02),
            ins(RET_K, 60), // do not capture TCP application payload
            ins(RET_K, 0),
        ];
        let reject = program.len() - 1;
        for (index, instruction) in program.iter_mut().enumerate() {
            if instruction.code == JEQ_K {
                instruction.jf = (reject - index - 1) as u8;
            }
        }
        let filter = libc::sock_fprog {
            len: program.len() as u16,
            filter: program.as_mut_ptr(),
        };
        // SAFETY: the initialized program is readable for this call. The
        // kernel copies it and does not retain either userspace pointer.
        let ok = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                (&filter as *const libc::sock_fprog).cast(),
                std::mem::size_of_val(&filter) as _,
            )
        };
        if ok != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: protocol zero receives no packets before bind. The
        // initialized link address activates the exact attached filter.
        let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        address.sll_family = libc::AF_PACKET as _;
        address.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        let ok = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_ll).cast(),
                std::mem::size_of_val(&address) as _,
            )
        };
        if ok != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: OwnedFd keeps the same open descriptor until AsyncFd drops it.
        unsafe { AsyncFd::register_with_interest(fd, tokio::io::Interest::READABLE) }
            .map(Self)
            .map_err(Into::into)
    }

    async fn syn(&self) -> io::Result<()> {
        loop {
            let mut ready = self.0.readable().await?;
            if let Ok(result) = ready.try_io(|fd| recv(fd.get_ref().as_raw_fd())) {
                return result;
            }
        }
    }
}

fn recv(fd: std::os::fd::RawFd) -> io::Result<()> {
    // SAFETY: zero-length receive discards packet bytes, but confirms the
    // filtered datagram was queued. The live descriptor remains borrowed.
    let result = unsafe { libc::recv(fd, std::ptr::null_mut(), 0, libc::MSG_TRUNC) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    // This runs only in the dedicated local network-namespace fixture with
    // CAP_NET_RAW. The only connection destination is the test's own listener.
    #[tokio::test]
    #[ignore = "requires Linux CAP_NET_RAW in a dedicated local network namespace"]
    async fn observes_only_the_bound_sockets_outbound_syn() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let SocketAddr::V4(peer) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let SocketAddr::V4(local) = socket.local_addr().unwrap() else {
            unreachable!()
        };
        let tap = Tap::new(local, peer).unwrap();
        let unrelated = TcpStream::connect(peer).await.unwrap();
        let _ = listener.accept().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(40), tap.syn())
                .await
                .is_err()
        );

        let stream = socket.connect(peer.into()).await.unwrap();
        assert_eq!(stream.local_addr().unwrap(), local.into());
        assert_eq!(stream.peer_addr().unwrap(), peer.into());
        tokio::time::timeout(Duration::from_secs(1), tap.syn())
            .await
            .unwrap()
            .unwrap();
        drop(unrelated);
    }

    #[tokio::test]
    #[ignore = "requires the isolated PostgreSQL fixture in tests/run_c3_direct_tls_lab.sh"]
    async fn verifies_direct_tls_and_sql_on_dedicated_postgres() {
        assert_eq!(
            std::env::var("VDG_C3_DIRECT_TLS_LAB").as_deref(),
            Ok("isolated-postgres")
        );
        let ca = std::fs::read(CA_PATH).unwrap();
        let binding = Binding {
            target_id: "local-postgres".into(),
            native_id: "dedicated-test-cluster".into(),
            generation: "a".repeat(64),
            region: "local".into(),
            route_id: "direct".into(),
            subject_id: "collector".into(),
            database: "veil_c3_lab".into(),
            role: "veil_c3_probe".into(),
            local_ip: Ipv4Addr::LOCALHOST,
            source_public_ip: Ipv4Addr::LOCALHOST,
            target_public_ip: Ipv4Addr::LOCALHOST,
            tls_hostname: "c3-direct.test".into(),
            ca_sha256: crate::core::hash_bytes(&ca),
            fixture_marker: "a".repeat(64),
        };
        let cancel = CancellationToken::new();

        // Call the Linux collector directly with loopback. The outer GCE
        // registration and public route checks cannot admit this fixture.
        assert!(binding.validate().is_err());
        let positive = collect(&binding, 25, &cancel).await.unwrap();
        assert_eq!(positive.binding, binding);
        let mut ports = std::collections::BTreeSet::new();
        assert_eq!(positive.samples.len(), ATTEMPTS_PER_PHASE);
        for (ordinal, sample) in positive.samples.iter().enumerate() {
            assert_eq!(sample.ordinal, ordinal);
            assert_eq!(sample.outcome, Outcome::SqlVerified, "{sample:?}");
            assert!(ports.insert(sample.local_port.unwrap()));
        }
        eprintln!("TLS and SQL verified on {} fresh sockets", ports.len());

        for (case, incorrect) in [
            (
                "TLS hostname",
                Binding {
                    tls_hostname: "wrong.test".into(),
                    ..binding.clone()
                },
            ),
            (
                "SQL identity marker",
                Binding {
                    fixture_marker: "b".repeat(64),
                    ..binding.clone()
                },
            ),
        ] {
            let record = collect(&incorrect, 25, &cancel).await.unwrap();
            assert_eq!(record.samples.len(), ATTEMPTS_PER_PHASE, "{case}");
            for sample in record.samples {
                assert_eq!(sample.outcome, Outcome::TcpEstablished, "{case} {sample:?}");
            }
            eprintln!("{case} mismatch preserved TCP on all {ATTEMPTS_PER_PHASE} attempts");
        }

        let wrong_pin = Binding {
            ca_sha256: "0".repeat(64),
            ..binding
        };
        assert!(
            collect(&wrong_pin, 25, &cancel)
                .await
                .unwrap()
                .samples
                .is_empty()
        );
        eprintln!("CA pin mismatch prevented every attempt");
    }
}
