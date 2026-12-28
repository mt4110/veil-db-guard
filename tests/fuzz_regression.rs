use veil_db_guard::adapters::engine::mysql;
use veil_db_guard::adapters::engine::postgres;
use veil_db_guard::config::{parse_config, safe_id, sql_id, valid_endpoint};
use veil_db_guard::core::evidence::ObservationRequest;
use veil_db_guard::core::postgres_login;
use veil_db_guard::core::runtime_cutover::RuntimeCutoverCandidate;
use veil_db_guard::domain::Endpoint;
use veil_db_guard::gcp::config as gcp_config;

const FUZZ_SEED: u64 = 0x5EED_F022_1919_0002;
const DEFAULT_ITERS: usize = 2_500;
const MAX_ITERS: usize = 100_000;

struct XorShift64Star {
    state: u64,
}

impl XorShift64Star {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 1 } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn mutate_bytes(&mut self, base: &[u8], max_len: usize) -> Vec<u8> {
        let mut buf = base.to_vec();
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(5) {
                0 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf[idx] ^= 1u8 << self.next_usize(8);
                }
                1 if buf.len() < max_len => {
                    let idx = self.next_usize(buf.len() + 1);
                    let interesting = [
                        0x00, b'\r', b'\n', b'\t', b'\'', b'"', b'`', b';', b'-', b'/', b'*', b'$',
                        b'&', b'!', b'{', b'}', b'[', b']', b':', 0x7f, 0xff,
                    ];
                    let b = if self.next_bool() {
                        interesting[self.next_usize(interesting.len())]
                    } else {
                        self.next_u64() as u8
                    };
                    buf.insert(idx, b);
                }
                2 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf.remove(idx);
                }
                3 if buf.len() + 16 < max_len => {
                    let tokens: &[&[u8]] = &[
                        b"-- ",
                        b"/* */",
                        b"$$",
                        b"$tag$",
                        b"'; DROP TABLE x; --",
                        b"&anchor",
                        b"*alias",
                        b"!tag",
                        b"99999999999999999999999",
                        b"\0",
                    ];
                    let tok = tokens[self.next_usize(tokens.len())];
                    buf.extend_from_slice(tok);
                }
                _ if buf.len() > 2 => {
                    let start = self.next_usize(buf.len());
                    let end = start + self.next_usize(buf.len() - start);
                    buf.drain(start..end);
                }
                _ => {}
            }
        }
        buf
    }
}

fn fuzz_iters() -> usize {
    std::env::var("VEIL_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|n| n.clamp(1, MAX_ITERS))
        .unwrap_or(DEFAULT_ITERS)
}

#[test]
fn curated_sql_injection_comment_smuggling_and_dollar_quoting_fail_closed() {
    let long_64 = "a".repeat(64);
    let long_65 = "a".repeat(65);
    let long_129 = "a".repeat(129);

    let malicious_sql_ids = [
        "",
        "1starts_with_digit",
        "_starts_with_underscore",
        "admin'; DROP TABLE users; --",
        "admin\" OR 1=1 --",
        "user/*comment*/name",
        "user--comment",
        "$$dollar_quoted$$",
        "$tag$SELECT 1$tag$",
        "user\0name",
        "user\r\nname",
        "user name",
        "schema.table",
        "a`b",
        &long_64,
    ];
    for candidate in malicious_sql_ids {
        assert!(
            !sql_id(candidate),
            "expected malicious sql_id to fail closed: {candidate:?}"
        );
    }

    let malicious_safe_ids = [
        "",
        "../etc/passwd",
        "foo..bar",
        "TO_BE_REPLACED",
        "my_placeholder_id",
        "id;DROP TABLE x",
        "id/*comment*/",
        "id'quote",
        "id\"quote",
        "id$$tag$$",
        "id\0nul",
        "id\nnewline",
        "id with space",
        &long_129,
    ];
    for candidate in malicious_safe_ids {
        assert!(
            !safe_id(candidate),
            "expected malicious safe_id to fail closed: {candidate:?}"
        );
    }

    // Engine identifier quoting must reject empty, overlong, and control bytes
    for bad in ["", "a\0b", "a\r\nb", "a\nb", "a\x1bb", &long_64] {
        assert!(
            postgres::quote_identifier(bad).is_err(),
            "postgres::quote_identifier must reject: {bad:?}"
        );
    }
    for bad in ["", "a\0b", "a\r\nb", "a\nb", "a\x1bb", &long_65] {
        assert!(
            mysql::quote_identifier(bad).is_err(),
            "mysql::quote_identifier must reject: {bad:?}"
        );
    }
    for (login, host) in [
        ("admin'--", "%"),
        ("admin", "host'; DROP TABLE x; --"),
        ("admin\0", "127.0.0.1"),
        ("admin", "host\r\n"),
        ("", "%"),
        ("admin", ""),
    ] {
        assert!(
            mysql::quote_account(login, host).is_err(),
            "mysql::quote_account must reject: ({login:?}, {host:?})"
        );
    }

    // Endpoints with flag injection, NUL, spaces, or port 0 must fail closed
    for ep in [
        Endpoint {
            host: "".into(),
            port: 5432,
        },
        Endpoint {
            host: "db.internal".into(),
            port: 0,
        },
        Endpoint {
            host: "-oProxyCommand=sh".into(),
            port: 5432,
        },
        Endpoint {
            host: "db.internal;rm -rf /".into(),
            port: 5432,
        },
        Endpoint {
            host: "db.internal\0evil".into(),
            port: 5432,
        },
        Endpoint {
            host: "a".repeat(254),
            port: 5432,
        },
    ] {
        assert!(!valid_endpoint(&ep), "valid_endpoint must reject: {ep:?}");
    }
}

#[test]
fn curated_malformed_yaml_json_and_untrusted_protocols_fail_closed() {
    let bad_yaml_configs: &[&[u8]] = &[
        b"",
        b"\0\0\0",
        b"\xff\xfe\xfd",
        // YAML anchors / aliases / tags are explicitly forbidden
        b"schema_version: &v 1\nexperiment_id: *v\n",
        b"schema_version: !!int 1\n",
        // Huge numbers / overflow
        b"schema_version: 999999999999999999999999999999999\n",
        // Deep nesting
        b"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]",
        // Unknown / malformed YAML
        b"schema_version: 1\nunknown_field: evil\n",
    ];
    for raw in bad_yaml_configs {
        assert!(
            parse_config(raw).is_err(),
            "parse_config must reject crafted YAML: {raw:?}"
        );
        assert!(
            gcp_config::parse_config(raw).is_err(),
            "gcp::config::parse_config must reject crafted YAML: {raw:?}"
        );
    }

    let bad_json_payloads: &[&[u8]] = &[
        b"",
        b"\0",
        b"\xff\xfe",
        b"{}",
        b"[]",
        b"{\"schema_version\": 999999999999999999999999999}",
        b"{\"unknown\": \"-- /* */ $$\"}",
    ];
    for raw in bad_json_payloads {
        assert!(
            ObservationRequest::parse_untrusted(raw).is_err(),
            "ObservationRequest::parse_untrusted must reject: {raw:?}"
        );
        assert!(
            RuntimeCutoverCandidate::parse_untrusted(raw).is_err(),
            "RuntimeCutoverCandidate::parse_untrusted must reject: {raw:?}"
        );
    }
}

#[test]
fn deterministic_fuzz_regression_zero_panics() {
    let iters = fuzz_iters();
    let mut rng = XorShift64Star::new(FUZZ_SEED);

    let yaml_seeds: &[&[u8]] = &[
        b"schema_version: 1\nexperiment_id: exp-1\nphase_id: p1\n",
        b"schema_version: &a 1\nx: *a\n",
        b"limits:\n  total_timeout_ms: 99999999999999999999\n",
        b"target:\n  engine: postgres\n  account_id: \"123456789012\"\n",
        b"---\n---\n",
    ];
    let json_seeds: &[&[u8]] = &[
        br#"{"schema_version":1,"request_id":"req-1","cases":[]}"#,
        br#"{"bundle_digest":"abc","context":{"host":"db"}}"#,
        br#"{"a":{"b":{"c":[1,2,3]}}}"#,
        b"null",
    ];
    let ident_seeds: &[&[u8]] = &[
        b"vdg_app_user",
        b"admin'; DROP TABLE users; --",
        b"role/*comment*/name",
        b"$$dollar$$",
        b"$tag$body$tag$",
        b"user\0nul",
        b"../traversal",
        b"db-01.internal.example",
    ];

    for _ in 0..iters {
        // 1. YAML config parsers (AWS + GCP)
        let y_base = yaml_seeds[rng.next_usize(yaml_seeds.len())];
        let y_mut = rng.mutate_bytes(y_base, 512);
        let _ = parse_config(&y_mut);
        let _ = gcp_config::parse_config(&y_mut);

        // 2. Untrusted JSON protocol parsers
        let j_base = json_seeds[rng.next_usize(json_seeds.len())];
        let j_mut = rng.mutate_bytes(j_base, 512);
        let _ = ObservationRequest::parse_untrusted(&j_mut);
        let _ = RuntimeCutoverCandidate::parse_untrusted(&j_mut);

        // 3. SQL / DSN / identifier validators & quoters
        let i_base = ident_seeds[rng.next_usize(ident_seeds.len())];
        let i_mut = rng.mutate_bytes(i_base, 160);
        let s = String::from_utf8_lossy(&i_mut);
        let _ = safe_id(&s);
        let _ = sql_id(&s);
        let _ = postgres_login::identity(&s);

        if let Ok(quoted) = postgres::quote_identifier(&s) {
            assert!(quoted.starts_with('"') && quoted.ends_with('"'));
            assert!(!s.is_empty() && s.len() <= 63);
            assert!(!s.chars().any(char::is_control));
        }
        if let Ok(quoted) = mysql::quote_identifier(&s) {
            assert!(quoted.starts_with('`') && quoted.ends_with('`'));
            assert!(!s.is_empty() && s.len() <= 64);
            assert!(!s.chars().any(char::is_control));
        }
        let host_mut = rng.mutate_bytes(b"127.0.0.1", 128);
        let host = String::from_utf8_lossy(&host_mut);
        let _ = mysql::quote_account(&s, &host);

        let ep = Endpoint {
            host: host.into_owned(),
            port: (rng.next_u64() % 70_000) as u16,
        };
        let ep_ok = valid_endpoint(&ep);
        if ep.port == 0 || ep.host.is_empty() || ep.host.starts_with('-') {
            assert!(!ep_ok);
        }
    }
}
