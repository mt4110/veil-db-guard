#!/bin/sh
# Run with a Linux library test binary inside a disposable postgres:16
# container started with --network none and CAP_NET_RAW.
set -eu
test_binary=${1:?usage: run_c3_direct_tls_lab.sh /path/to/linux-lib-test}
test -x "$test_binary"
set -- /sys/class/net/*
if [ "$(id -u)" -ne 0 ] || [ ! -f /.dockerenv ] || [ "$#" -ne 1 ] || [ "$1" != /sys/class/net/lo ]; then
    echo 'C3 direct TLS lab requires root inside a loopback-only Docker container' >&2
    exit 1
fi

# Refuse to touch a pre-existing collector configuration or PostgreSQL cluster.
umask 077
mkdir /etc/veil-db-guard
lab=$(mktemp -d /tmp/vdg-c3-direct.XXXXXX)
chmod 711 "$lab"
install -d -m 700 -o postgres -g postgres "$lab/pg"
cluster=$lab/pg/data
cleanup() {
    if runuser -u postgres -- pg_ctl -D "$cluster" status >/dev/null 2>&1; then
        runuser -u postgres -- pg_ctl -D "$cluster" -m fast -w -t 15 stop
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

postgres --version
runuser -u postgres -- initdb -D "$cluster" --no-instructions \
    --auth-local=trust --auth-host=scram-sha-256 >/dev/null

# Generate a dedicated CA and server certificate with only the fixture DNS SAN.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$lab/ca.key" -out "$lab/ca.pem" -days 1 -subj /CN=VDG-C3-Local-CA \
    -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign,cRLSign
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$lab/server.key" -out "$lab/server.csr" -subj /CN=c3-direct.test
cat >"$lab/server.ext" <<'EXT'
subjectAltName=DNS:c3-direct.test
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
EXT
openssl x509 -req -in "$lab/server.csr" -CA "$lab/ca.pem" -CAkey "$lab/ca.key" \
    -CAcreateserial -out "$lab/server.pem" -days 1 -extfile "$lab/server.ext"
install -o postgres -g postgres -m 600 "$lab/server.key" "$cluster/server.key"
install -o postgres -g postgres -m 600 "$lab/server.pem" "$cluster/server.pem"
install -m 600 "$lab/ca.pem" /etc/veil-db-guard/c3-direct-ca.pem
password=$(openssl rand -hex 32)
printf '%s' "$password" > /etc/veil-db-guard/c3-direct-password

cat >"$cluster/pg_hba.conf" <<'HBA'
local all postgres trust
hostnossl all all 127.0.0.1/32 reject
hostssl veil_c3_lab veil_c3_probe 127.0.0.1/32 scram-sha-256
HBA
cat >>"$cluster/postgresql.conf" <<CONF
listen_addresses = '127.0.0.1'
port = 5432
unix_socket_directories = '$lab/pg'
ssl = on
ssl_cert_file = 'server.pem'
ssl_key_file = 'server.key'
CONF
if ! runuser -u postgres -- pg_ctl -D "$cluster" -l "$lab/pg/postgres.log" -w -t 15 start; then
    cat "$lab/pg/postgres.log" >&2
    exit 1
fi

runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -h "$lab/pg" -p 5432 -U postgres -d postgres <<SQL
CREATE ROLE veil_c3_probe LOGIN PASSWORD '$password';
CREATE DATABASE veil_c3_lab;
SQL
unset password
runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -h "$lab/pg" -p 5432 -U postgres -d veil_c3_lab <<'SQL'
CREATE SCHEMA veil_c3;
CREATE TABLE veil_c3.probe_identity (marker text NOT NULL);
INSERT INTO veil_c3.probe_identity VALUES (repeat('a', 64));
GRANT USAGE ON SCHEMA veil_c3 TO veil_c3_probe;
GRANT SELECT ON TABLE veil_c3.probe_identity TO veil_c3_probe;
SQL

VDG_C3_DIRECT_TLS_LAB=isolated-postgres "$test_binary" --ignored --nocapture \
    adapters::source::c3_direct::linux::tests::
