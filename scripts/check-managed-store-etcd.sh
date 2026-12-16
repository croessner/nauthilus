#!/bin/sh
set -eu

# Runs the repository tests of the managed resource store against two private etcd servers that this script starts
# and removes: a plain one, and a secured one with TLS from a throwaway CA and password authentication whose tokens
# expire after a few seconds. No live endpoint is accepted: the tests write, compact, and add users and roles.
repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_root"

image="${NAUTHILUS_TEST_ETCD_IMAGE:-gcr.io/etcd-development/etcd:v3.7.4}"
plain=""
secured=""

# The lifetime of an authentication token on the secured etcd. The tests read it from the environment and wait
# longer than this.
token_ttl_seconds=2

# The CA key and the root password stay in the work directory; only the server directory reaches the container.
pki="$(mktemp -d "${TMPDIR:-/tmp}/nauthilus-etcd-pki.XXXXXX")"
server_pki="$pki/server"

# cleanup removes the containers this run created, by their ids, and the work directory.
cleanup() {
  for container in "$plain" "$secured"; do
    [ -n "$container" ] && docker rm -f "$container" >/dev/null 2>&1 || true
  done
  rm -rf "$pki"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# write_pki creates a CA and a server certificate for 127.0.0.1 and localhost. The server key is readable by the
# etcd container, which reads it through a bind mount; the work directory itself stays private to this user.
write_pki() {
  mkdir "$server_pki"
  printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n' >"$pki/server.ext"

  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj "/CN=nauthilus managed store test CA" -keyout "$pki/ca.key" -out "$server_pki/ca.pem" 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -subj "/CN=etcd" -keyout "$server_pki/server.key" -out "$pki/server.csr" 2>/dev/null
  openssl x509 -req -in "$pki/server.csr" -CA "$server_pki/ca.pem" -CAkey "$pki/ca.key" -CAcreateserial -CAserial "$pki/ca.srl" -days 1 \
    -extfile "$pki/server.ext" -out "$server_pki/server.pem" 2>/dev/null

  chmod 0644 "$server_pki/server.key"
  openssl rand -hex 24 >"$pki/root-password"
  chmod 0600 "$pki/root-password"
}

# start_etcd runs one etcd member in a container that publishes its client port on a random local port and
# prints the container id. Arguments before -- are docker options, the rest are etcd flags.
start_etcd() {
  docker_options=""
  while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do
    docker_options="$docker_options $1"
    shift
  done
  shift

  # shellcheck disable=SC2086 # the docker options are words on purpose
  docker run -d --tmpfs /etcd-data $docker_options -p 127.0.0.1::2379 "$image" etcd --data-dir /etcd-data "$@"
}

# etcdctl_in runs etcdctl inside a container, passing standard input through.
etcdctl_in() {
  name="$1"
  shift

  docker exec -i "$name" etcdctl "$@"
}

# wait_healthy waits until a member answers its health check.
wait_healthy() {
  name="$1"
  shift

  attempt=0
  until etcdctl_in "$name" "$@" endpoint health >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 60 ]; then
      echo "etcd $name did not become healthy" >&2
      docker logs "$name" >&2 || true
      exit 1
    fi
    sleep 1
  done
}

write_pki

plain="$(start_etcd -- --listen-client-urls http://0.0.0.0:2379 --advertise-client-urls http://127.0.0.1:2379)"
secured="$(start_etcd -v "$server_pki:/pki:ro" -- --listen-client-urls https://0.0.0.0:2379 \
  --advertise-client-urls https://127.0.0.1:2379 --cert-file /pki/server.pem --key-file /pki/server.key \
  --auth-token simple --auth-token-ttl "$token_ttl_seconds")"

secured_flags="--endpoints https://127.0.0.1:2379 --cacert /pki/ca.pem"

wait_healthy "$plain"
# shellcheck disable=SC2086 # the flags are words on purpose
wait_healthy "$secured" $secured_flags

# The root password reaches etcdctl on standard input, never as an argument.
# shellcheck disable=SC2086
etcdctl_in "$secured" $secured_flags user add root --interactive=false <"$pki/root-password" >/dev/null
# shellcheck disable=SC2086
etcdctl_in "$secured" $secured_flags user grant-role root root >/dev/null
# shellcheck disable=SC2086
etcdctl_in "$secured" $secured_flags auth enable >/dev/null

export GOEXPERIMENT=runtimesecret
NAUTHILUS_TEST_ETCD_ENDPOINTS="$(docker port "$plain" 2379/tcp | head -n 1)" \
NAUTHILUS_TEST_ETCD_SECURED_ENDPOINTS="$(docker port "$secured" 2379/tcp | head -n 1)" \
NAUTHILUS_TEST_ETCD_SECURED_CA_FILE="$server_pki/ca.pem" \
NAUTHILUS_TEST_ETCD_SECURED_ROOT_PASSWORD_FILE="$pki/root-password" \
NAUTHILUS_TEST_ETCD_SECURED_TOKEN_TTL="${token_ttl_seconds}s" \
  go test -mod=vendor -tags=managed_store_etcd ./server/managedstore/... -count=1 -timeout=5m "$@"
