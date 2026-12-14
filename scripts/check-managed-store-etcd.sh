#!/bin/sh
set -eu

# Runs the repository tests of the managed resource store against a private etcd that this script starts and
# removes. No live endpoint is accepted: the tests write and compact.
repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_root"

image="${NAUTHILUS_TEST_ETCD_IMAGE:-gcr.io/etcd-development/etcd:v3.7.4}"
name="nauthilus-managed-store-etcd-$$"

cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker run -d --name "$name" --tmpfs /etcd-data -p 127.0.0.1::2379 "$image" \
  etcd --data-dir /etcd-data --listen-client-urls http://0.0.0.0:2379 \
  --advertise-client-urls http://127.0.0.1:2379 >/dev/null

endpoint="$(docker port "$name" 2379/tcp | head -n 1)"

attempt=0
until docker exec "$name" etcdctl endpoint health >/dev/null 2>&1; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 60 ]; then
    echo "etcd did not become healthy" >&2
    docker logs "$name" >&2 || true
    exit 1
  fi
  sleep 1
done

export GOEXPERIMENT=runtimesecret
NAUTHILUS_TEST_ETCD_ENDPOINTS="$endpoint" \
  go test -mod=vendor -tags=managed_store_etcd ./server/managedstore/... -count=1 -timeout=5m
