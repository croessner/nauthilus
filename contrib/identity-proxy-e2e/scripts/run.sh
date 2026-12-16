#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_DIR="$(cd "${ROOT_DIR}/../.." && pwd)"
COMPOSE=(docker compose --project-directory "${ROOT_DIR}" -f "${ROOT_DIR}/docker-compose.yml")
# Synthetic client secrets of the run, one new owner-only file each; the directory goes when the script ends.
SECRET_DIR="$(mktemp -d "${TMPDIR:-/tmp}/identity-proxy-e2e-secrets.XXXXXX")"
trap 'rm -rf -- "${SECRET_DIR:?}"' EXIT
PGO_DIR="${ROOT_DIR}/.work/pgo"
PLUGIN_RELOAD_DIR="${ROOT_DIR}/.work/plugin-reload"
PLUGIN_RELOAD_URL="http://127.0.0.1:38083"
# Synthetic scoped Basic credentials of the plugin reload instance (config/plugin-reload.yml): the reader holds
# nauthilus:config_read, the operator nauthilus:config_write.
CONFIG_READER_USER="config-reader"
CONFIG_READER_PASSWORD="configReaderBasic2026!"
CONFIG_OPERATOR_USER="config-operator"
CONFIG_OPERATOR_PASSWORD="configOperatorBasic2026!"
CONFIG_EVIDENCE="${ROOT_DIR}/.work/config-control.json"
# Restart-bound classes a changed Redis prefix and a changed plugin artifact path belong to.
CONFIG_RESTART_CLASSES=("Redis, account cache, and timeouts" "native plugin startup")
# The secrets of the plugin reload instance: the files the run writes beside its document, where the container
# mounts them, and their synthetic values. config/plugin-reload.yml references every one with ${file:...}.
PLUGIN_RELOAD_SECRET_DIR="${PLUGIN_RELOAD_DIR}/secrets"
PLUGIN_RELOAD_SECRET_MOUNT="/etc/nauthilus/plugin-reload/secrets"
PLUGIN_RELOAD_SECRETS=(
  "redis-encryption-secret=pluginReloadRedisSecret2026!"
  "redis-password-nonce=pluginReloadRedisNonce2026!"
  "basic-password=pluginReloadBasic2026!"
  "config-reader=${CONFIG_READER_PASSWORD}"
  "config-operator=${CONFIG_OPERATOR_PASSWORD}"
)
# The Vault secret provider check: the AppRole the OpenBao dev server (docker-compose.yml) gives the plugin reload
# instance, and the KV v2 secret with the metrics password of that instance. All values are synthetic. The include
# beside the document gives the instance the provider; config/plugin-reload.yml names it.
VAULT_ROLE_ID="plugin-reload-role"
VAULT_SECRET_ID="pluginReloadVaultSecretId2026"
VAULT_WRONG_SECRET_ID="pluginReloadWrongSecretId2026"
VAULT_SECRET_PATH="secret/data/nauthilus/plugin-reload"
VAULT_METRICS_USER="metrics"
VAULT_METRICS_PASSWORD="pluginReloadMetricsFromVault2026!"
PLUGIN_RELOAD_VAULT_INCLUDE="${PLUGIN_RELOAD_DIR}/vault.yml"
# A rotated reader password, and the restart-bound class the backchannel Basic credentials belong to.
CONFIG_READER_ROTATED_PASSWORD="configReaderRotated2026!"
SECRET_ROTATION_RESTART_CLASS="HTTP, backchannel, and IdP route graph"
# Seconds the PGO workload runs before the profiles start (token, connections, account provisioning) and after they
# end, so every sampled second carries request traffic.
PGO_LOAD_WARMUP_SECONDS=3
PGO_LOAD_TAIL_SECONDS=5
PGO_PIDS=()
# Second-factor outcomes the browser smoke must leave in nauthilus.auth_events as method|result|reason|flow_effect.
CLICKHOUSE_EXPECTED_EVENTS=(
  "totp|success|verified|step_up_completed"
  "totp|success|verified|primary_failure_kept"
  "totp|invalid|invalid_code|none"
  "totp|rate_limited|attempt_limit|none"
  "recovery_codes|success|verified|step_up_completed"
  "recovery_codes|success|verified|primary_failure_kept"
  "recovery_codes|invalid|invalid_code|none"
  "webauthn|success|verified|step_up_completed"
  "webauthn|invalid|assertion_rejected|none"
  # OIDC authorization-code completion: code issued after a login on the flow, code redeemed at the token endpoint.
  "|success|authenticated_in_flow|code_issued"
  "|success|tokens_issued|tokens_issued"
)
# Synthetic credentials of the support history check (config/edge-a.yml); never real accounts.
HISTORY_READER_PASSWORD="e2e-history-reader"
HISTORY_CLIENT_ID="split-e2e-support"
HISTORY_CLIENT_SECRET="split-e2e-support-secret"
# Synthetic credentials of the managed store check (config/edge-a.yml); never real accounts.
CONFIG_CLIENT_ID="split-e2e-config"
CONFIG_CLIENT_SECRET="split-e2e-config-secret"
# Metrics of the two edges: edge-a serves them on its internal listener only, edge-b on its single listener.
EDGE_METRICS_URLS=("http://127.0.0.1:38084/metrics" "https://127.0.0.1:38082/metrics")
# A record that no instance accepts, written past the management API, and where the status reports it.
MANAGED_STORE_BROKEN_LOCATION="tenants/default/oidc/clients/e2e-broken"
MANAGED_STORE_EVIDENCE="${ROOT_DIR}/.work/managed-store.json"
# The client API of both edges, the redirect URI the bounds of the stack admit, and the answers of a run.
EDGE_API_URLS=("https://127.0.0.1:38080" "https://127.0.0.1:38082")
MANAGED_CLIENTS_PATH="/api/v1/identity/oidc/clients"
MANAGED_CLIENT_REDIRECT_URI="https://split.example.test:39094/callback"
MANAGED_CLIENTS_EVIDENCE="${ROOT_DIR}/.work/managed-clients.json"
# The managed service provider check uses the ACS of the synthetic SP; the entity ID of the file must stay its own.
MANAGED_SP_ACS_URL="https://localhost:39095/saml/acs"
MANAGED_SP_FILE_ENTITY_ID="https://localhost:39095/saml/metadata"
# The relay domains of both edges reference this list (config/edge-a.yml, config/edge-b.yml).
MANAGED_LIST_REFERENCED="e2e_hosted_domains"
MANAGED_LIST_REFERENCE_PATH="auth.controls.relay_domains.static"

usage() {
  cat <<'USAGE'
Usage: contrib/identity-proxy-e2e/scripts/run.sh <command>

Commands:
  prepare        Generate local certificates and signing keys under .work/.
  profile-check  Assert split-profile invariants with the Go harness.
  build-image    Build the current workspace image used by the E2E stack.
  up             Prepare material, build the image unless skipped, and start the stack.
  rpc            Run gRPC and generated OpenAPI management checks against the running stack.
  redis-check    Prove authority and edge Redis are isolated at the Compose network layer.
  managed-clients Run one managed OIDC client through the owner Python client: create, replace, rotate, delete.
                 It also reads the authority log for the managed client login of the browser part.
  managed-service-providers Run one managed SAML service provider through the owner Python client: create, replace,
                 rollback, an unchanged import, and delete; both edges take its AuthnRequest only while it exists.
  managed-lists  Run one managed list through the owner Python client: create, add, remove, roll back, export,
                 import and delete. The configuration status of both edges names the list their relay domains
                 reference until it exists.
  managed-store  Prove the managed resource store on both edges: isolation of its etcd, an invalid record, an etcd
                 outage with a managed client that keeps working, and the start gate. It restarts edge-b and
                 pauses etcd, so it runs after the browser.
  managed-transfer Carry the managed clients through a loss of the store with the owner Python client: export,
                 empty the etcd of the edges, import, and a pruning import. It removes every record of the
                 store, so it runs after every other check of managed clients.
  browser        Run the Playwright browser smoke against the running stack.
  plugin-reload  Prove that SIGHUP applies native plugin config and refuses artifact changes.
  secret-references
                 Prove file secret references in strict mode on the plugin reload instance: status by origin,
                 refused unresolvable and inline secrets, and a rotation that needs a restart (run plugin-reload
                 first; it restarts the instance).
  vault-references
                 Prove Vault references on the plugin reload instance against an OpenBao dev server with AppRole:
                 a metrics password resolved at the start, the token revoked after the load, a refused bootstrap
                 reference and a refused login (run secret-references first; it restarts the instance).
  config-control Prove configuration status, validation, and reload through the management API and the owner
                 Python client on the plugin reload instance (run plugin-reload first).
  clickhouse-events  Prove that browser MFA flows produced the expected auth_events rows in ClickHouse.
  clickhouse-history Prove browser OIDC completion events reach the history API and the owner Python client.
  diagnostics    Prove the operational diagnostics: the runtime view of edge-a and the cluster-wide Prometheus view of
                 the authority and both edges arrive through the support API.
  smoke          Reset the stack, then run profile-check, gRPC, Redis, browser, and post-browser checks
                 (with NAUTHILUS_E2E_PGO=1 followed by the PGO authentication workload).
  down           Stop and remove the E2E stack.

Environment:
  NAUTHILUS_E2E_SKIP_BUILD=1   Reuse NAUTHILUS_E2E_IMAGE instead of building.
  NAUTHILUS_E2E_IMAGE=...      Image used by docker-compose.
  NAUTHILUS_E2E_ETCD_IMAGE=... etcd image of the managed resource store.
  NAUTHILUS_E2E_FORCE=1        Regenerate key material in prepare.
  NAUTHILUS_E2E_SAML_URL=...   Override the SAML SP login URL; set empty to skip SAML.
  NAUTHILUS_E2E_PGO=1          After the checks pass, run an authentication workload and merge its CPU profiles.
  NAUTHILUS_E2E_PGO_SECONDS=N  CPU profile duration per Nauthilus instance (default: 30).
  NAUTHILUS_E2E_PGO_MIN_SAMPLES=N  Minimum CPU samples a candidate must carry (default: 1000).
USAGE
}

# Report whether this run requests CPU profile capture.
pgo_enabled() {
  [[ "${NAUTHILUS_E2E_PGO:-0}" == "1" ]]
}

# Validate capture settings and discard candidates from earlier runs.
prepare_pgo_capture() {
  if ! pgo_enabled; then
    return
  fi

  if ! [[ "${NAUTHILUS_E2E_PGO_SECONDS:-30}" =~ ^[1-9][0-9]*$ ]]; then
    echo "NAUTHILUS_E2E_PGO_SECONDS must be a positive integer." >&2
    return 2
  fi

  if ! [[ "${NAUTHILUS_E2E_PGO_MIN_SAMPLES:-1000}" =~ ^[1-9][0-9]*$ ]]; then
    echo "NAUTHILUS_E2E_PGO_MIN_SAMPLES must be a positive integer." >&2
    return 2
  fi

  export NAUTHILUS_E2E_ENABLE_PPROF=true
  mkdir -p "${PGO_DIR}"
  rm -f \
    "${PGO_DIR}/authority.pprof" \
    "${PGO_DIR}/edge-a.pprof" \
    "${PGO_DIR}/edge-b.pprof" \
    "${PGO_DIR}/candidate.pgo" \
    "${PGO_DIR}/candidate.pgo.tmp"
}

# Start one bounded profile request and retain its process for cleanup.
capture_pgo_profile() {
  local name="$1"
  local url="$2"
  local seconds="${NAUTHILUS_E2E_PGO_SECONDS:-30}"
  local max_time=$((seconds + 15))
  shift 2

  curl "$@" -fsS --max-time "${max_time}" \
    "${url}/debug/pprof/profile?seconds=${seconds}" \
    -o "${PGO_DIR}/${name}.pprof" &
  PGO_PIDS+=("$!")
}

# Collect CPU profiles of all three instances concurrently.
start_pgo_capture() {
  echo "Capturing ${NAUTHILUS_E2E_PGO_SECONDS:-30}s PGO CPU profiles from authority, edge-a, and edge-b."
  capture_pgo_profile authority http://127.0.0.1:38081
  capture_pgo_profile edge-a https://127.0.0.1:38080 -k
  capture_pgo_profile edge-b https://127.0.0.1:38082 -k
}

# Stop and reap every outstanding profile request.
cancel_pgo_capture() {
  local pid

  for pid in ${PGO_PIDS[@]+"${PGO_PIDS[@]}"}; do
    kill "${pid}" >/dev/null 2>&1 || true
  done

  for pid in ${PGO_PIDS[@]+"${PGO_PIDS[@]}"}; do
    wait "${pid}" >/dev/null 2>&1 || true
  done

  PGO_PIDS=()
}

# Publish a candidate only after capture, merge, and profile validation succeed.
finish_pgo_capture() {
  if ! pgo_enabled; then
    return
  fi

  local status=0
  local pid

  for pid in ${PGO_PIDS[@]+"${PGO_PIDS[@]}"}; do
    wait "${pid}" || status=$?
  done
  PGO_PIDS=()

  if [[ "${status}" -ne 0 ]]; then
    echo "Failed to collect one or more PGO CPU profiles." >&2
    return "${status}"
  fi

  (
    cd "${REPO_DIR}" || exit $?
    go tool pprof -proto \
      "${PGO_DIR}/authority.pprof" \
      "${PGO_DIR}/edge-a.pprof" \
      "${PGO_DIR}/edge-b.pprof" \
      > "${PGO_DIR}/candidate.pgo.tmp" || exit $?
    go tool pprof -top "${PGO_DIR}/candidate.pgo.tmp" >/dev/null || exit $?
    require_pgo_samples "${PGO_DIR}/candidate.pgo.tmp" || exit $?
    mv "${PGO_DIR}/candidate.pgo.tmp" "${PGO_DIR}/candidate.pgo" || exit $?
  ) || return $?

  echo "PGO candidate written to ${PGO_DIR}/candidate.pgo"
  echo "The PGO refresh workflow promotes release candidates to server/default.pgo."
}

# Refuse a candidate whose CPU samples cannot describe a hot path: a profile of idle instances only adds noise to the
# compiler's decisions.
require_pgo_samples() {
  local profile="$1"
  local minimum="${NAUTHILUS_E2E_PGO_MIN_SAMPLES:-1000}"
  local samples

  samples="$(go tool pprof -sample_index=samples -top -nodecount=1 "${profile}" |
    sed -n 's/.*Total samples = \([0-9][0-9]*\).*/\1/p')"

  if [[ -z "${samples}" || "${samples}" -lt "${minimum}" ]]; then
    echo "PGO candidate carries ${samples:-no} CPU samples; at least ${minimum} are required." >&2
    return 1
  fi

  echo "PGO candidate carries ${samples} CPU samples."
}

# Run the authentication workload of the PGO capture. The load client is built first, the profiles start after a
# short warm-up, and the workload outlasts them, so the candidate samples request handling instead of idle time.
pgo_workload() {
  if ! pgo_enabled; then
    return
  fi

  local seconds="${NAUTHILUS_E2E_PGO_SECONDS:-30}"
  local load_client="${PGO_DIR}/pgo-load"
  local load_pid
  local status=0

  (
    cd "${REPO_DIR}" &&
      GOEXPERIMENT=runtimesecret GOCACHE="${GOCACHE:-/tmp/nauthilus-go-cache}" \
        go build -mod=vendor -o "${load_client}" ./contrib/identity-proxy-e2e/cmd/smoke
  ) || return $?

  (
    cd "${REPO_DIR}" &&
      exec "${load_client}" --mode pgo-load \
        --load-duration "$((seconds + PGO_LOAD_WARMUP_SECONDS + PGO_LOAD_TAIL_SECONDS))s" \
        --edge-client-id "${HISTORY_CLIENT_ID}" \
        --edge-client-secret-file "$(client_secret_file pgo "${HISTORY_CLIENT_SECRET}")"
  ) &
  load_pid=$!

  sleep "${PGO_LOAD_WARMUP_SECONDS}"
  start_pgo_capture
  wait "${load_pid}" || status=$?

  if [[ "${status}" -ne 0 ]]; then
    echo "The PGO authentication workload failed." >&2
    cancel_pgo_capture

    return "${status}"
  fi

  finish_pgo_capture
}

prepare() {
  "${ROOT_DIR}/scripts/prepare-materials.sh"
}

profile_check() {
  (
    cd "${REPO_DIR}"
    GOEXPERIMENT=runtimesecret GOCACHE="${GOCACHE:-/tmp/nauthilus-go-cache}" go test ./contrib/identity-proxy-e2e
  )
}

build_image() {
  if [[ "${NAUTHILUS_E2E_SKIP_BUILD:-}" == "1" ]]; then
    echo "Skipping image build; using ${NAUTHILUS_E2E_IMAGE:-nauthilus:identity-proxy-e2e}."
    return
  fi

  docker build -t "${NAUTHILUS_E2E_IMAGE:-nauthilus:identity-proxy-e2e}" "${REPO_DIR}"
}

wait_for_http() {
  local url="$1"
  local label="$2"

  for _ in $(seq 1 60); do
    if curl -kfsS "${url}" >/dev/null 2>&1; then
      echo "${label} is ready at ${url}."
      return
    fi

    sleep 1
  done

  echo "${label} did not become ready at ${url}." >&2
  return 1
}

# Print every host port the run binds: the ports published by the Compose file, including the internal listener
# 38084 of edge-a, and the browser callback port.
e2e_host_ports() {
  "${COMPOSE[@]}" config | awk '$1 == "published:" { gsub(/"/, "", $2); print $2 }'
  echo "${NAUTHILUS_E2E_CALLBACK_PORT:-39094}"
}

# Report whether something already accepts connections on one loopback port.
host_port_in_use() {
  (exec 3<>"/dev/tcp/127.0.0.1/$1") >/dev/null 2>&1
}

# Fail fast when a host port of the stack is taken by anything but this stack, naming the owning container.
check_host_ports() {
  local own owners port busy=0

  own="$("${COMPOSE[@]}" ps -q 2>/dev/null | sort)"

  for port in $(e2e_host_ports | sort -un); do
    if ! host_port_in_use "${port}"; then
      continue
    fi

    owners="$(docker ps -q --filter "publish=${port}" | sort)"
    if [[ -n "${owners}" && -z "$(comm -23 <(echo "${owners}") <(echo "${own}"))" ]]; then
      continue
    fi

    echo "Host port ${port} is already in use${owners:+ by container(s) $(docker ps --filter "publish=${port}" --format '{{.Names}}' | paste -sd, -)}." >&2
    busy=1
  done

  if [[ "${busy}" -ne 0 ]]; then
    echo "Stop the listed services before running the identity-proxy E2E stack." >&2
    return 1
  fi
}

up() {
  prepare
  check_host_ports
  build_image
  "${COMPOSE[@]}" up -d authority edge-a edge-b
  wait_for_http "https://127.0.0.1:38080/ping" "edge-a"
  wait_for_http "http://127.0.0.1:38084/ping" "edge-a internal listener"
  wait_for_http "https://127.0.0.1:38082/ping" "edge-b"
  wait_for_http "http://127.0.0.1:38081/ping" "authority"
  "${COMPOSE[@]}" up -d prometheus
  wait_for_http "http://127.0.0.1:39090/-/ready" "prometheus"
  "${COMPOSE[@]}" up -d saml-sp
  wait_for_http "https://127.0.0.1:39095/" "saml-sp"
}

rpc_pre_browser() {
  (
    cd "${REPO_DIR}"
    GOEXPERIMENT=runtimesecret GOCACHE="${GOCACHE:-/tmp/nauthilus-go-cache}" go run ./contrib/identity-proxy-e2e/cmd/smoke --mode pre-browser
  )
}

rpc_post_browser() {
  (
    cd "${REPO_DIR}"
    GOEXPERIMENT=runtimesecret GOCACHE="${GOCACHE:-/tmp/nauthilus-go-cache}" go run ./contrib/identity-proxy-e2e/cmd/smoke --mode post-browser
  )
}

redis_check() {
  if "${COMPOSE[@]}" exec -T authority-redis redis-cli -h edge-redis -p 6379 ping >/dev/null 2>&1; then
    echo "authority Redis can reach edge Redis; expected isolation." >&2
    return 1
  fi

  echo "ok redis-network-separation-authority"

  if "${COMPOSE[@]}" exec -T edge-redis redis-cli -h authority-redis -p 6379 ping >/dev/null 2>&1; then
    echo "edge Redis can reach authority Redis; expected isolation." >&2
    return 1
  fi

  echo "ok redis-network-separation-edge"
}

browser() {
  node "${ROOT_DIR}/scripts/browser-e2e.js"
}

# Write the plugin reload config from its fixture, applying optional sed expressions.
write_plugin_reload_config() {
  mkdir -p "${PLUGIN_RELOAD_DIR}"

  if [[ ! -d "${PLUGIN_RELOAD_SECRET_DIR}" ]]; then
    write_plugin_reload_secrets
  fi

  sed -e '' "$@" "${ROOT_DIR}/config/plugin-reload.yml" >"${PLUGIN_RELOAD_DIR}/nauthilus.yml.tmp"
  mv "${PLUGIN_RELOAD_DIR}/nauthilus.yml.tmp" "${PLUGIN_RELOAD_DIR}/nauthilus.yml"
}

# Write the document config_control applies through the API, which the later checks of the instance start from and
# return to, applying optional further sed expressions.
write_plugin_reload_applied_config() {
  write_plugin_reload_config -e 's/flush_interval: 0s/flush_interval: 3s/' "$@"
}

# Write every secret file of the plugin reload instance with its synthetic value. Each ends with a newline, which
# the file provider removes. The stack mounts them read-only into a container that runs as another user.
write_plugin_reload_secrets() {
  local entry

  mkdir -p "${PLUGIN_RELOAD_SECRET_DIR}"

  for entry in "${PLUGIN_RELOAD_SECRETS[@]}"; do
    write_plugin_reload_secret "${entry%%=*}" "${entry#*=}"
  done
}

# Replace one secret file of the plugin reload instance in one step, as a secret agent does.
write_plugin_reload_secret() {
  printf '%s\n' "$2" >"${PLUGIN_RELOAD_SECRET_DIR}/$1.tmp"
  chmod 0644 "${PLUGIN_RELOAD_SECRET_DIR}/$1.tmp"
  mv "${PLUGIN_RELOAD_SECRET_DIR}/$1.tmp" "${PLUGIN_RELOAD_SECRET_DIR}/$1"
}

# Print one clickhouse reload outcome counter, or 0 before the first observation.
plugin_reload_metric() {
  local result="$1"

  curl -fsS "${PLUGIN_RELOAD_URL}/metrics" |
    awk -v series="plugin_reconfigure_total{module=\"clickhouse\",result=\"${result}\"}" \
      '$1 == series { value = $2 } END { print (value == "" ? 0 : value) }'
}

# Wait until one clickhouse reload outcome counter reaches the expected value.
wait_for_plugin_reload_metric() {
  local result="$1"
  local want="$2"

  for _ in $(seq 1 30); do
    if [[ "$(plugin_reload_metric "${result}")" == "${want}" ]]; then
      return
    fi

    sleep 1
  done

  echo "plugin_reconfigure_total{result=${result}} did not reach ${want}." >&2
  return 1
}

# Print the start time of the plugin reload container to detect restarts.
plugin_reload_started_at() {
  docker inspect -f '{{.State.StartedAt}}' "$("${COMPOSE[@]}" ps -q plugin-reload)"
}

# Apply a config-only change and an artifact change through SIGHUP on one running instance.
plugin_reload() {
  local started logs

  write_plugin_reload_secrets
  write_plugin_reload_config
  "${COMPOSE[@]}" up -d plugin-reload-redis plugin-reload
  wait_for_http "${PLUGIN_RELOAD_URL}/ping" "plugin-reload"
  started="$(plugin_reload_started_at)"

  write_plugin_reload_config -e 's/flush_interval: 0s/flush_interval: 2s/'
  "${COMPOSE[@]}" kill -s HUP plugin-reload
  wait_for_plugin_reload_metric reloaded 1

  # The log is read completely first: grep -q would close the pipe early and fail the pipeline under pipefail.
  logs="$("${COMPOSE[@]}" logs plugin-reload)"

  if ! grep "clickhouse flush worker updated" <<<"${logs}" | grep "running" >/dev/null; then
    echo "The clickhouse flush worker did not start after the config reload." >&2
    return 1
  fi

  echo "ok plugin-config-reload-applied"

  write_plugin_reload_config -e 's/flush_interval: 0s/flush_interval: 2s/' -e 's#plugins/clickhouse.so#plugins/geoip.so#'
  "${COMPOSE[@]}" kill -s HUP plugin-reload
  wait_for_plugin_reload_metric restart_required 1

  if [[ "$(plugin_reload_metric reloaded)" != "1" ]]; then
    echo "The artifact change was applied by a reload." >&2
    return 1
  fi

  echo "ok plugin-artifact-change-restart-required"

  if [[ "$(plugin_reload_started_at)" != "${started}" ]]; then
    echo "The plugin reload instance restarted during the reload checks." >&2
    return 1
  fi

  echo "ok plugin-reload-without-restart"
}

# Run the owner Python client with the synthetic credentials of the caller only. Credentials and settings the
# operator's shell exports for a real instance must never reach the E2E stack, and must not decide its result.
# Every NAUTHILUS_ setting of the environment is dropped, so that no credential, endpoint or token cache of a
# real instance reaches the disposable stack. A call therefore names all it needs as options; a NAUTHILUS_
# assignment in front of the call would be dropped as well.
admin_client() {
  local unset=() name

  while IFS= read -r name; do
    unset+=(-u "${name}")
  done < <(compgen -e | grep '^NAUTHILUS_' || true)

  env ${unset[@]+"${unset[@]}"} python3 "${REPO_DIR}/contrib/client/nauthilus-admin.py" "$@"
}

# Print a curl configuration with Basic credentials. curl reads it with -K - from stdin, so that the secret
# stays out of its arguments, which other users of the host can read.
basic_auth_config() {
  printf 'user = "%s:%s"\n' "$1" "$2"
}

# Write a synthetic client secret to a new file only its owner reads and print the path, so that the Python
# client reads it with --client-secret-file instead of finding it in its arguments.
client_secret_file() {
  local path

  path="$(mktemp "${SECRET_DIR}/$1.XXXXXX")" || return 1
  printf '%s' "$2" >"${path}" || return 1
  printf '%s' "${path}"
}

# Print every plugin reload counter of the plugin reload instance, to compare two points in time.
plugin_reload_counters() {
  curl -fsS "${PLUGIN_RELOAD_URL}/metrics" | awk '/^plugin_reconfigure_total/'
}

# Run one config command of the owner Python client against the plugin reload instance as the reader or the
# operator. The answer goes to the evidence file, the notes beside it; the exit code is the documented outcome
# code of the client.
config_client() {
  local role="$1" command="$2" user="${CONFIG_OPERATOR_USER}" password="${CONFIG_OPERATOR_PASSWORD}"

  if [[ "${role}" == "reader" ]]; then
    user="${CONFIG_READER_USER}"
    password="${CONFIG_READER_PASSWORD}"
  fi

  admin_client --url "${PLUGIN_RELOAD_URL}" --basic-user "${user}" \
    --basic-password-file "$(client_secret_file basic "${password}")" --token-cache off --output json config "${command}" \
    >"${CONFIG_EVIDENCE}" 2>"${CONFIG_EVIDENCE}.stderr"
}

# Read the configuration status as the reader or the operator; a refused or failed read shows why.
config_status() {
  if ! config_client "$1" status; then
    echo "config status as the $1 failed:" >&2
    show_config_evidence
    return 1
  fi
}

# Fail unless the plugin reload counters still read as given: a validation is no reload.
expect_no_plugin_reload_counted() {
  if [[ "$(plugin_reload_counters)" != "$1" ]]; then
    echo "A validation was counted as a plugin reload." >&2
    return 1
  fi
}

# Print every synthetic secret of the plugin reload instance, one per line, for masking.
plugin_reload_known_secrets() {
  local entry

  for entry in "${PLUGIN_RELOAD_SECRETS[@]}"; do
    printf '%s\n' "${entry#*=}"
  done

  printf '%s\n' "${CONFIG_READER_ROTATED_PASSWORD}" "${VAULT_SECRET_ID}" "${VAULT_WRONG_SECRET_ID}" \
    "${VAULT_METRICS_PASSWORD}"
}

# Print the last config answer and the notes of the client for a failed expectation, with every known secret
# masked; the secrets reach python through stdin, not its arguments.
show_config_evidence() {
  plugin_reload_known_secrets | python3 -c '
import sys

secrets = [line for line in sys.stdin.read().split("\n") if line]
for path in sys.argv[1:]:
    try:
        text = open(path).read()
    except OSError:
        continue
    for value in secrets:
        text = text.replace(value, "[withheld]")
    sys.stderr.write(text)
' "${CONFIG_EVIDENCE}" "${CONFIG_EVIDENCE}.stderr"
}

# Print one field of the last config answer by its dotted path; a list prints its length, a missing field nothing.
config_field() {
  python3 -c '
import json, sys

value = json.load(open(sys.argv[1]))
for key in sys.argv[2].split("."):
    value = value.get(key) if isinstance(value, dict) else None
print("" if value is None else len(value) if isinstance(value, list) else value)
' "${CONFIG_EVIDENCE}" "$1"
}

# Fail unless one config command of the operator ends with the expected client exit code and reported outcome.
expect_config_outcome() {
  local command="$1" want_code="$2" want_outcome="$3" code=0

  config_client operator "${command}" || code=$?

  if [[ "${code}" != "${want_code}" || "$(config_field outcome)" != "${want_outcome}" ]]; then
    echo "config ${command}: exit code ${code}, want ${want_code} with outcome ${want_outcome}:" >&2
    show_config_evidence
    return 1
  fi
}

# Fail unless the instance reports the expected active generation and, when given, last reload outcome.
expect_config_status() {
  local want_generation="$1" want_last="${2:-}"

  config_status reader

  if [[ "$(config_field generation)" != "${want_generation}" ]] ||
    [[ -n "${want_last}" && "$(config_field last_reload.outcome)" != "${want_last}" ]]; then
    echo "config status: want generation ${want_generation} and last reload '${want_last}':" >&2
    show_config_evidence
    return 1
  fi
}

# Fail unless the last config answer names every given restart-bound class.
expect_restart_classes() {
  if ! python3 -c '
import json, sys

classes = json.load(open(sys.argv[1])).get("restart_classes") or []
sys.exit(0 if all(name in classes for name in sys.argv[2:]) else 1)
' "${CONFIG_EVIDENCE}" "$@"; then
    echo "The report does not name every changed restart-bound class ($*):" >&2
    show_config_evidence
    return 1
  fi
}

# Fail unless the errors of the last config answer contain the first text and none of the others. The others are
# values of the document, which a report must never repeat.
expect_config_errors() {
  # The withheld values reach python through stdin, not its arguments; printf is a shell builtin.
  if ! printf '%s\n' "${@:2}" | python3 -c '
import json, sys

errors = " ".join(json.load(open(sys.argv[1])).get("errors") or [])
withheld = [line for line in sys.stdin.read().split("\n") if line]
sys.exit(0 if sys.argv[2] in errors and not any(value in errors for value in withheld) else 1)
' "${CONFIG_EVIDENCE}" "$1"; then
    echo "The report errors must name '$1' and repeat no configured value:" >&2
    show_config_evidence
    return 1
  fi
}

# Fail unless the reader is refused: the client ends with a plain error and prints no answer.
expect_config_reader_refused() {
  local command="$1" code=0

  config_client reader "${command}" || code=$?

  if [[ "${code}" != "1" || -s "${CONFIG_EVIDENCE}" ]] || ! grep "nauthilus:config_write" "${CONFIG_EVIDENCE}.stderr" >/dev/null; then
    echo "config ${command} with the read scope: exit code ${code}, want 1 and a missing-scope error:" >&2
    show_config_evidence
    return 1
  fi
}

# Fail unless the status of the last reload carries its reasons for the operator and hides them from the reader.
expect_config_reasons_need_write_scope() {
  config_status operator

  if [[ "$(config_field last_reload.errors)" -lt 1 ]]; then
    echo "The operator does not see the reasons of the last reload:" >&2
    show_config_evidence
    return 1
  fi

  config_status reader

  if [[ -n "$(config_field last_reload.errors)" || "$(config_field last_reload.restart_classes)" -lt 2 ]]; then
    echo "The reader must see the restart classes of the last reload, but not its reasons:" >&2
    show_config_evidence
    return 1
  fi
}

# Prove configuration status, validation, and reload through the management API of the running plugin reload
# instance, driven by the owner Python client. plugin_reload runs first and leaves an artifact change on disk.
config_control() {
  local generation started counters

  started="$(plugin_reload_started_at)"
  counters="$(plugin_reload_counters)"

  write_plugin_reload_applied_config
  config_status reader
  generation="$(config_field generation)"
  expect_config_outcome validate 0 valid
  expect_config_status "${generation}"
  expect_no_plugin_reload_counted "${counters}"
  echo "ok config-validate-publishes-nothing"

  expect_config_reader_refused validate
  expect_config_reader_refused reload
  expect_config_status "${generation}"
  echo "ok config-control-needs-write-scope"

  expect_config_outcome reload 0 applied
  generation=$((generation + 1))
  expect_config_status "${generation}" applied

  if [[ "$(plugin_reload_metric reloaded)" != "2" ]]; then
    echo "The reload through the API did not reconfigure the clickhouse plugin." >&2
    return 1
  fi

  echo "ok config-reload-through-api-applied"

  write_plugin_reload_config -e 's/prefix: "plugin-reload:"/prefix: "plugin-reload-changed:"/' \
    -e 's#plugins/clickhouse.so#plugins/geoip.so#'
  counters="$(plugin_reload_counters)"
  expect_config_outcome validate 6 restart_required
  expect_restart_classes "${CONFIG_RESTART_CLASSES[@]}"
  expect_no_plugin_reload_counted "${counters}"
  expect_config_outcome reload 6 restart_required
  expect_restart_classes "${CONFIG_RESTART_CLASSES[@]}"
  expect_config_status "${generation}" restart_required
  echo "ok config-reload-reports-every-restart-class"

  expect_config_reasons_need_write_scope
  echo "ok config-status-reasons-need-write-scope"

  write_plugin_reload_config -e 's/^runtime:$/runtime: [/'
  expect_config_outcome validate 7 rejected
  expect_config_status "${generation}" restart_required
  echo "ok config-validate-rejects-broken-document"

  write_plugin_reload_applied_config

  if [[ "$(plugin_reload_started_at)" != "${started}" ]]; then
    echo "The plugin reload instance restarted during the configuration control checks." >&2
    return 1
  fi

  echo "ok config-control-without-restart"
}

# Restart the plugin reload instance and wait until it serves again.
restart_plugin_reload() {
  "${COMPOSE[@]}" restart plugin-reload >/dev/null
  wait_for_http "${PLUGIN_RELOAD_URL}/ping" "plugin-reload"
}

# Fail unless the status counts the given numbers of file and Vault references, in strict mode, and names no
# inline secret to the operator.
expect_secret_sources() {
  local files="$1" vault="$2"

  config_status operator

  if [[ "$(config_field secrets.strict)" != "True" || "$(config_field secrets.inline)" != "0" ||
    "$(config_field secrets.env)" != "0" || "$(config_field secrets.file)" != "${files}" ||
    "$(config_field secrets.vault)" != "${vault}" || "$(config_field secrets.inline_paths)" != "0" ]]; then
    echo "The status must count ${files} file and ${vault} Vault secrets in strict mode and no inline one:" >&2
    show_config_evidence
    return 1
  fi
}

# Fail unless the status counts every secret of the plugin reload instance as a file reference.
expect_secret_sources_from_files() {
  expect_secret_sources "${#PLUGIN_RELOAD_SECRETS[@]}" 0
}

# Fail unless one route of the plugin reload instance answers the given Basic credentials with the given HTTP
# status. curl reads the credentials from stdin.
expect_basic_auth_status() {
  local route="$1" user="$2" password="$3" want="$4" code

  code="$(basic_auth_config "${user}" "${password}" |
    curl -sS -o /dev/null -w '%{http_code}' -K - "${PLUGIN_RELOAD_URL}${route}")"

  if [[ "${code}" != "${want}" ]]; then
    echo "${route} answered ${user} with HTTP ${code}, want ${want}." >&2
    return 1
  fi
}

# Fail unless the configuration status answers the reader with the given password with the given HTTP status:
# 200 for the password the instance holds, 401 for any other.
expect_reader_password() {
  expect_basic_auth_status /api/v1/config/status "${CONFIG_READER_USER}" "$1" "$2"
}

# Prove secret references on the plugin reload instance, which reads all its secrets through ${file:...} in strict
# mode: the status counts them by origin, an unresolvable reference and an inline secret fail validation without
# repeating a value, and a rotated restart-bound secret is refused by every reload until the restart applies it.
# config_control runs first. The check starts from freshly written secrets and a restart, and the rotation runs in
# a subshell whose EXIT trap restores the reader password and restarts the instance, also when a check fails.
secret_references() {
  local reader="${PLUGIN_RELOAD_SECRET_MOUNT}/config-reader"

  write_plugin_reload_secrets
  write_plugin_reload_applied_config
  restart_plugin_reload
  expect_secret_sources_from_files
  echo "ok secret-references-counted-by-origin"

  write_plugin_reload_applied_config -e "s#${reader}#${PLUGIN_RELOAD_SECRET_MOUNT}/missing-secret#"
  expect_config_outcome validate 7 rejected
  expect_config_errors "the file does not exist" "missing-secret" "${PLUGIN_RELOAD_SECRET_MOUNT}"
  echo "ok secret-reference-unresolvable-fails-validate"

  write_plugin_reload_applied_config -e "s#\"\${file:${reader}}\"#\"${CONFIG_READER_PASSWORD}\"#"
  expect_config_outcome validate 7 rejected
  expect_config_errors "runtime.secrets.strict" "${CONFIG_READER_PASSWORD}"
  echo "ok secret-strict-mode-refuses-inline"

  write_plugin_reload_applied_config

  # A plain statement, not a condition: errexit stays active inside, and the subshell keeps the status of a failed
  # check through the trap, which the caller's errexit then reports.
  (
    trap restore_reader_password EXIT
    secret_rotation
  )

  expect_reader_password "${CONFIG_READER_PASSWORD}" 200
}

# Rotate the reader password on disk: every validation and reload is refused with the route class until the
# restart, after which only the new password is accepted.
secret_rotation() {
  write_plugin_reload_secret config-reader "${CONFIG_READER_ROTATED_PASSWORD}"
  expect_config_outcome validate 6 restart_required
  expect_restart_classes "${SECRET_ROTATION_RESTART_CLASS}"
  expect_config_outcome reload 6 restart_required
  expect_restart_classes "${SECRET_ROTATION_RESTART_CLASS}"
  expect_reader_password "${CONFIG_READER_PASSWORD}" 200
  expect_reader_password "${CONFIG_READER_ROTATED_PASSWORD}" 401
  echo "ok secret-rotation-refused-until-restart"

  restart_plugin_reload
  expect_reader_password "${CONFIG_READER_ROTATED_PASSWORD}" 200
  expect_reader_password "${CONFIG_READER_PASSWORD}" 401
  expect_secret_sources_from_files
  echo "ok secret-rotation-applies-after-restart"
}

# Write the original reader password back and restart the plugin reload instance so that it holds it again.
restore_reader_password() {
  write_plugin_reload_secret config-reader "${CONFIG_READER_PASSWORD}"
  restart_plugin_reload
}

# Run one bao command in the OpenBao container with the root token of its own environment, so that the token is
# neither defined twice nor part of an argument list. Input such as a secret comes from stdin.
openbao() {
  # shellcheck disable=SC2016 # The container shell expands the variables.
  "${COMPOSE[@]}" exec -T -e BAO_ADDR=http://127.0.0.1:8200 openbao \
    sh -c 'BAO_TOKEN="${BAO_DEV_ROOT_TOKEN_ID}" exec bao "$@"' bao "$@"
}

# Start the OpenBao dev server and give it the AppRole of the plugin reload instance, with fixed role and secret
# IDs, a read policy for its secrets, and the KV v2 secret with the metrics password.
start_openbao() {
  "${COMPOSE[@]}" up -d openbao

  for _ in $(seq 1 30); do
    if openbao status >/dev/null 2>&1; then
      break
    fi

    sleep 1
  done

  if ! openbao status >/dev/null 2>&1; then
    echo "The OpenBao dev server did not become ready." >&2
    return 1
  fi

  if ! openbao auth list -format=json | grep '"approle/"' >/dev/null; then
    openbao auth enable approle >/dev/null
  fi

  printf 'path "secret/data/nauthilus/*" { capabilities = ["read"] }\n' | openbao policy write nauthilus - >/dev/null
  openbao write auth/approle/role/plugin-reload token_policies=nauthilus token_ttl=5m >/dev/null
  openbao write auth/approle/role/plugin-reload/role-id role_id="${VAULT_ROLE_ID}" >/dev/null
  printf '{"secret_id":"%s"}\n' "${VAULT_SECRET_ID}" |
    openbao write auth/approle/role/plugin-reload/custom-secret-id - >/dev/null
  printf '{"metrics_password":"%s"}\n' "${VAULT_METRICS_PASSWORD}" |
    openbao kv put -mount=secret nauthilus/plugin-reload - >/dev/null
}

# Print the number of tokens OpenBao holds; a load that revokes its token leaves it unchanged.
openbao_token_count() {
  openbao list -format=json auth/token/accessors | python3 -c 'import json, sys; print(len(json.load(sys.stdin)))'
}

# Write the include that gives the plugin reload instance the Vault provider, with its secret ID in a file, and
# protects the metrics route with a password from OpenBao.
write_plugin_reload_vault_include() {
  write_plugin_reload_secret vault-secret-id "${VAULT_SECRET_ID}"
  cat >"${PLUGIN_RELOAD_VAULT_INCLUDE}.tmp" <<VAULT
runtime:
  secrets:
    vault:
      address: "http://openbao:8200"
      auth:
        method: approle
        approle:
          role_id: "${VAULT_ROLE_ID}"
          secret_id: "\${file:${PLUGIN_RELOAD_SECRET_MOUNT}/vault-secret-id}"
observability:
  metrics:
    endpoint_auth:
      basic:
        enabled: true
        username: "${VAULT_METRICS_USER}"
        password: "\${vault:${VAULT_SECRET_PATH}#metrics_password}"
VAULT
  mv "${PLUGIN_RELOAD_VAULT_INCLUDE}.tmp" "${PLUGIN_RELOAD_VAULT_INCLUDE}"
}

# Restore the baseline document, remove the Vault include and its secret ID, and restart the plugin reload instance
# without them, also after a check that left a changed document behind.
remove_plugin_reload_vault_include() {
  write_plugin_reload_applied_config
  rm -f "${PLUGIN_RELOAD_VAULT_INCLUDE}" "${PLUGIN_RELOAD_SECRET_DIR}/vault-secret-id"
  restart_plugin_reload
}

# Prove Vault references on the plugin reload instance against OpenBao. The checks run in a subshell whose EXIT
# trap removes the include and restarts the instance, also when a check fails.
vault_references() {
  start_openbao
  write_plugin_reload_secrets
  write_plugin_reload_applied_config

  # A plain statement, not a condition: errexit stays active inside, as in secret_references.
  (
    trap remove_plugin_reload_vault_include EXIT
    vault_reference_checks
  )

  expect_secret_sources_from_files
}

# Start the instance with a metrics password from OpenBao; then refuse a Vault reference for a bootstrap value and
# a candidate whose login OpenBao refuses, without repeating a path or a secret.
vault_reference_checks() {
  local tokens reader="${PLUGIN_RELOAD_SECRET_MOUNT}/config-reader"

  tokens="$(openbao_token_count)"
  write_plugin_reload_vault_include
  restart_plugin_reload
  expect_basic_auth_status /metrics "${VAULT_METRICS_USER}" "${VAULT_METRICS_PASSWORD}" 200
  expect_basic_auth_status /metrics "${VAULT_METRICS_USER}" "${CONFIG_READER_PASSWORD}" 401
  expect_secret_sources "$((${#PLUGIN_RELOAD_SECRETS[@]} + 1))" 1
  echo "ok vault-reference-resolved-at-start"

  if [[ "$(openbao_token_count)" != "${tokens}" ]]; then
    echo "A load of the plugin reload instance left its OpenBao token behind." >&2
    return 1
  fi

  echo "ok vault-token-revoked-after-load"

  write_plugin_reload_applied_config -e "s|\"\${file:${reader}}\"|\"\${vault:${VAULT_SECRET_PATH}#metrics_password}\"|"
  if ! grep -F "\${vault:${VAULT_SECRET_PATH}#metrics_password}" "${PLUGIN_RELOAD_DIR}/nauthilus.yml" >/dev/null; then
    echo "The candidate of the bootstrap check holds no Vault reference." >&2
    return 1
  fi

  expect_config_outcome validate 7 rejected
  expect_config_errors "bootstrap value" "${VAULT_SECRET_PATH}" "${VAULT_METRICS_PASSWORD}"
  echo "ok vault-reference-refused-for-bootstrap"

  write_plugin_reload_applied_config
  write_plugin_reload_secret vault-secret-id "${VAULT_WRONG_SECRET_ID}"
  expect_config_outcome validate 7 rejected
  expect_config_errors "refused the login" "${VAULT_WRONG_SECRET_ID}" "${VAULT_SECRET_PATH}" "openbao"
  write_plugin_reload_secret vault-secret-id "${VAULT_SECRET_ID}"
  echo "ok vault-login-refused-fails-validate"
}

# Query the disposable E2E ClickHouse and print tab-separated rows.
clickhouse_query() {
  "${COMPOSE[@]}" exec -T clickhouse clickhouse-client --query "$1" --format TSV
}

# Prove that the browser MFA flows produced secret-free auth_events rows with the expected outcome vocabulary.
clickhouse_events_check() {
  local evidence="${ROOT_DIR}/.work/clickhouse-auth-events.tsv"
  local summary=""
  local previous=""

  # Wait until two polls past the event flush interval return the same summary.
  for _ in $(seq 1 30); do
    summary="$(clickhouse_query "SELECT method, result, reason, flow_effect, fail_latched, protocol, count() FROM nauthilus.auth_events GROUP BY method, result, reason, flow_effect, fail_latched, protocol ORDER BY method, result, reason, fail_latched, protocol")" ||
      summary=""
    if [[ -n "${summary}" && "${summary}" == "${previous}" ]]; then
      break
    fi
    previous="${summary}"
    sleep 2
  done

  mkdir -p "${ROOT_DIR}/.work"
  printf '%s\n' "${summary}" > "${evidence}"
  echo "auth_events summary (method result reason flow_effect fail_latched protocol count):"
  printf '%s\n' "${summary}"

  if [[ -z "${summary}" ]]; then
    echo "The browser MFA flows left no auth_events rows in ClickHouse." >&2
    return 1
  fi

  local expected
  for expected in "${CLICKHOUSE_EXPECTED_EVENTS[@]}"; do
    if ! awk -F '\t' -v want="${expected}" '($1 "|" $2 "|" $3 "|" $4) == want { found = 1 } END { exit !found }' <<<"${summary}"; then
      echo "Missing auth_events outcome: ${expected}" >&2
      return 1
    fi
  done

  local invalid
  invalid="$(clickhouse_query "SELECT count() FROM nauthilus.auth_events WHERE length(event_id) != 32 OR event_version != 1 OR (protocol IN ('oidc', 'saml') AND length(flow_ref) != 32) OR (protocol = 'account' AND flow_ref != '')")"
  if [[ "${invalid}" != "0" ]]; then
    echo "auth_events contains ${invalid} rows that violate the event identity or flow_ref contract." >&2
    return 1
  fi

  echo "ok clickhouse-auth-events"
}

# Provision the documented read-only history account in the disposable ClickHouse with the synthetic password.
provision_history_reader() {
  sed "s/CHANGE_ME_PASSWORD/${HISTORY_READER_PASSWORD}/" "${REPO_DIR}/contrib/clickhouse-kubernetes/history-reader.sql" |
    "${COMPOSE[@]}" exec -T clickhouse clickhouse-client --multiquery
}

# Run the owner Python client against the edge-a history API with the synthetic support console.
history_client() {
  admin_client --url "https://127.0.0.1:38080" --insecure \
    --token-cache off --client-id "${HISTORY_CLIENT_ID}" \
    --client-secret-file "$(client_secret_file history "${HISTORY_CLIENT_SECRET}")" \
    --scopes "nauthilus:authenticate nauthilus:history_read nauthilus:history_detail" "$@"
}

# Prove the OIDC completion path end to end: browser authorization-code flows -> auth_events in ClickHouse -> the
# read-only history API of edge-a -> the owner Python client. The edges record step events only (password rows are
# written by the authority, which has no analytics effect here), so the history is partial and flows report
# PRIMARY_ROW_NOT_RECORDED; the completion evidence is what this check proves.
clickhouse_history_check() {
  local evidence="${ROOT_DIR}/.work/history-attempts.json"
  local account="" status=0

  provision_history_reader

  for _ in $(seq 1 30); do
    account="$(clickhouse_query "SELECT account FROM nauthilus.auth_events WHERE event_type = 'oidc.code_redemption' AND result = 'success' AND deployment = 'e2e' AND account != '' GROUP BY account ORDER BY count() DESC, account LIMIT 1")" ||
      account=""
    [[ -n "${account}" ]] && break
    sleep 2
  done

  if [[ -z "${account}" ]]; then
    echo "The browser OIDC flows left no successful code redemption in ClickHouse." >&2
    return 1
  fi

  mkdir -p "${ROOT_DIR}/.work"
  history_client --output json support attempts search --account "${account}" --since 2h --all \
    --audit-reference e2e-history >"${evidence}" || status=$?
  if [[ "${status}" -ne 0 && "${status}" -ne 3 ]]; then
    echo "The history search failed with exit code ${status}." >&2
    return 1
  fi

  python3 - "${evidence}" <<'PY' || return 1
import json, sys

answer = json.load(open(sys.argv[1]))
attempts = answer.get("attempts") or []
done = [a for a in attempts if (a.get("completion") or {}).get("state") == "tokens_issued"]
if not done:
    sys.exit("no attempt reports completion.state tokens_issued")
for attempt in done:
    steps = attempt.get("steps") or {}
    codes = [event.get("code") for event in attempt.get("events") or []]
    if attempt.get("outcome") != "succeeded" or attempt.get("outcome_basis") != "oidc_tokens_issued" or \
            not attempt.get("final_outcome_observed") or steps.get("code_redemption") != "recorded" or \
            "TOKENS_ISSUED" not in codes:
        sys.exit("inconsistent completed attempt: " + json.dumps(attempt)[:600])
    stages = [event.get("stage") for event in attempt.get("events") or []]
    if "token_exchange" not in stages or any(event.get("factor") for event in attempt.get("events") or []
                                             if event.get("stage") in ("authorization", "token_exchange")):
        sys.exit("completion events must keep their own stages without factor blocks")
if answer["history"].get("oidc_completion_events_since") is None:
    sys.exit("history.oidc_completion_events_since missing")
if "FLOW_COMPLETION_RECORDED_FOR_OIDC_AUTHORIZATION_CODE_ONLY" not in answer["history"].get("known_limits", []):
    sys.exit("known limits do not name the recorded completion scope")
states = sorted({(a.get("completion") or {}).get("state") or "-" for a in attempts})
sources = sorted({(a.get("completion") or {}).get("authentication") or "-" for a in attempts})
print(f"history attempts={len(attempts)} completed={len(done)} states={states} authentication={sources}")
PY

  local detail
  detail="$(python3 -c 'import json,sys; a=[x for x in json.load(open(sys.argv[1]))["attempts"] if (x.get("completion") or {}).get("state")=="tokens_issued"][0]; print(a["attempt_id"], a["started_at"])' "${evidence}")"
  echo "history search (compact):"
  history_client support attempts search --account "${account}" --since 2h --all --summary || [[ $? -eq 3 ]]
  echo "history detail of one completed flow (compact):"
  history_client support attempts detail --attempt-id "${detail%% *}" --around "${detail##* }" \
    --account "${account}" --summary || [[ $? -eq 3 ]]

  echo "ok clickhouse-history"
}

# Print a client-credentials access token of edge-a for a synthetic client, its secret and the given scopes.
client_token() {
  basic_auth_config "$1" "$2" | curl -ksSf -K - --data-urlencode "grant_type=client_credentials" \
    --data-urlencode "scope=$3" "https://127.0.0.1:38080/oidc/token" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
}

# Print a client-credentials access token of the synthetic support console for the given scopes.
support_token() {
  client_token "${HISTORY_CLIENT_ID}" "${HISTORY_CLIENT_SECRET}" "$1"
}

# Ask the edge-a support API for the operational diagnostics and store the answer.
fetch_diagnostics() {
  local token="$1"
  local evidence="$2"

  curl -ksSf -X POST -H "Authorization: Bearer ${token}" -H "Content-Type: application/json" \
    --data '{"schema_version":"1","audit_reference":"e2e-diagnostics"}' \
    "https://127.0.0.1:38080/api/v1/support/operations/diagnostics" >"${evidence}"
}

# Prove the operational diagnostics end to end: Prometheus scrapes the authority and both edges, the edge-a runtime
# source reads its own registry, and the Prometheus source asks the disposable Prometheus over HTTP. The answer must
# carry the local runtime view and the cluster-wide metric view as separate sources, with a finding per covered
# instance. Counters need two scrape samples, so the call repeats until Prometheus has seen every instance.
diagnostics_check() {
  local evidence="${ROOT_DIR}/.work/diagnostics.json"
  local token="" reason="" status=1

  token="$(support_token "nauthilus:authenticate nauthilus:operations_read")" || {
    echo "The synthetic support console received no operations token." >&2
    return 1
  }

  mkdir -p "${ROOT_DIR}/.work"

  for _ in $(seq 1 60); do
    if fetch_diagnostics "${token}" "${evidence}" && reason="$(python3 "${ROOT_DIR}/scripts/check-diagnostics.py" "${evidence}" 2>&1)"; then
      status=0
      break
    fi

    sleep 2
  done

  if [[ "${status}" -ne 0 ]]; then
    echo "The operational diagnostics never reached the expected shape: ${reason:-no answer}" >&2
    return 1
  fi

  echo "${reason}"
  echo "ok diagnostics"
}

# Run etcdctl inside the etcd container: the only way past the management API into the store.
etcdctl() {
  "${COMPOSE[@]}" exec -T edge-etcd etcdctl "$@" >/dev/null
}

# Print one metric without labels of an edge; nothing when the edge does not answer or lacks the metric.
edge_metric() {
  curl -kfsS --max-time 3 "$1" 2>/dev/null | awk -v name="$2" '$1 == name { print $2 }' || true
}

# Report whether both edges show one value for a metric.
edges_report_metric() {
  local name="$1" want="$2" url

  for url in "${EDGE_METRICS_URLS[@]}"; do
    if [[ "$(edge_metric "${url}" "${name}")" != "${want}" ]]; then
      return 1
    fi
  done
}

# Wait until both edges show one value for a metric. The limit covers the time an instance needs to notice a
# silent etcd: three missed progress answers of 15 seconds each, then one failed read.
wait_for_edges_metric() {
  local name="$1" want="$2" url

  for _ in $(seq 1 120); do
    if edges_report_metric "${name}" "${want}"; then
      return
    fi

    sleep 1
  done

  echo "The edges never reported ${name} ${want}:" >&2

  for url in "${EDGE_METRICS_URLS[@]}"; do
    echo "  ${url}: '$(edge_metric "${url}" "${name}")'" >&2
  done

  return 1
}

# Wait until both edges show one value for a managed store metric.
wait_for_managed_store() {
  wait_for_edges_metric "managed_store_$1" "$2"
}

# Fail when a service of the stack can open a connection to the etcd of the edges. The first probe shows that
# the tool works at all, so that a missing tool cannot pass as isolation.
expect_no_route_to_etcd() {
  local service="$1"

  if ! "${COMPOSE[@]}" exec -T "${service}" nc -z -w 2 127.0.0.1 6379 >/dev/null 2>&1; then
    echo "${service} cannot probe a port, so its isolation from etcd is unproven." >&2
    return 1
  fi

  if "${COMPOSE[@]}" exec -T "${service}" nc -z -w 2 edge-etcd 2379 >/dev/null 2>&1; then
    echo "${service} can reach the etcd of the edges; expected isolation." >&2
    return 1
  fi
}

# Read the configuration status of edge-a with a token of the given scope and store the answer.
managed_store_status() {
  local token

  token="$(client_token "${CONFIG_CLIENT_ID}" "${CONFIG_CLIENT_SECRET}" "$1")" || {
    echo "The synthetic config operator received no token for $1." >&2
    return 1
  }

  curl -ksSf -H "Authorization: Bearer ${token}" "https://127.0.0.1:38080/api/v1/config/status" \
    >"${MANAGED_STORE_EVIDENCE}"
}

# Check the managed store part of the stored status answer against a Python expression over "store".
expect_managed_store_status() {
  if ! python3 -c '
import json, sys

store = json.load(open(sys.argv[1])).get("managed_store") or {}
sys.exit(0 if eval(sys.argv[2]) else 1)
' "${MANAGED_STORE_EVIDENCE}" "$1"; then
    echo "The configuration status of edge-a does not satisfy: $1" >&2
    cat "${MANAGED_STORE_EVIDENCE}" >&2
    return 1
  fi
}

# Ask the disposable Prometheus how many edges are cut off from the store with a copy that keeps ageing.
edges_ageing_in_prometheus() {
  curl -fsS --get --data-urlencode \
    'query=count(managed_store_age_seconds > 10 and on(instance) managed_store_connected == 0)' \
    "http://127.0.0.1:39090/api/v1/query" |
    python3 -c 'import json,sys; r=json.load(sys.stdin)["data"]["result"]; print(r[0]["value"][1] if r else 0)'
}

# Print the container of edge-b, running or not.
edge_b_container() {
  "${COMPOSE[@]}" ps -aq edge-b
}

# Print the state and the exit code of the edge-b container.
edge_b_state() {
  docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$(edge_b_container)"
}

# Start the stopped edge-b container alone. Compose would start its dependencies with it and refuses a paused one.
start_edge_b() {
  docker start "$(edge_b_container)" >/dev/null
}

# Let a paused etcd answer again; nothing happens when it is not paused or not there.
unpause_etcd() {
  "${COMPOSE[@]}" unpause edge-etcd >/dev/null 2>&1 || true
}

# Undo what a failed managed store check may have left behind: a paused etcd and a stopped edge-b. A check that
# ended in between would otherwise make the next one wait for a store that cannot answer.
restore_managed_store_stack() {
  unpause_etcd

  if [[ "$(edge_b_state)" != running* ]]; then
    start_edge_b
    wait_for_http "https://127.0.0.1:38082/ping" "edge-b"
  fi
}

# Start edge-b while etcd does not answer: it must open no listener and end with an error once its start timeout
# of 20 seconds is over.
expect_start_refused_without_etcd() {
  local state="" logs=""

  "${COMPOSE[@]}" stop edge-b >/dev/null
  start_edge_b

  for _ in $(seq 1 60); do
    if curl -kfsS --max-time 2 "https://127.0.0.1:38082/ping" >/dev/null 2>&1; then
      echo "edge-b serves requests although it never read the managed store." >&2
      return 1
    fi

    state="$(edge_b_state)"
    if [[ "${state}" == exited* ]]; then
      break
    fi

    sleep 1
  done

  if [[ "${state}" != exited* || "${state}" == "exited 0" ]]; then
    echo "edge-b did not end with an error without the managed store: ${state}" >&2
    return 1
  fi

  # The log is read in full first: a grep that stops at its first match would end the pipeline with an error.
  logs="$("${COMPOSE[@]}" logs --tail 200 edge-b 2>&1)"
  if ! grep -q "the managed resource store gave no complete read" <<<"${logs}"; then
    echo "edge-b ended without naming the managed resource store:" >&2
    echo "${logs}" >&2
    return 1
  fi
}

# Run one "oidc clients" command of the owner Python client against edge-a as the synthetic config operator.
# The answer goes to the evidence file, the notes and errors beside it.
clients_client() {
  managed_command oidc clients "$@"
}

# Run one managed service provider command of the Python client against edge-a, like clients_client.
providers_client() {
  managed_command saml service-providers "$@"
}

# Run one managed list command of the Python client against edge-a, like clients_client.
lists_client() {
  managed_command lists "$@"
}

# Run one command of the Python client on managed resources against edge-a with the write scope.
managed_command() {
  managed_command_at "${EDGE_API_URLS[0]}" "$@"
}

# Run one command of the Python client on managed resources against the given edge with the write scope.
managed_command_at() {
  local url="$1"
  shift

  admin_client --url "${url}" --insecure --token-cache off --output json \
    --client-id "${CONFIG_CLIENT_ID}" --client-secret-file "$(client_secret_file config "${CONFIG_CLIENT_SECRET}")" \
    --scopes "nauthilus:config_write" \
    "$@" >"${MANAGED_CLIENTS_EVIDENCE}" 2>"${MANAGED_CLIENTS_EVIDENCE}.stderr"
}

# Show what the last command of the Python client answered.
show_managed_client_evidence() {
  python3 -c '
import json, re, sys

# Secrets and digests stay out of the log. An answer is shown with the values of its secret and digest fields
# replaced, an answer that is no JSON document not at all; so is the body of an HTTP error the client reports.
HTTP_ERROR = re.compile(r"( failed with HTTP \d+[^:\n]*: )(.*)\Z", re.DOTALL)
DIGEST = re.compile(r"sha256:[0-9A-Fa-f]+")

def redact(value):
    if isinstance(value, dict):
        return {key: "<redacted>" if key == "client_secret" or "digest" in key else redact(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value

def shown(raw, indent=None):
    try:
        return json.dumps(redact(json.loads(raw)), indent=indent)
    except ValueError:
        return "(no JSON document: %d bytes, not shown)" % len(raw)

answer = shown(open(sys.argv[1]).read(), 2) + "\n"

try:
    errors = open(sys.argv[2]).read()
except OSError:
    errors = ""

found = HTTP_ERROR.search(errors)
if found:
    errors = errors[:found.start(2)] + shown(found.group(2).strip()) + "\n"
print(DIGEST.sub("sha256:<redacted>", answer + errors), end="")
' "${MANAGED_CLIENTS_EVIDENCE}" "${MANAGED_CLIENTS_EVIDENCE}.stderr" >&2 || true
}

# Check the stored answer of the Python client against a Python expression over "answer".
expect_managed_client_answer() {
  if [[ "$(managed_client_value "bool($1)")" != "True" ]]; then
    echo "The answer of the Python client does not satisfy: $1" >&2
    show_managed_client_evidence
    return 1
  fi
}

# Print one field of the stored answer of the Python client.
managed_client_field() {
  managed_client_value "answer['$1']"
}

# Print the value of a Python expression over the stored answer of the Python client; json is at hand.
managed_client_value() {
  python3 -c 'import json,sys; answer = json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "${MANAGED_CLIENTS_EVIDENCE}" "$1"
}

# Write the settings of a synthetic managed client with the given name to a file.
write_managed_client_settings() {
  python3 -c '
import json, sys

json.dump({"name": sys.argv[2], "redirect_uris": [sys.argv[3]], "scopes": ["openid", "profile"]}, open(sys.argv[1], "w"))
' "$1" "$2" "${MANAGED_CLIENT_REDIRECT_URI}"
}

# Print how an edge answers a secret of a managed client. The request asks for the client credentials grant,
# which no managed client has: "unauthorized_client" means the secret authenticated, "invalid_client" that it
# did not.
client_secret_answer() {
  basic_auth_config "$2" "$3" | curl -ksS -K - --data-urlencode "grant_type=client_credentials" "$1/oidc/token" |
    python3 -c 'import json,sys; print(json.load(sys.stdin).get("error", "token issued"))'
}

# Wait until both edges answer a secret of a managed client the given way; a write reaches the other edge
# through its watch.
wait_for_client_secret() {
  wait_for_edge_answer "$3" "a secret of $1" client_secret_answer "$1" "$2"
}

# Wait until a probe of both edges prints the wanted answer. The probe gets the URL of an edge and the further
# arguments, which are left out of the message because they may carry a secret; what names the request.
wait_for_edge_answer() {
  local want="$1" what="$2" probe="$3" url answer=""
  shift 3

  for url in "${EDGE_API_URLS[@]}"; do
    for _ in $(seq 1 30); do
      answer="$("${probe}" "${url}" "$@")" || answer=""
      if [[ "${answer}" == "${want}" ]]; then
        break
      fi

      sleep 1
    done

    if [[ "${answer}" != "${want}" ]]; then
      echo "${url} answers ${what} with '${answer}', expected '${want}'." >&2
      return 1
    fi
  done
}

# Read the history of a managed client after create, replace and rotate, and roll back to its first version: the
# history names every write and carries neither secret nor digest, and the client keeps the rotated secret. The
# caller tests the result with ||, which turns errexit off in here, so every step returns its own failure.
managed_client_rollback() {
  local id="$1" secret="$2" rotated="$3" first

  clients_client history "${id}" || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "[version['operation'] for version in answer['versions']] == ['create', 'replace', 'secret'] \
    and [version['secret'] for version in answer['versions']] == ['set', 'kept', 'set'] \
    and answer['versions'][0]['settings']['name'] == 'Managed CLI client' \
    and 'digest' not in json.dumps(answer) and 'sha256' not in json.dumps(answer)" || return 1
  if grep -q -e "${secret}" -e "${rotated}" "${MANAGED_CLIENTS_EVIDENCE}"; then
    echo "The history of ${id} carries a secret." >&2
    return 1
  fi

  first="$(managed_client_value "answer['versions'][0]['revision']")" || return 1
  clients_client rollback "${id}" --to "${first}" || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "answer['name'] == 'Managed CLI client' and answer['has_secret'] is True \
    and 'client_secret' not in answer" || return 1
  wait_for_client_secret "${id}" "${rotated}" unauthorized_client || return 1

  clients_client history "${id}" || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "answer['versions'][-1]['operation'] == 'rollback' \
    and answer['versions'][-1]['secret'] == 'kept' and len(answer['versions']) == 4" || return 1

  echo "ok managed-client-rollback-keeps-secret"
}

# Print the HTTP status an edge answers a client API request with; the body goes to the evidence file.
client_api_status() {
  local token="$1" method="$2" url="$3" body="${4:-}"
  local arguments=(-ksS -o "${MANAGED_CLIENTS_EVIDENCE}" -w '%{http_code}' -X "${method}" -H "Authorization: Bearer ${token}")

  if [[ -n "${body}" ]]; then
    arguments+=(-H "Content-Type: application/json" --data "${body}")
  fi

  curl "${arguments[@]}" "${url}"
}

# Run one managed client through the owner Python client against a real server: create with a supplied secret
# that is read from a file, read, replace at the revision the client reads itself, rotate the secret, read the
# history and roll back to the first version, and delete. Every step is checked on both edges through the token
# endpoint, where a managed client authenticates and is refused the client credentials grant.
managed_clients() {
  local id work settings secret rotated
  id="e2e-managed-cli-$(date +%s)"
  work="$(mktemp -d)"
  settings="${work}/client.json"

  mkdir -p "${ROOT_DIR}/.work"
  secret="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
  printf '%s\n' "${secret}" >"${work}/secret"
  write_managed_client_settings "${settings}" "Managed CLI client"

  clients_client create "${id}" --data-file "${settings}" --dry-run || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "answer['dry_run'] is True"
  if clients_client show "${id}"; then
    echo "A dry run created ${id}." >&2
    return 1
  fi

  clients_client create "${id}" --data-file "${settings}" --secret-file "${work}/secret" ||
    { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "answer['client_id'] == '${id}' and answer['source'] == 'managed' \
    and answer['has_secret'] is True and 'client_secret' not in answer"
  if grep -q "${secret}" "${MANAGED_CLIENTS_EVIDENCE}" "${MANAGED_CLIENTS_EVIDENCE}.stderr"; then
    echo "The Python client printed a supplied secret." >&2
    return 1
  fi

  wait_for_client_secret "${id}" "${secret}" unauthorized_client

  write_managed_client_settings "${settings}" "Managed CLI client, renamed"
  clients_client replace "${id}" --data-file "${settings}" || { show_managed_client_evidence; return 1; }
  clients_client show "${id}" || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "answer['name'] == 'Managed CLI client, renamed' and answer['has_secret'] is True"
  wait_for_client_secret "${id}" "${secret}" unauthorized_client

  clients_client list --source managed || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "'${id}' in [client['client_id'] for client in answer['clients']]"

  clients_client secret rotate "${id}" || { show_managed_client_evidence; return 1; }
  rotated="$(managed_client_field client_secret)"
  wait_for_client_secret "${id}" "${rotated}" unauthorized_client
  wait_for_client_secret "${id}" "${secret}" invalid_client

  managed_client_rollback "${id}" "${secret}" "${rotated}" || return 1

  clients_client delete "${id}" --revision 1 && { echo "A delete at a stale revision was accepted." >&2; return 1; }
  if ! grep -q "revision-mismatch" "${MANAGED_CLIENTS_EVIDENCE}.stderr"; then
    echo "The Python client does not name the stale revision:" >&2
    show_managed_client_evidence
    return 1
  fi

  clients_client delete "${id}" || { show_managed_client_evidence; return 1; }
  wait_for_client_secret "${id}" "${rotated}" invalid_client
  if clients_client show "${id}" || ! grep -q "client-not-found" "${MANAGED_CLIENTS_EVIDENCE}.stderr"; then
    echo "The deleted client ${id} is still shown, or its absence is not named:" >&2
    show_managed_client_evidence
    return 1
  fi

  rm -rf "${work}"
  echo "ok managed-client-python-round-trip"
  expect_authority_decided_managed_login
}

# Print the HTTP status an edge answers an unsigned AuthnRequest of a service provider with, sent with the
# redirect binding to the SSO location the metadata of the edge names: 302 to the login when the edge knows the
# service provider, 400 when it does not.
sso_status() {
  local url="$1" entity_id="$2" request

  request="$(curl -ksSf "${url}/saml/metadata" | python3 -c '
import base64, datetime, sys, urllib.parse, uuid, xml.etree.ElementTree as tree, zlib

REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
metadata = tree.parse(sys.stdin)
location = next(service.get("Location") for service in metadata.iter("{urn:oasis:names:tc:SAML:2.0:metadata}SingleSignOnService")
                if service.get("Binding") == REDIRECT)
now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
request = (
    f"<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
    f"xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"id-{uuid.uuid4().hex}\" Version=\"2.0\" "
    f"IssueInstant=\"{now}\" Destination=\"{location}\" AssertionConsumerServiceURL=\"{sys.argv[2]}\">"
    f"<saml:Issuer>{sys.argv[1]}</saml:Issuer></samlp:AuthnRequest>")
deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
encoded = base64.b64encode(deflate.compress(request.encode()) + deflate.flush()).decode()
print(urllib.parse.urlsplit(location).path + "?" + urllib.parse.urlencode({"SAMLRequest": encoded}))
' "${entity_id}" "${MANAGED_SP_ACS_URL}")" || return 1

  curl -ksS -o /dev/null -w '%{http_code}' "${url}${request}"
}

# Write the settings of a synthetic managed service provider with the given name to a file.
write_managed_service_provider_settings() {
  python3 -c '
import json, sys

json.dump({"name": sys.argv[2], "acs_url": sys.argv[3], "allowed_attributes": ["uid"]}, open(sys.argv[1], "w"))
' "$1" "$2" "${MANAGED_SP_ACS_URL}"
}

# Run one managed SAML service provider through the owner Python client against a real server: create, replace,
# history and rollback, a document that is imported unchanged, and delete. Both edges take an AuthnRequest of the
# service provider while it exists and refuse it before and after; the entity ID of a service provider of the
# configuration file cannot be taken.
managed_service_providers() {
  local entity_id work settings first
  entity_id="https://localhost:39095/saml/managed-$(date +%s)"
  work="$(mktemp -d)"
  settings="${work}/provider.json"

  mkdir -p "${ROOT_DIR}/.work"
  wait_for_edge_answer 400 "an AuthnRequest of an unknown service provider" sso_status "${entity_id}"
  write_managed_service_provider_settings "${settings}" "Managed SAML client"

  providers_client create "${entity_id}" --data-file "${settings}" --dry-run || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "answer['dry_run'] is True"
  if providers_client show "${entity_id}"; then
    echo "A dry run created ${entity_id}." >&2
    return 1
  fi

  providers_client create "${entity_id}" --data-file "${settings}" || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "answer['entity_id'] == '${entity_id}' and answer['source'] == 'managed'"
  wait_for_edge_answer 302 "an AuthnRequest of ${entity_id}" sso_status "${entity_id}"

  write_managed_service_provider_settings "${settings}" "Managed SAML client, renamed"
  providers_client replace "${entity_id}" --data-file "${settings}" || { show_managed_client_evidence; return 1; }
  providers_client history "${entity_id}" || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "[version['operation'] for version in answer['versions']] == ['create', 'replace'] \
    and answer['entity_id'] == '${entity_id}'"
  first="$(managed_client_value "answer['versions'][0]['revision']")"
  providers_client rollback "${entity_id}" --to "${first}" || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "answer['name'] == 'Managed SAML client'"

  providers_client list --source managed || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "'${entity_id}' in [provider['entity_id'] for provider in answer['service_providers']]"

  providers_client export --file "${work}/document.json" || { show_managed_client_evidence; return 1; }
  providers_client import "${work}/document.json" || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "answer['complete'] and answer['summary']['unchanged'] >= 1 \
    and '${entity_id}' in [entry['entity_id'] for entry in answer['service_providers']]"

  if providers_client create "${MANAGED_SP_FILE_ENTITY_ID}" --data-file "${settings}" ||
    ! grep -q "service-provider-owned" "${MANAGED_CLIENTS_EVIDENCE}.stderr"; then
    echo "The entity ID of the service provider of the file was taken, or the refusal is not named:" >&2
    show_managed_client_evidence
    return 1
  fi

  providers_client delete "${entity_id}" || { show_managed_client_evidence; return 1; }
  wait_for_edge_answer 400 "an AuthnRequest of the deleted ${entity_id}" sso_status "${entity_id}"
  if providers_client show "${entity_id}" || ! grep -q "service-provider-not-found" "${MANAGED_CLIENTS_EVIDENCE}.stderr"; then
    echo "The deleted service provider ${entity_id} is still shown, or its absence is not named:" >&2
    show_managed_client_evidence
    return 1
  fi

  rm -rf "${work}"
  echo "ok managed-service-provider-python-round-trip"
}

# Run one managed list through the owner Python client against edge-a: the list both edges reference first, then
# a list of its own from create to delete. Lists are global, so the checks name no tenant.
managed_lists() {
  local name work first
  name="e2e_round_$(date +%s)"
  work="$(mktemp -d)"

  expect_referenced_list_created "${work}"

  printf '%s\n' "10.0.0.0/8" "192.0.2.1" >"${work}/elements"
  lists_client create "${name}" --type networks --elements-file "${work}/elements" ||
    { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "answer['name'] == '${name}' and answer['type'] == 'networks'"

  lists_client add "${name}" "2001:db8::/32" "192.0.2.1" || { show_managed_client_evidence; return 1; }
  lists_client remove "${name}" "10.0.0.0/8" || { show_managed_client_evidence; return 1; }
  lists_client show "${name}" || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "sorted(answer['elements']) == ['192.0.2.1', '2001:db8::/32']"

  lists_client history "${name}" || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "[version['operation'] for version in answer['versions']] == ['create', 'replace', 'replace']"
  first="$(managed_client_value "answer['versions'][0]['revision']")"
  lists_client rollback "${name}" --to "${first}" || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "sorted(answer['elements']) == ['10.0.0.0/8', '192.0.2.1']"

  lists_client export --file "${work}/document.json" || { show_managed_client_evidence; return 1; }
  lists_client import "${work}/document.json" || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "answer['complete'] and answer['summary']['unchanged'] >= 2 \
    and '${name}' in [entry['name'] for entry in answer['lists']]"

  lists_client delete "${name}" || { show_managed_client_evidence; return 1; }
  if lists_client show "${name}" || ! grep -q "list-not-found" "${MANAGED_CLIENTS_EVIDENCE}.stderr"; then
    echo "The deleted list ${name} is still shown, or its absence is not named:" >&2
    show_managed_client_evidence
    return 1
  fi

  rm -rf "${work}"
  echo "ok managed-list-python-round-trip"
}

# The configuration status of both edges names the list their relay domains reference while it does not exist,
# and no longer once it does. A stack that kept the list from an earlier run proves only the second half.
expect_referenced_list_created() {
  local work="$1" url

  if ! lists_client show "${MANAGED_LIST_REFERENCED}"; then
    for url in "${EDGE_API_URLS[@]}"; do
      wait_for_missing_list_references "${url}" \
        "[(entry['reference'], entry['list']) for entry in references] == [('${MANAGED_LIST_REFERENCE_PATH}', '${MANAGED_LIST_REFERENCED}')]"
    done

    printf '%s\n' "hosted.example.test" >"${work}/domains"
    lists_client create "${MANAGED_LIST_REFERENCED}" --type domains --elements-file "${work}/domains" ||
      { show_managed_client_evidence; return 1; }
  fi

  for url in "${EDGE_API_URLS[@]}"; do
    wait_for_missing_list_references "${url}" "references == []"
  done

  echo "ok managed-list-reference-status"
}

# Wait until the configuration status of an edge reports missing list references that satisfy a Python
# expression over "references".
wait_for_missing_list_references() {
  local url="$1" expression="$2"

  for _ in $(seq 1 30); do
    if managed_command_at "${url}" config status && [[ "$(managed_client_value "(lambda references: bool(${expression}) \
      and answer['managed_lists']['missing'] == len(references))(answer['managed_lists'].get('missing_references', []))")" == "True" ]]; then
      return 0
    fi

    sleep 1
  done

  echo "${url} does not report the missing list references as expected: ${expression}" >&2
  show_managed_client_evidence
  return 1
}

# The login of a managed client is decided by the authority like any other: the edge that resolved the client
# from its copy of the store hands its identifier over. The browser part left that login behind.
expect_authority_decided_managed_login() {
  local logs

  # The log is read in full first: a grep that stops at its first match would end the pipeline with an error.
  logs="$("${COMPOSE[@]}" logs --no-log-prefix authority 2>&1)"
  if ! grep -q 'msg="Authentication request was successful".* oidc_cid=e2e-managed-web-' <<<"${logs}"; then
    echo "The authority decided no login of a managed client; run the browser part first." >&2
    return 1
  fi

  echo "ok managed-client-reaches-authority"
}

# Create a managed client with the given identifier, secret and name, and wait until both edges hold it.
create_secret_client() {
  local work
  work="$(mktemp -d)"

  printf '%s\n' "$2" >"${work}/secret"
  write_managed_client_settings "${work}/client.json" "$3"
  clients_client create "$1" --data-file "${work}/client.json" --secret-file "${work}/secret" ||
    { show_managed_client_evidence; return 1; }
  rm -rf "${work}"
  wait_for_client_secret "$1" "$2" unauthorized_client
}

# With etcd silent a managed client keeps working on both edges from their copy: its secret authenticates and
# an authorization request starts a login. A write is refused with 503 and a retry time, because it cannot be
# stored.
expect_managed_clients_fail_static() {
  local id="$1" secret="$2" token url status

  wait_for_client_secret "${id}" "${secret}" unauthorized_client

  for url in "${EDGE_API_URLS[@]}"; do
    status="$(curl -ksS -o /dev/null -w '%{http_code}' --get --data-urlencode "client_id=${id}" \
      --data-urlencode "redirect_uri=${MANAGED_CLIENT_REDIRECT_URI}" --data-urlencode "response_type=code" \
      --data-urlencode "scope=openid" --data-urlencode "state=outage" "${url}/oidc/authorize")"
    if [[ "${status}" != 30* ]]; then
      echo "${url} answers an authorization request of ${id} with ${status} while etcd is silent." >&2
      return 1
    fi
  done

  echo "ok managed-client-outage-keeps-serving-clients"

  token="$(client_token "${CONFIG_CLIENT_ID}" "${CONFIG_CLIENT_SECRET}" "nauthilus:config_write")"

  for url in "${EDGE_API_URLS[@]}"; do
    status="$(client_api_status "${token}" POST "${url}${MANAGED_CLIENTS_PATH}" \
      "{\"client_id\":\"${id}-late\",\"redirect_uris\":[\"${MANAGED_CLIENT_REDIRECT_URI}\"],\"scopes\":[\"openid\"]}")"
    if [[ "${status}" != "503" ]] || ! grep -q "store-unavailable" "${MANAGED_CLIENTS_EVIDENCE}"; then
      echo "${url} answers a write with ${status} while etcd is silent, expected 503 store-unavailable:" >&2
      cat "${MANAGED_CLIENTS_EVIDENCE}" >&2
      return 1
    fi

    status="$(client_api_status "${token}" GET "${url}${MANAGED_CLIENTS_PATH}/${id}")"
    if [[ "${status}" != "200" ]]; then
      echo "${url} answers a read with ${status} while etcd is silent." >&2
      return 1
    fi
  done

  echo "ok managed-client-outage-refuses-writes"
}

# Fail when an edge serves the record no instance accepts as a client.
expect_broken_record_unserved() {
  local token url status

  token="$(client_token "${CONFIG_CLIENT_ID}" "${CONFIG_CLIENT_SECRET}" "nauthilus:config_read")"

  for url in "${EDGE_API_URLS[@]}"; do
    status="$(client_api_status "${token}" GET "${url}${MANAGED_CLIENTS_PATH}/${MANAGED_STORE_BROKEN_LOCATION##*/}")"
    if [[ "${status}" != "404" ]]; then
      echo "${url} answers ${status} for a record no instance accepts, expected 404." >&2
      return 1
    fi
  done
}

# Prove the managed resource store on complete instances. Both edges follow one etcd that nothing else reaches;
# a record no instance accepts is reported by both and served by none; with etcd silent the edges keep serving
# from their copy, a managed client among it, refuse writes and say so; an edge does not start without the
# store; and both follow it again afterwards.
managed_store() {
  local outage_client outage_secret
  outage_client="e2e-managed-outage-$(date +%s)"
  outage_secret="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"

  mkdir -p "${ROOT_DIR}/.work"
  restore_managed_store_stack

  wait_for_managed_store synchronized 1
  wait_for_managed_store connected 1
  wait_for_managed_store skipped_records 0
  echo "ok managed-store-edges-synchronized"

  expect_no_route_to_etcd authority-redis
  expect_no_route_to_etcd edge-redis
  echo "ok managed-store-network-separation"

  etcdctl put "/nauthilus/${MANAGED_STORE_BROKEN_LOCATION}" "{"
  wait_for_managed_store skipped_records 1
  expect_broken_record_unserved
  managed_store_status "nauthilus:config_write"
  expect_managed_store_status "store['synchronized'] and store['skipped_records'] == 1 \
    and store['skipped'][0]['location'] == '${MANAGED_STORE_BROKEN_LOCATION}' and store['skipped'][0]['reason']"
  echo "ok managed-store-invalid-record-reported"

  managed_store_status "nauthilus:config_read"
  expect_managed_store_status "store['skipped_records'] == 1 and 'skipped' not in store and 'last_error' not in store"
  echo "ok managed-store-reasons-need-write-scope"

  etcdctl del "/nauthilus/${MANAGED_STORE_BROKEN_LOCATION}"
  wait_for_managed_store skipped_records 0
  create_secret_client "${outage_client}" "${outage_secret}" "Managed outage client"

  # A paused etcd keeps its connections open and answers nothing, which is the outage a client notices last.
  "${COMPOSE[@]}" pause edge-etcd >/dev/null
  wait_for_managed_store connected 0
  wait_for_managed_store synchronized 1
  curl -kfsS "https://127.0.0.1:38080/.well-known/openid-configuration" >/dev/null
  curl -kfsS "https://127.0.0.1:38082/.well-known/openid-configuration" >/dev/null

  for _ in $(seq 1 30); do
    if [[ "$(edges_ageing_in_prometheus)" == "2" ]]; then
      break
    fi

    sleep 1
  done

  if [[ "$(edges_ageing_in_prometheus)" != "2" ]]; then
    echo "Prometheus does not show both edges cut off from the store with an ageing copy." >&2
    return 1
  fi

  echo "ok managed-store-outage-keeps-serving"

  expect_managed_clients_fail_static "${outage_client}" "${outage_secret}"
  expect_start_refused_without_etcd
  echo "ok managed-store-start-gate"

  unpause_etcd
  start_edge_b
  wait_for_http "https://127.0.0.1:38082/ping" "edge-b"
  wait_for_managed_store connected 1
  etcdctl put "/nauthilus/${MANAGED_STORE_BROKEN_LOCATION}" "{"
  wait_for_managed_store skipped_records 1
  etcdctl del "/nauthilus/${MANAGED_STORE_BROKEN_LOCATION}"
  wait_for_managed_store skipped_records 0
  wait_for_client_secret "${outage_client}" "${outage_secret}" unauthorized_client
  clients_client delete "${outage_client}" || { show_managed_client_evidence; return 1; }
  wait_for_client_secret "${outage_client}" "${outage_secret}" invalid_client
  echo "ok managed-store-follows-after-outage"
}

# Check a document of managed clients against a Python expression over "document", the list "clients" and the
# file mode "mode".
expect_client_document() {
  if ! python3 -c '
import json, os, stat, sys

document = json.load(open(sys.argv[1]))
clients = {client["client_id"]: client for client in document["identity"]["oidc"]["clients"]}
mode = stat.S_IMODE(os.stat(sys.argv[1]).st_mode)
sys.exit(0 if eval(sys.argv[2]) else 1)
' "$1" "$2"; then
    echo "The exported document does not satisfy: $2" >&2
    return 1
  fi
}

# Print the outcome an import reported for one client; nothing when the report does not name it.
imported_client_outcome() {
  python3 -c '
import json, sys

for client in json.load(open(sys.argv[1]))["clients"]:
    if client["client_id"] == sys.argv[2]:
        print(client["outcome"])
' "${MANAGED_CLIENTS_EVIDENCE}" "$1"
}

# Carry the managed clients through a loss of the store with the owner Python client. A client with a supplied
# secret is exported with every other managed client, the etcd of the edges is emptied past the management
# API, and the import of the document brings the client back: it signs in with the secret it had on both
# edges. A pruning import of a document without the client then removes it, and the identifier stays taken
# for the grace period.
managed_transfer() {
  local id work document secret digest token status code=0
  id="e2e-managed-transfer-$(date +%s)"
  work="$(mktemp -d)"
  document="${work}/clients.json"
  secret="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
  digest="sha256:$(printf '%s' "${secret}" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')"

  mkdir -p "${ROOT_DIR}/.work"
  wait_for_managed_store connected 1
  create_secret_client "${id}" "${secret}" "Managed transfer client"

  clients_client export --file "${document}" || { show_managed_client_evidence; return 1; }
  expect_client_document "${document}" "mode == 0o600 and clients['${id}']['client_secret_digest'] == '${digest}' \
    and 'client_secret' not in clients['${id}'] and 'created_at' not in clients['${id}']"
  if grep -q "${secret}" "${document}" "${MANAGED_CLIENTS_EVIDENCE}" "${MANAGED_CLIENTS_EVIDENCE}.stderr"; then
    echo "The export carries a client secret." >&2
    return 1
  fi

  token="$(client_token "${CONFIG_CLIENT_ID}" "${CONFIG_CLIENT_SECRET}" "nauthilus:config_read")"
  status="$(client_api_status "${token}" GET "${EDGE_API_URLS[0]}/api/v1/identity/oidc/clients-export")"
  if [[ "${status}" != "403" ]]; then
    echo "A caller with the read scope got ${status} for the export, which carries digests; expected 403." >&2
    return 1
  fi

  echo "ok managed-client-export-carries-digests"

  # What a lost etcd leaves behind: no record at all, and instances that notice it through their watch.
  etcdctl del --prefix "/nauthilus/tenants/"
  wait_for_edges_metric managed_oidc_clients 0
  wait_for_client_secret "${id}" "${secret}" invalid_client

  clients_client import "${document}" --dry-run || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "answer['dry_run'] is True and answer['complete'] is True and answer['revision'] == 0"
  if [[ "$(imported_client_outcome "${id}")" != "created" || "$(client_secret_answer "${EDGE_API_URLS[0]}" "${id}" "${secret}")" != "invalid_client" ]]; then
    echo "The dry run of the import does not announce ${id} as created, or it created the client:" >&2
    show_managed_client_evidence
    return 1
  fi

  clients_client import "${document}" || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "answer['complete'] is True and answer['summary']['failed'] == 0 \
    and answer['summary']['created'] == len(answer['clients']) and answer['revision'] > 0"
  wait_for_client_secret "${id}" "${secret}" unauthorized_client

  # The reset left the history of the client behind; the client the import created starts a history of its own.
  clients_client history "${id}" || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "[version['operation'] for version in answer['versions']] == ['import']" || return 1

  clients_client import "${document}" --prune || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "answer['complete'] is True and answer['revision'] == 0 \
    and answer['summary']['unchanged'] == len(answer['clients'])"
  clients_client export --file "${work}/again.json" || { show_managed_client_evidence; return 1; }
  if ! cmp -s "${document}" "${work}/again.json"; then
    echo "The export after the import differs from the document that was imported." >&2
    return 1
  fi

  echo "ok managed-client-import-restores-after-reset"

  python3 -c '
import json, sys

document = json.load(open(sys.argv[1]))
clients = document["identity"]["oidc"]["clients"]
document["identity"]["oidc"]["clients"] = [client for client in clients if client["client_id"] != sys.argv[3]]
json.dump(document, open(sys.argv[2], "w"))
' "${document}" "${work}/without.json" "${id}"

  clients_client import "${work}/without.json" || { show_managed_client_evidence; return 1; }
  expect_managed_client_answer "answer['summary']['deleted'] == 0"
  if [[ "$(client_secret_answer "${EDGE_API_URLS[0]}" "${id}" "${secret}")" != "unauthorized_client" ]]; then
    echo "An import without --prune removed ${id}." >&2
    return 1
  fi

  clients_client import "${work}/without.json" --prune || { show_managed_client_evidence; return 1; }
  if [[ "$(imported_client_outcome "${id}")" != "deleted" ]]; then
    echo "The pruning import did not delete ${id}:" >&2
    show_managed_client_evidence
    return 1
  fi

  wait_for_client_secret "${id}" "${secret}" invalid_client

  # The identifier is taken for the grace period: the import of the first document stores the others and says so.
  clients_client import "${document}" || code=$?
  if [[ "${code}" != "9" || "$(imported_client_outcome "${id}")" != "failed" ]] ||
    ! grep -q "${id}: .*free at" "${MANAGED_CLIENTS_EVIDENCE}.stderr"; then
    echo "The import over a deleted client ended with ${code} and does not name ${id} as failed:" >&2
    show_managed_client_evidence
    return 1
  fi

  rm -rf "${work}"
  echo "ok managed-client-import-prune-reconciles"
}

# Remove the stack with its volumes. A paused container is released first, so that it can be stopped.
reset_stack() {
  unpause_etcd
  "${COMPOSE[@]}" down -v --remove-orphans
}

# Run the complete smoke sequence. Every step is a plain call, so errexit stays active inside it and the first
# failed check ends the run with its status: a step on the left of || would run on after a failed check and report
# only its last command.
smoke() {
  profile_check
  reset_stack
  prepare_pgo_capture
  up

  rpc_pre_browser
  redis_check
  browser
  clickhouse_events_check
  clickhouse_history_check
  diagnostics_check
  rpc_post_browser
  managed_clients
  managed_service_providers
  managed_lists
  managed_store
  managed_transfer
  plugin_reload
  config_control
  secret_references
  vault_references
  pgo_workload
}

# Reap local capture processes before removing the isolated Compose stack.
down() {
  cancel_pgo_capture
  reset_stack
}

command="${1:-}"
case "${command}" in
  prepare)
    prepare
    ;;
  profile-check)
    profile_check
    ;;
  build-image)
    build_image
    ;;
  up)
    up
    ;;
  rpc)
    rpc_pre_browser
    ;;
  redis-check)
    redis_check
    ;;
  browser)
    browser
    ;;
  managed-clients)
    managed_clients
    ;;
  managed-service-providers)
    managed_service_providers
    ;;
  managed-lists)
    managed_lists
    ;;
  managed-store)
    managed_store
    ;;
  managed-transfer)
    managed_transfer
    ;;
  plugin-reload)
    plugin_reload
    ;;
  config-control)
    config_control
    ;;
  secret-references)
    secret_references
    ;;
  vault-references)
    vault_references
    ;;
  clickhouse-events)
    clickhouse_events_check
    ;;
  clickhouse-history)
    clickhouse_history_check
    ;;
  diagnostics)
    diagnostics_check
    ;;
  smoke)
    smoke
    ;;
  down)
    down
    ;;
  ""|help|--help|-h)
    usage
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
