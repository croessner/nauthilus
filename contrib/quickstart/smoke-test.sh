#!/bin/sh
# Checks the quickstart: one login that must succeed and one that must fail.
# Start the stack first with: docker compose up -d --wait
set -eu

url="${NAUTHILUS_URL:-http://127.0.0.1:9080}/api/v1/auth/json"

check() {
	login="$1"
	password="$2"
	want="$3"

	got=$(curl -sS -o /dev/null -w '%{http_code}' -u quickstart:quickstart-secret "$url" \
		-H 'Content-Type: application/json' \
		-d "{\"username\":\"$login\",\"password\":\"$password\",\"client_ip\":\"192.0.2.10\",\"protocol\":\"imap\"}")

	if [ "$got" != "$want" ]; then
		echo "FAIL: $login with password '$password' answered HTTP $got, expected $want" >&2
		exit 1
	fi

	echo "ok:   $login with password '$password' answered HTTP $got"
}

check alice alice-secret 200
check alice@example.org alice-secret 200
check alice wrong-password 403
