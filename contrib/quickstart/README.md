# Nauthilus quickstart

This directory starts Nauthilus with Valkey and an OpenLDAP server that holds one demo user.
You need Docker with the Compose plugin.

```bash
docker compose up -d --wait
```

Then ask Nauthilus to check a login, the way a mail server or a web app would:

```bash
curl -i -u quickstart:quickstart-secret http://127.0.0.1:9080/api/v1/auth/json \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"alice-secret","client_ip":"192.0.2.10","protocol":"imap"}'
```

The answer is `HTTP/1.1 200 OK` with `Auth-Status: OK` and Alice's LDAP attributes as JSON.
With a wrong password, Nauthilus answers `HTTP/1.1 403 Forbidden` and `Auth-Status: Invalid login or password`.

`./smoke-test.sh` runs both checks. `docker compose down` stops the demo.

## What is in here

| File | Purpose |
|---|---|
| `docker-compose.yml` | Nauthilus, Valkey and OpenLDAP. Nauthilus listens on `127.0.0.1:9080` only. |
| `nauthilus.yml` | The Nauthilus configuration: the HTTP listener, Valkey, a scoped API credential and the LDAP backend. |
| `openldap/bootstrap/20-quickstart-user.ldif` | The demo user `alice` with the password `alice-secret`. |
| `smoke-test.sh` | One login that must succeed and one that must fail. |

Every password in these files is public. Use this setup to try Nauthilus on your own machine, not as a production template.

## Next steps

- Getting started: https://nauthilus.org/docs/about/getting-started
- Connect a mail server: https://nauthilus.org/docs/guides/tutorial-mail-infrastructure
- Write authentication policies: https://nauthilus.org/docs/configuration/auth-policy

To try another Nauthilus image, set `NAUTHILUS_IMAGE`, for example
`NAUTHILUS_IMAGE=ghcr.io/croessner/nauthilus:v4.2.4 docker compose up -d --wait`.
