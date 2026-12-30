# Production configuration and security (Day 19)

How the Core is configured for production, what it refuses, and what the proxy and the
operator are responsible for. Agent-side deployment is in
[agents.md](agents.md#deployment-and-operations-day-17).

## `APP_ENV=production`

`APP_ENV` is `development` (the default), `test` or `production`. Any other value is
refused, so a typo such as `prod` cannot silently leave the checks off.

The Core image and the scheduler's systemd unit set `production`. **Set it yourself if
you deploy any other way**: without it, the checks below do not apply. The API logs a
warning at start-up when it is not in production mode.

Every Core process (API, maintenance scheduler, Alembic) refuses to start when a rule is
broken. All problems are listed at once, by setting name. Values are never printed.

| Setting | Rule in production |
| ------- | ------------------ |
| `DEBUG` | Must be false |
| `DB_ECHO` | Must be false (it logs SQL with its values) |
| `DATABASE_URL` | PostgreSQL, with `sslmode=verify-full`, `verify-ca` or `require`. Exempt: a loopback address or a Unix socket |
| `OPS_DATABASE_URL`, `MIGRATION_DATABASE_URL` | Same as `DATABASE_URL`, when set |
| `AUTH_ISSUER`, `AUTH_JWKS_URL` | `https://`, without credentials in the URL |
| `AGENT_MTLS_TRUSTED_PROXIES` | Addresses or networks no wider than /24 (IPv4) or /64 (IPv6) |
| `FORWARDED_ALLOW_IPS` | The same limits, and never `*`. Applies in **every** environment |

The API also requires `DATABASE_URL`, `AUTH_ISSUER`, `AUTH_AUDIENCE`, a key source
(`AUTH_JWKS_URL` or `AUTH_PUBLIC_KEY`), asymmetric `AUTH_ALGORITHMS` and valid agent header
names. The scheduler does not need these.

`DATABASE_URL` is the API's login (`dpdpa_app`). The scheduler and the admin commands use
`OPS_DATABASE_URL` (`dpdpa_ops`), and Alembic uses `MIGRATION_DATABASE_URL` (`dpdpa_owner`). Give
each process only its own setting. How to create the logins:
[database.md](database.md#database-logins-day-25).

Two settings are allowed but logged as a warning by the API:
* `sslmode=require` encrypts but does not check who the server is. Prefer
  `verify-full` with `sslrootcert`.
* An empty `AGENT_MTLS_TRUSTED_PROXIES` disables agent access (503). That is correct for an
  instance that serves only human users.

```
APP_ENV=production
DATABASE_URL=postgresql+psycopg://<user>:<password>@db.internal:5432/discovery?sslmode=verify-full&sslrootcert=/etc/dpdpa/db-ca.pem
AUTH_ISSUER=https://idp.example.com/realms/dpdpa
AUTH_AUDIENCE=dpdpa-core
AUTH_JWKS_URL=https://idp.example.com/realms/dpdpa/protocol/openid-connect/certs
AGENT_MTLS_TRUSTED_PROXIES=["10.0.5.10/32"]
LOG_FORMAT=json
```

## Running the API

```bash
python -m backend.api --host 0.0.0.0 --port 8000
```

* It exits with code 2 and one line on a configuration error (do not restart), and with
  code 1 if the server cannot start.
* It listens on `127.0.0.1` unless `--host` says otherwise. Only the proxies should be
  able to reach the port.
* It serves plain HTTP. TLS ends at the proxy, so the network between the proxy and the
  Core must be private.
* It runs one process. Run more instances for more capacity.

`uvicorn backend.api.main:app` still works and applies the same checks. It differs in
three ways: uvicorn trusts forwarding headers from local processes by default, prints its
first few lines in its own format, and shows a traceback (without values) on a
configuration error. The Core image turns off proxy headers for `uvicorn` too.

`/docs`, `/redoc` and `/openapi.json` are not served in production. To read the API
documentation, run the Core in development mode.

## Agent identity and forwarding headers

An agent is identified by the client certificate that the mTLS proxy verified and passed
in a header. The certificate is public, so that header is only worth something if it
really came from the proxy. The Core checks the address of the connecting peer.

**The vulnerability (fixed in Day 19).** A server that trusts `X-Forwarded-For` replaces
the peer address with the one in that header. With `FORWARDED_ALLOW_IPS=*`, or from the
Core's own host with uvicorn's defaults, a caller could name the proxy in
`X-Forwarded-For`, present any agent's public certificate, and act as that agent without
its private key.

**The fix** has three independent parts:
1. Agent endpoints refuse every request that carries `X-Forwarded-For` or `Forwarded`
   (`401`, logged as `reason=forwarded_request`). Servers rewrite the peer address only
   when such a header is present, so this holds however the server was started.
2. Proxy headers are off unless `FORWARDED_ALLOW_IPS` names the proxies.
3. `*` and broad networks are refused at start-up.

**What the proxy must do:**
* On the agent listener, require and verify the client certificate, overwrite both
  certificate headers, and remove `X-Forwarded-For` and `Forwarded`. If it sends them,
  agents get `401`.
* On any listener without client-certificate verification, block `/api/v1/agent/` and
  remove both certificate headers. This matters because the same Core process serves
  human and agent routes: a public listener on a trusted proxy address that passed these
  headers through would let anyone impersonate an agent. The Core cannot detect that.

Where possible, use different proxy addresses for the two listeners and list only the
agent one in `AGENT_MTLS_TRUSTED_PROXIES`.

```nginx
# Agents: a client certificate from the agent CA is mandatory.
server {
    listen 8443 ssl;
    ssl_certificate         /etc/nginx/tls/core.crt;
    ssl_certificate_key     /etc/nginx/tls/core.key;
    ssl_client_certificate  /etc/nginx/tls/agent-ca.crt;   # agent CA only
    ssl_crl                 /etc/nginx/tls/agent-ca.crl;
    ssl_verify_client       on;

    location /api/v1/agent/ {
        proxy_set_header X-Client-Verify $ssl_client_verify;        # overwrites client values
        proxy_set_header X-Client-Cert   $ssl_client_escaped_cert;
        proxy_set_header X-Forwarded-For "";                        # removed
        proxy_set_header Forwarded       "";
        proxy_pass http://core:8000;
    }
    location / { return 404; }
}

# Human users: bearer tokens, no agent routes.
server {
    listen 443 ssl;
    ssl_certificate         /etc/nginx/tls/core.crt;
    ssl_certificate_key     /etc/nginx/tls/core.key;

    location /api/v1/agent/ { return 404; }
    location / {
        proxy_set_header X-Client-Verify "";
        proxy_set_header X-Client-Cert   "";
        proxy_pass http://core:8000;
    }
}
```

## Health and readiness

Both endpoints need no authentication and return fixed keywords only.

| Endpoint | 200 | 503 |
| -------- | --- | --- |
| `GET /health` | `{"status":"ok"}`: the process answers and the database is reachable | `{"status":"unavailable"}` |
| `GET /ready` | `{"status":"ready","checks":{"database":"ok","schema":"ok"}}` | `"status":"not_ready"`, with `database` = `unavailable` / `unsafe_login` or `schema` = `outdated` / `unknown` |

* `outdated` means the database is not at this code's Alembic revision, or the API's
  database role cannot read `alembic_version` (it needs `SELECT`).
* `unsafe_login` (production only) means the API's login owns tables or can change or delete
  audit entries ([database.md](database.md#database-logins-day-25)).
* Use `/ready` for load balancers and deployment checks.
* **Do not use either as a liveness check that restarts the API.** Restarting does not
  repair a database, and every instance would restart at once. Use a TCP check or `GET /`.
* One database check runs at a time and its result is reused for 2 seconds, so these
  endpoints cannot be used to load the database. A check uses its own connection, outside
  the request pool, and gives up after about 3 seconds per connection attempt.
* Block both at the public listener if outsiders should not see service status.

**Changed in Day 19:** `/health` used to answer 200 without looking at the database.
Monitoring that relied on that must be reviewed.

## Logs

`LOG_LEVEL` and `LOG_FORMAT` (`text` or `json`) apply to the API, including uvicorn's
server and access logs, and to the maintenance scheduler. JSON lines carry
`"service":"core-api"`. Tracebacks are reduced to the exception class. Access log lines
include the client address and the request path with its query string.

## Before going live

- [ ] Agent CA, Core TLS certificate, identity provider and PostgreSQL with TLS exist.
- [ ] The Core port is reachable only from the proxies.
- [ ] `alembic upgrade head` has run and `/ready` answers 200.
- [ ] From outside, `/api/v1/agent/check-in` on the public listener answers 404.
- [ ] A request to the agent listener without a client certificate is refused.
- [ ] A direct request to the Core with forged certificate headers answers 401.
- [ ] `infrastructure/database/roles.sql` has run, and the API, the scheduler and Alembic each
      use their own login ([database.md](database.md#database-logins-day-25)).
- [ ] Each source account is read-only; the agent refuses any other
      ([agents.md](agents.md#source-material-credentials)).
- [ ] Rate limits are set at the proxy; the Core has none. The Core refuses bodies over 1 MiB;
      set a similar limit at the proxy.
- [ ] The maintenance scheduler runs. Without it, failed scans are neither retried nor closed.
- [ ] The identity provider issues the `assets:read` scope.
- [ ] Only administrators can run `python -m backend.admin` or read the database URLs.
- [ ] The agent's state directory is persistent and backed up.
- [ ] Table names of each source were reviewed for people's names before its first scan
      ([asset-inventory.md](asset-inventory.md#what-the-agent-sends)).
