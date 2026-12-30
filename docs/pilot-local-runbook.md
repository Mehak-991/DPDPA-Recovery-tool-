# Asset inventory pilot: local runbook (Day 21)

How to run the pilot end to end on one Windows computer: Core and database on the Windows
PostgreSQL (`127.0.0.1:5432/discovery`), agent on the same computer. For what the pilot does, see
[asset-inventory.md](asset-inventory.md). What a staging system needs beyond this is
[at the end](#what-staging-still-needs).

All commands are for PowerShell, from the project folder. Files with keys go outside the
repository, in the folder `$P`. Set these in **every** window:

```powershell
$P  = "$env:LOCALAPPDATA\dpdpa-pilot"
$py = ".\.venv\Scripts\python.exe"
New-Item -ItemType Directory -Force $P, "$P\state" | Out-Null
```

Contents: [before you start](#before-you-start) · [1. tenant and source](#1-tenant-and-data-source) ·
[2. scheduler](#2-maintenance-scheduler) · [3. first scan](#3-first-scan) ·
[clean up](#clean-up) · [.env and Docker](#env-and-docker) ·
[staging](#what-staging-still-needs)

## Before you start

- [ ] `& $py -m alembic current` prints `4c1e7a90d2f6 (head)`.
- [ ] You know the host, port and database name of the source to scan.
- [ ] Its administrator has created a [reader account](#reader-account).
- [ ] Someone looked through its table names. People's names in table names are **not** detected
      and would be stored in the Core.

### Reader account

Discovery only lists tables and views, so the account needs **no right to read rows**. An account
that can change data is refused: the scan fails with `authorization` / `write_access`.

PostgreSQL: permission to connect is enough.

```sql
CREATE ROLE dpdpa_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT CONNECT ON DATABASE <database> TO dpdpa_reader;
-- then set the password in psql with:  \password dpdpa_reader
```

MySQL: tables are visible only to accounts with some right on them. `REFERENCES` is enough and
gives no access to rows.

```sql
CREATE USER 'dpdpa_reader'@'<agent host>' IDENTIFIED BY '<password>';
GRANT REFERENCES ON <database>.* TO 'dpdpa_reader'@'<agent host>';
```

## 1. Tenant and data source

Needs no running service, only the database. Never type a password into these commands.

```powershell
& $py -m backend.admin tenant create --name "<organisation>"
& $py -m backend.admin tenant list
$tenant = "<tenant id printed above>"

# PostgreSQL source
& $py -m backend.admin source add --tenant $tenant --name "<source name>" --type postgresql --environment test
# or MySQL source
& $py -m backend.admin source add --tenant $tenant --name "<source name>" --type mysql --environment test

& $py -m backend.admin source list --tenant $tenant
$source = "<data source id printed above>"
```

* `--environment` is `production`, `staging`, `development` or `test`. `--region` and
  `--vault-ref` are optional.
* **Names and types cannot be changed or deleted later**; there is no command for it. If your
  identity provider already has an id for the organisation, pass it with `--id` when you create
  the tenant.
* Exit code 0 means done, 3 refused (the message says why), 4 database not reachable or not
  migrated.

`source add` prints an entry for the agent's sources file. Save it as `$P\sources.json`, replace each
`CHANGE-ME`, and check two fields:

* `sslmode` (PostgreSQL): the template says `verify-full`. A server without TLS refuses that. Use
  `"disable"` **only** when the source is on the same computer as the agent.
* `schemas` (optional), for example `["public", "sales"]`. Without it, only the default schema is
  listed: `public` for PostgreSQL, the named database for MySQL.

The file must not contain a password. It names an environment variable (`password_env`) that you
set in the agent's window in [step 3](#3-first-scan).

## 2. Maintenance scheduler

It retries and closes failed scans, so keep it running during a pilot. It uses `DATABASE_URL` from
`.env`, which must point to port 5432. In its own window:

```powershell
$env:MAINTENANCE_STATUS_FILE = "$P\scheduler-status.json"
& $py -m backend.agent_gateway.maintenance --loop
```

* Expected: `Database ready (PostgreSQL, schema at head)`, then `Maintenance scheduler started`.
  After that it only logs when something changes; set `$env:LOG_LEVEL = "DEBUG"` to see each pass.
* **Check it** from another window, with the same `MAINTENANCE_STATUS_FILE`:
  `& $py -m backend.agent_gateway.maintenance --health-check` prints `healthy: state running`.
* **Stop it** with Ctrl+C. On Windows that takes effect at the end of the current wait, so allow up
  to 30 seconds.
* **Do not use the Compose service** `maintenance-scheduler` here. It always connects to the Docker
  PostgreSQL, never to the Windows one.
* There is no Windows service. It stops when the window closes or you sign out.

## 3. First scan

The API accepts agents only through a proxy that checks their certificate, and operators only
with a signed token. Locally, nginx in Docker is the proxy, and a key you create stands in for the
identity provider. **This is for a single computer only:** whoever holds `operator.key` can act as
any user of any tenant, and every program on the computer counts as the trusted proxy.

### 3a. Certificates and keys (once)

```powershell
$openssl = "C:\Program Files\Git\mingw64\bin\openssl.exe"
$env:OPENSSL_CONF = "C:\Program Files\Git\mingw64\etc\ssl\openssl.cnf"
$ec = "ec_paramgen_curve:P-256"

# CA for agents, TLS certificate of the proxy, agent certificate
& $openssl req -x509 -newkey ec -pkeyopt $ec -noenc -days 90 -subj '/CN=DPDPA local agent CA' -keyout "$P\agent-ca.key" -out "$P\agent-ca.crt"
& $openssl req -x509 -newkey ec -pkeyopt $ec -noenc -days 90 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -keyout "$P\core.key" -out "$P\core.crt"
& $openssl req -newkey ec -pkeyopt $ec -noenc -subj '/CN=pilot-agent' -keyout "$P\agent.key" -out "$P\agent.csr"
'basicConstraints=critical,CA:FALSE', 'extendedKeyUsage=clientAuth' | Set-Content -Encoding ascii "$P\agent.ext"
& $openssl x509 -req -in "$P\agent.csr" -CA "$P\agent-ca.crt" -CAkey "$P\agent-ca.key" -CAcreateserial -days 90 -extfile "$P\agent.ext" -out "$P\agent.crt"

# Key that signs operator tokens
& $openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$P\operator.key"
& $openssl pkey -in "$P\operator.key" -pubout -out "$P\operator.pub"

& $openssl verify -CAfile "$P\agent-ca.crt" "$P\agent.crt"     # must end with: OK
```

### 3b. Proxy

```powershell
@'
events {}
http {
  access_log off;
  server {
    listen 8443 ssl;
    ssl_certificate        /pki/core.crt;
    ssl_certificate_key    /pki/core.key;
    ssl_client_certificate /pki/agent-ca.crt;
    ssl_verify_client      on;
    client_max_body_size   1m;
    location /api/v1/agent/ {
      proxy_set_header X-Client-Verify $ssl_client_verify;
      proxy_set_header X-Client-Cert   $ssl_client_escaped_cert;
      proxy_set_header X-Forwarded-For "";
      proxy_set_header Forwarded       "";
      proxy_pass http://host.docker.internal:8000;
    }
    location / { return 404; }
  }
}
'@ | Set-Content -Encoding ascii "$P\nginx.conf"

docker run -d --rm --name dpdpa-pilot-proxy -p 127.0.0.1:8443:8443 `
  -v "${P}\nginx.conf:/etc/nginx/nginx.conf:ro" -v "${P}\core.crt:/pki/core.crt:ro" `
  -v "${P}\core.key:/pki/core.key:ro" -v "${P}\agent-ca.crt:/pki/agent-ca.crt:ro" nginx:1.30-alpine
```

### 3c. API (own window)

These settings apply to this window only; `.env` stays as it is.

```powershell
$env:AUTH_ISSUER = "https://local-pilot.invalid"
$env:AUTH_AUDIENCE = "dpdpa-core"
$env:AUTH_PUBLIC_KEY = Get-Content -Raw "$P\operator.pub"
$env:AGENT_MTLS_TRUSTED_PROXIES = '["127.0.0.1/32"]'
& $py -m backend.api
```

Check from another window: `Invoke-RestMethod http://127.0.0.1:8000/ready` shows `ready`.

### 3d. Register the agent (operator window)

Two different people must register and approve an agent. Set `$tenant` and `$source` from step 1.

```powershell
function New-OperatorToken($User, $Tenant, $Scopes) {
  & $py -c "import jwt,sys,time; n=int(time.time()); print(jwt.encode({'iss':'https://local-pilot.invalid','aud':'dpdpa-core','sub':sys.argv[2],'tenant_id':sys.argv[3],'scope':sys.argv[4],'iat':n,'exp':n+3600}, open(sys.argv[1]).read(), algorithm='RS256'))" "$P\operator.key" $User $Tenant $Scopes
}
$api = "http://127.0.0.1:8000/api/v1"
$a = @{ Authorization = "Bearer $(New-OperatorToken 'operator-a' $tenant 'agents:read agents:write scans:read scans:write tasks:read assets:read')" }
$b = @{ Authorization = "Bearer $(New-OperatorToken 'operator-b' $tenant 'agents:read agents:approve')" }

$body = @{ name = "pilot-agent"; certificate_pem = [IO.File]::ReadAllText("$P\agent.crt") } | ConvertTo-Json
$agent = Invoke-RestMethod -Method Post "$api/agents" -Headers $a -ContentType application/json -Body $body
Invoke-RestMethod -Method Post "$api/agents/$($agent.id)/approve"  -Headers $b
Invoke-RestMethod -Method Post "$api/agents/$($agent.id)/activate" -Headers $b
```

Tokens last one hour. After a `401`, run the two lines that set `$a` and `$b` again.

### 3e. Create and start the scan (operator window)

```powershell
$scan = Invoke-RestMethod -Method Post "$api/scans" -Headers $a -ContentType application/json -Body (@{ source_id = $source } | ConvertTo-Json)
Invoke-RestMethod -Method Post "$api/scans/$($scan.scan.id)/start" -Headers $a
```

### 3f. Run the agent (own window)

Take the name of the password variable from `password_env` in `$P\sources.json`.

```powershell
$env:DPDPA_AGENT_CORE_URL     = "https://localhost:8443"
$env:DPDPA_AGENT_CLIENT_CERT  = "$P\agent.crt"
$env:DPDPA_AGENT_CLIENT_KEY   = "$P\agent.key"
$env:DPDPA_AGENT_CA_BUNDLE    = "$P\core.crt"
$env:DPDPA_AGENT_SOURCES_FILE = "$P\sources.json"
$env:DPDPA_AGENT_STATE_DIR    = "$P\state"
$env:DPDPA_AGENT_STATUS_FILE  = "$P\agent-status.json"

$secret = Read-Host "Source password" -AsSecureString
$env:DPDPA_SRC_XXXXXXXX_PASSWORD = [Net.NetworkCredential]::new("", $secret).Password

& $py -m agent.runtime --once      # one task, then exit; without --once it keeps running
```

Exit code 0 is normal, 2 a configuration error (the message names the setting), 3 means the Core
refused the agent: not registered, not approved or not active.

**Check it** while it runs without `--once`: in another window, set the same
`DPDPA_AGENT_STATUS_FILE` and run `& $py -m agent.runtime --health-check`. It prints
`healthy: state running`. After `--once` it reports `unhealthy`, because the agent has stopped.

### 3g. Check the result (operator window)

```powershell
(Invoke-RestMethod "$api/scans/$($scan.scan.id)" -Headers $a).status                      # completed
$inventory = Invoke-RestMethod "$api/data-sources/$source/assets" -Headers $a
$inventory.total
$inventory.items | Format-Table path, asset_type, last_seen_at
```

- [ ] The scan is `completed`.
- [ ] `total` equals the number of tables in the source.
- [ ] No path contains personal data. A name such as `public.~1f0c9a7b22d4e6f8` was replaced on
      purpose.
- [ ] A second scan after adding a table lists the new table.
- [ ] A scan with a wrong source password ends as `failed` with `authentication` after the next
      scheduler pass. This proves that the scheduler works.

| Symptom | Likely cause |
| ------- | ------------ |
| `401` for the operator | the token expired, or `operator.key` and `AUTH_PUBLIC_KEY` do not match |
| `403` for the operator | the tenant does not exist, or a scope is missing |
| `503` | the settings of step 3c are missing in the API's window |
| scan stays `pending` | it was not started (3e) |
| scan stays `running` | the agent has not run, or the scheduler is not running |
| scan stays `running` after the agent was stopped or lost its connection | normal for some minutes: the task is taken back when its lease ends (5 minutes) and retried 1 minute later. Keep the scheduler and an agent running |
| the scan fails with `write_access` | the source account can change data; use a [reader account](#reader-account) |
| `409 source_scan_in_progress` | another scan of this source is still open; wait for it or cancel it |
| `credentials_secret_missing` | the password variable is not set in the agent's window |
| `credentials_unknown_source` | the source id is not in `sources.json` |

## Clean up

Stop the agent, API and scheduler with Ctrl+C, then run `docker stop dpdpa-pilot-proxy`. Keep
`$P\state`: with a new key, replaced names change and their tables appear as missing and new. The
other files in `$P` can be created again, but a new agent certificate must be registered as a new
agent.

## `.env` and Docker

| Setting | Used by |
| ------- | ------- |
| `DATABASE_URL` | the API, scheduler, admin commands and Alembic when started directly. Points to the Windows PostgreSQL |
| `POSTGRES_USER`, `_PASSWORD`, `_DB`, `_HOST_PORT` | Docker Compose only |

* `POSTGRES_PASSWORD` changes no password on either server. The Windows server does not know the
  variable. The Docker server read it once, when its data volume was created.
* Compose stops with an error when `POSTGRES_PASSWORD` is empty, so replace the value instead of
  deleting the line.
* When a `POSTGRES_*` value differs from the one the container was started with, the next
  `docker compose up` recreates the Docker PostgreSQL container. Its data volume and old password
  stay.
* The Compose services log in with `POSTGRES_PASSWORD`, so they can use the Docker database only if
  the value is that server's original password.

## What staging still needs

| Needed | Why | Local stand-in |
| ------ | --- | -------------- |
| Linux host for the Core | API and scheduler as supervised services. The scheduler has a systemd unit and image; the API needs a service definition | open windows |
| PostgreSQL 18 with TLS, own login, backups and a tested restore | `APP_ENV=production` refuses a remote database without TLS | Windows PostgreSQL without TLS |
| Identity provider (OIDC) | issues operator tokens with `tenant_id` (UUID) and the scopes, among them `assets:read`; at least two users | `operator.key` |
| Certificate authority for agents | issues and revokes client certificates (`clientAuth`) | `agent-ca.key` |
| DNS name and TLS certificate for the Core | agents verify the host name | `localhost` certificate |
| Reverse proxy, two listeners | one checks agent certificates; the other serves operators and blocks `/api/v1/agent/`. Rate limits belong here | nginx container |
| Network rules | the Core port is reachable only from the proxy, the database only from the Core, the source only from the agent | loopback |
| Agent host next to the source | outbound HTTPS to the Core; a persistent, backed-up state directory | same computer |
| Secret storage | `DATABASE_URL`, source passwords and private keys, readable by one service each | environment variables |
| Monitoring | alerts on `/ready`, both health checks and certificate expiry | manual checks |
| Separate database logins | the application cannot alter audit rows, and row-level security takes effect ([database.md](database.md#database-logins-day-25)) | one login for everything, unless `roles.sql` was run |

Settings, proxy configuration and the go-live checklist are in
[production-configuration.md](production-configuration.md#before-going-live).
