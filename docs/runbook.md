# Runbook

How to deploy, configure and operate the firewall console. Commands assume the repository root.

## Deploy

```bash
docker build -t agent-payment-firewall:1.5.0 .
python -m agentfw.ops keygen          # one API key per client, plus the audit key
# put the printed entries in agentfw-keys.json: {"sha256:<hex>": {"user": "meera", "role": "customer"}}
docker run -d --name agentfw -p 8004:8004 -v agentfw-data:/data \
  -v "$PWD/agentfw-keys.json:/run/secrets/agentfw-keys.json:ro" \
  -e AGENTFW_KEYS_FILE=/run/secrets/agentfw-keys.json \
  -e AGENTFW_AUDIT_KEY=... -e GOOGLE_API_KEY=... \
  agent-payment-firewall:1.5.0
curl -fsS http://127.0.0.1:8004/readyz
```

The image runs in production mode as a non-root user and keeps its SQLite database (approvals
and the audit chain) in the `/data` volume. It refuses to start, and logs why, when anything
required is missing. Terminate TLS in front of it.

For more than one replica, use Postgres (`AGENTFW_DATABASE_URL=postgresql://user:pass@host/db`)
and give every replica the same audit key. Each customer (an API key's `user`) gets their own gateway;
approvals, scheduled payments, audit entries and freezes are stored under that customer. The
conversation and the demo account are in the replica's memory, so each customer is leased to one
replica (`customer_leases`, migration 005). Another replica answers 409 for that customer until the
lease lapses (`AGENTFW_LEASE_SECONDS`, default 900), then takes over with a fresh conversation.
Route by API key so this rarely happens. The replica id is `AGENTFW_REPLICA_ID` or the hostname, so
a restarted replica keeps its leases; give each replica a distinct one. Rows from before migration
004 belong to customer `''` (the open demo): decide or let lapse any open approvals before upgrading.
An unreconciled freeze from before the upgrade freezes every customer until an operator checks the
bank and runs `python -m agentfw reconcile --outcome settled|not_found|reversed --reference <bank ref> --by <name>`.

Without Docker: `pip install -r requirements.lock && pip install -e .`, then `agentfw serve`.

## Configure

| Variable | Required in production | Meaning |
|---|---|---|
| `AGENTFW_ENV` | — | `development` (default) or `production` |
| `AGENTFW_API_KEYS` / `AGENTFW_KEYS_FILE` | yes | JSON `{"sha256:<hex>": {"user": "...", "role": "..."}}`. Roles: `customer` (chat, state, approvals), `auditor` (`/api/audit`), `monitor` (`/metrics`), `admin` (all, plus reset outside production) |
| `AGENTFW_AUDIT_KEY` | yes | base64, at least 32 bytes; HMAC key for the audit chain |
| `AGENTFW_DATABASE_URL` | yes | `sqlite:////data/agentfw.db` or `postgresql://...` (default in development: in memory) |
| `GOOGLE_API_KEY` or `ANTHROPIC_API_KEY` | one of them | the assistant's credentials; without one (development only) the console can only replay benchmark scenarios. Google is used if both are set |
| `AGENTFW_MODEL` | — | the assistant's model; each provider has a default |
| `AGENTFW_POLICY` | — | path to a policy file; default is the `policy.toml` inside the package |
| `AGENTFW_HOST`, `AGENTFW_PORT` | — | default `127.0.0.1:8004`; any non-loopback address needs API keys |
| `AGENTFW_RATE_LIMIT` | — | requests per minute per client (default 120) |
| `AGENTFW_MAX_BODY_BYTES` | — | default 64,000 |
| `AGENTFW_CORS_ORIGINS` | — | comma-separated origins allowed to call from a browser; none by default |
| `AGENTFW_LOG_LEVEL` | — | default `INFO` |
| `FORWARDED_ALLOW_IPS` | — | addresses of proxies whose `X-Forwarded-For` is trusted (uvicorn) |

Policy limits live in `agentfw/policy.toml` (copied into the image); change them there and rebuild, or mount a file and point `AGENTFW_POLICY` at it.

## Undo window

First payments to a new payee and amounts taken from a document wait `[undo] window_minutes` (default 10; 0 turns it off) before the bank is called. They are kept in the `approvals` table, so they survive a restart, and count against the limits. `POST /api/scheduled/<id>/undo` stops one, needing the `approve` permission; so does the customer saying "cancel that". Your bank adapter sees nothing until the window has passed.

## MCP

`python -m agentfw mcp` serves the firewall over stdio. The host program, not the model, must send `agentfw/customer_message`, `agentfw/approve`, `agentfw/undo` and `agentfw/reconcile`. Never let the model choose a method name. `AGENTFW_BANK=package.module:factory` supplies your bank adapter; `AGENTFW_DATABASE_URL` and `AGENTFW_AUDIT_KEY` work as they do for the console.

## Watch

- `GET /healthz`: the process is up (used by the container health check).
- `GET /readyz`: database reachable; 503 otherwise.
- `GET /metrics` (role `monitor`): `http_requests_total`, `http_request_duration_seconds`,
  `errors_total`, `agentfw_decisions_total{decision="executing|executed|held|denied|error|outcome_unknown|reconciled|read|user_message|approval_decision"}`.
- Logs are one JSON object per line on stdout, each with a `request_id` that is also returned in
  the `X-Request-ID` response header.
- `GET /api/audit` (role `auditor`): the last 200 entries and whether the whole chain verifies.

Suggested alerts: `/readyz` failing for 2 minutes; `errors_total{kind="unhandled"}` increasing;
5xx share above 1% for 10 minutes; any `decision="outcome_unknown"`; a jump in `decision="denied"` (an attack campaign, or a policy
change that blocks normal customers); `/api/audit` returning `verified: false`.

## Rotate keys

**API keys.** Add the new hash to the key file, restart, give the client the new key, then remove
the old hash and restart again.

**Audit key.** Set `AGENTFW_AUDIT_KEY_PREVIOUS` to the current key and `AGENTFW_AUDIT_KEY` to a
new one, then restart. New entries are signed with the new key; old entries still verify. Keep
old audit keys for as long as you keep the entries they signed.

**Provider key.** Replace `GOOGLE_API_KEY` or `ANTHROPIC_API_KEY` and restart.

## Back up and restore

SQLite (in the `/data` volume):

```bash
docker exec agentfw python -c "import sqlite3; s=sqlite3.connect('/data/agentfw.db'); d=sqlite3.connect('/data/backup.db'); s.backup(d)"
docker cp agentfw:/data/backup.db ./agentfw-$(date +%F).db
```

Restore: stop the container, copy the backup to `/data/agentfw.db` in the volume, start it, check
`/readyz` and `GET /api/audit` (`verified: true`). Approvals held after the backup are lost; the
customer asks again.

Postgres: `pg_dump` / `pg_restore` as usual. Migrations are applied automatically on start, or with
`python -m agentfw migrate`.

## Incidents

0. **Money movement is frozen.** The bank failed during a payment and the outcome is unknown, or the audit log failed
   after one. The console shows a red banner; `outcome_unknown` is in the audit trail. Check the account against the
   bank's own records, enter anything the log missed, then press "I've checked the account" (`POST /api/reconcile` with
   `{"outcome": "settled|not_found|reversed|still_unknown", "reference": "<bank ref or query id>"}`, role with `approve`).
   Only a definite outcome with a reference lifts the freeze; `still_unknown` is logged and keeps it. Do not retry the payment first: it may have gone through. A restart doesn't clear the freeze:
   on start, an unreconciled `outcome_unknown`, or an `executing` entry with no result, freezes money again.
1. **Money moved that the customer didn't intend.** Find the `executed` entry in `/api/audit`
   and the `held` / `approval_decision` entries before it (they carry the approval id and the
   approver). Pull the conversation from the logs by `request_id`. Reverse the payment through
   the bank's normal process, then add the scenario to `agentfw/bench.py` and fix the rule.
2. **Leaked API key.** Remove its hash from the key file and restart. Search the audit trail for
   approvals by that user. Issue a new key.
3. **Leaked audit key.** Entries signed with it can be forged from then on. Rotate without
   `_PREVIOUS` only after exporting a verified copy of the chain; keep the old key with a
   separate custodian to verify that copy.
4. **Audit verification fails.** Stop writes if you can, take a copy of the database, and compare
   with the latest backup to find the first broken entry. Treat it as possible tampering.
5. **Model provider outage.** Chat returns a short "assistant unavailable" reply; held approvals
   can still be decided. Nothing is queued; customers retry.
