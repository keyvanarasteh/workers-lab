# AuthDiff local agent (os-lab only)

The agent is the **only** part of AuthDiff that talks to a target. It runs inside your own os-lab VM and
replays a request list once per role against **your own lab application** (OWASP Juice Shop in Docker).
The cloud bots never send a request to any target.

## What leaves the VM

For every answer, only: status code, body length, JSON key **names**, SHA-256 of the canonical body,
a "denied" hint and the **names** of sensitive keys that appeared. No body, no value, no header, no token.
Before sending, the agent runs the bot's own validator (`../tgcloud/tgcloud/lib/batch.js`) on the batch,
so a batch the bot would refuse is never sent.

## Safety rules built in

- **Scope first:** the agent refuses to start if `scope` is empty or if any request URL is outside it.
- **Safe methods by default:** GET, HEAD and OPTIONS only. PUT/PATCH/DELETE/POST need `--allow-destructive`
  (lab only, prints a warning). The verb-override probe is a POST that asks for GET, so it is allowed.
- **Rate:** `delay_ms` between calls (default 300 ms), `max_requests` cap (default 300), `timeout_ms` per call.
- **Secrets:** role tokens come only from `.env` (gitignored) or the environment; they are never printed or stored.

## Run

```bash
# in the os-lab VM, Juice Shop running on 192.168.56.10:3000
cp lab.config.example.json lab.config.json      # edit owners, paths and roles
cp .env.example .env                             # paste each role's token
node authdiff-agent.mjs --config lab.config.json --dry-run          # see exactly what would leave the VM
node authdiff-agent.mjs --config lab.config.json --out run.json     # save the batch (upload it in the Mini App)
node authdiff-agent.mjs --config lab.config.json --send             # sign and send to the Workers bot
```

## Request list

| Field | Meaning |
|---|---|
| `req` | Unique id of the request (letters, digits, `_ . -`) |
| `path` / `path_template` | Real path (`/rest/basket/1`) and its pattern (`/rest/basket/{id}`) |
| `owner` | Role that owns the object; other roles must be refused (BOLA check) |
| `admin_only` | Only admin roles may succeed (BFLA check) |
| `public` | Everybody may read it (skipped unless it leaks sensitive keys) |
| `self` | The answer is the caller's own data, e.g. `/rest/user/whoami` |

A request is at most one of `owner`, `admin_only`, `public`, `self`.
With `verb_probe: true`, every GET is also tried as HEAD, OPTIONS and `POST` + `X-HTTP-Method-Override: GET`.

## Signature

`X-AuthDiff-Signature = HMAC-SHA256(AUTHDIFF_AGENT_KEY, "<timestamp>.<nonce>.<adminId>.<sha256(body)>")`,
sent with `X-AuthDiff-Timestamp`, `X-AuthDiff-Nonce` (32 hex) and `X-AuthDiff-Admin`. The Workers bot refuses
stale (> 300 s), replayed or unsigned batches. Telegram Serverless has no secrets, so there you upload the
`--out` file in the Mini App instead.
