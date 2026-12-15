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

- **Scope first:** the agent refuses to start if `scope` is empty or if any request URL is outside it, and
  re-checks the scope right before every single call.
- **Lab only:** `base_url` and every scope entry must be a lab address (10/8, 172.16/12, 192.168/16, 127/8,
  `localhost`, `*.local`, `*.lab`, `*.test`, `*.internal`). Public hosts are refused.
- **Safe methods by default:** GET, HEAD and OPTIONS only. POST/PUT/PATCH/DELETE need `--allow-destructive`
  (lab only, prints a warning). The method-override probe is a real POST on servers that ignore the header,
  so it runs only with `override_probe: true` **and** `--allow-destructive`.
- **Rate:** `delay_ms` 100..10000 (default 300), `max_requests` ≤ 300, `timeout_ms` 1000..30000 (default 8000);
  redirects are never followed.
- **Secrets:** role tokens come only from `.env` (gitignored) or the environment; they are never printed or
  stored. `--out` files are written with mode 600. With `--send` only the HTTP status is printed.

## Run

```bash
# in the os-lab VM, Juice Shop running on 192.168.56.10:3000
cp lab.config.example.json lab.config.json      # edit owners, paths and roles
cp .env.example .env                             # paste each role's token
node authdiff-agent.mjs --config lab.config.json --plan             # list the calls; sends NOTHING
node authdiff-agent.mjs --config lab.config.json --out run.json     # run against the lab, save the batch (inspect it, or upload it in the Mini App)
node authdiff-agent.mjs --config lab.config.json --send             # run, then sign and send to the Workers bot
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
With `verb_probe: true`, every GET is also tried as HEAD and OPTIONS; with `override_probe: true` and
`--allow-destructive` also as `POST` + `X-HTTP-Method-Override: GET`. Before sending, the batch is checked with
the bot's own raw validator (size cap included), so a batch the bot would refuse never leaves the VM.

## Signature

`X-AuthDiff-Signature = HMAC-SHA256(AUTHDIFF_AGENT_KEY, "<timestamp>.<nonce>.<adminId>.<sha256(body)>")`,
sent with `X-AuthDiff-Timestamp`, `X-AuthDiff-Nonce` (32 hex) and `X-AuthDiff-Admin`. The Workers bot refuses
stale (> 300 s), replayed or unsigned batches. Telegram Serverless has no secrets, so there you upload the
`--out` file in the Mini App instead.
