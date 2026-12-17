---
name: bgt207-workers-lab
description: Step-by-step assistant skill for BGT207 (Firewall Solutions) students working on the workers-lab final project (40% of final grade + up to +12 bonus). Guides AI agents to fork/clone keyvanarasteh/workers-lab, analyze the pre-built engines, reserve a vision-first or WRK-01..14 task, build both Cloudflare Workers and Telegram Serverless halves, verify security/tests, and submit the final PR.
---

# BGT207 Final Project Guide — `workers-lab`

Use this skill whenever helping a **BGT207 (Güvenlik Duvarı Çözümleri / Firewall Solutions)** student build, test, and submit their `workers-lab` final project.

## 1. Grading, Bonus & Deadlines

- **Weight:** **40% of final grade (40 points)** from one merged/reviewed PR in `keyvanarasteh/workers-lab`:
  - **20 points:** Cloudflare Workers half (`workers/`)
  - **20 points:** Telegram Serverless (`tgcloud/`) half
  - **Both halves are mandatory.** Leaving either half missing gives **0** for that 20-point half.
- **Bonus Points:**
  - **Up to +10 bonus points:** Strong original **Vision**, high PR/code quality, and **early submission**.
  - **+2 extra bonus points:** Starring `https://github.com/keyvanarasteh/workers-lab` on GitHub (also strengthens your CV/portfolio when showcasing this open-source project later).
- **Deadlines:**
  - **Reservation & Idea (`reserve:` PR):** **14 Aralık 2026 Pazartesi, 23:59**
  - **Final PR (Code + 3–5 min Proof Video):** **17 Aralık 2026 Perşembe, 23:59**
- **Dual-enrollment rule:** Students taking both **BGT207** and **MYO062** MUST propose **two distinct ideas** and open **two separate PRs** (`WRK-xx` for BGT207, `WPT-xx` for MYO062).

## 2. Step 1 — Fork, Clone & Analyze Before Coding

1. **Fork & Clone:**
   - Fork `https://github.com/keyvanarasteh/workers-lab` to the student's GitHub account.
   - Clone the fork locally and add `upstream`:
     ```bash
     git clone https://github.com/<student-github>/workers-lab.git
     cd workers-lab
     git remote add upstream https://github.com/keyvanarasteh/workers-lab.git
     npm install
     ```
2. **Mandatory Reading (Do Not Skip):**
   - `AGENTS.md` — repo rules, protected paths (`lab/` is instructor-only; student PRs must NOT touch `lab/`).
   - `CONTRIBUTING.md` — Turkish & English submission rules and rubric.
   - `tasks/TASKS.md` — available tasks and vision track.
   - `knowledge/` (`00` through `08`) — architecture, Cloudflare Workers, D1/KV/Queues/Cron, `tgcloud`, security.
   - `bots/rce-watch/` (`WRK-00`) — the instructor's reference model bot.
3. **Use the Pre-Built Engine (MANDATORY):**
   - The core infrastructure (`workers-engine/`, `workers-engine-tgcloud/`, and bot templates) is **already built**.
   - Students **MUST** build on top of these ready engines and templates instead of rewriting webhook verification, update de-duplication, routing, session state, `/privacy`, `/forget`, or rate-limiting from scratch.
   - Only add missing pieces or new shared helpers if the student's project genuinely needs a capability not yet in the engine.

## 3. Step 2 — Choose & Reserve Your Work (`reserve:` PR)

- **Priority #1 — Original Vision (`WRK-30` / Own Idea):** Propose a genuinely useful, multi-feature firewall/security serverless system (no trivial 10–100 LOC scripts).
- **Alternative — Catalog Tasks (`WRK-01`–`WRK-14`):** Check free slots in `tasks/TASKS.md` or via `@qworkersbot` (`/tasks`, `/status`). Never pick `WRK-00` (instructor example).
- **Create the Reservation PR:**
  - Branch: `git checkout -b reserve/<ID>`
  - Create `reservations/<ID>.json` following `reservations/_schema.json` (include **name and GitHub username only — NEVER student numbers / KVKK**).
  - Run `npm run validate` and open a PR titled `reserve: <ID> (<short title>)`.

## 4. Step 3 — Scaffold & Build Both Halves

1. **Scaffold:**
   ```bash
   git checkout -b feat/<slug>
   npm run new-bot -- <slug> --id <ID> --course BGT207
   ```
2. **Create Two Separate Telegram Bots via `@BotFather`:**
   - One bot token for **Cloudflare Workers** (`workers/`).
   - A **second, separate** bot token for **Telegram Serverless** (`tgcloud/`).
   - A single bot cannot point its webhook to both platforms simultaneously.
3. **Implement Cloudflare Workers (`bots/<slug>/workers/` — ≥ 3 serverless features):**
   - Reuse `@workers-lab/engine` (`createBot`, `onCommand`, `onCallback`, `guarded`, `adminOnly`, `UserError`, `/privacy`, `/forget`).
   - Include meaningful serverless features: D1 migrations & queries, KV caching/rate-limiting, Queue background jobs, Cron schedules, authenticated ingest/webhook endpoints, or Mini App API routes.
   - Include unit tests under `bots/<slug>/workers/tests/`.
4. **Implement Telegram Serverless (`bots/<slug>/tgcloud/` — ≥ 2 features):**
   - Implement `tgcloud/handlers/`, `tgcloud/schema.js`, `tgcloud/endpoints/`, `tgcloud/tasks/`, and Mini App UI using `workers-engine-tgcloud`.
   - Test with `tgcloud` CLI and verify `tgcloud status` shows webhook & static assets in sync.

## 5. Step 4 — Security, Tests & Proof Video

Run all checks before opening the final PR:
```bash
npm run check
npx wrangler deploy --dry-run -c bots/<slug>/workers/wrangler.jsonc
```
Verify:
- `npm run check` (`typecheck`, `test`, `validate`, `scan-secrets`) is **100% green**.
- **Zero secrets** anywhere in tracked files (no bot tokens, API keys, `.env`, `.dev.vars`, `.tgcloud/credentials.json`, or student numbers).
- **Zero edits** to protected paths (`lab/`, other students' `bots/`).
- **3–5 minute unlisted YouTube/Drive proof video** demonstrating:
  1. Both bots working live in Telegram (`workers/` and `tgcloud/`).
  2. A rejected / abuse / unauthorized input scenario (e.g., invalid token, rate limit, non-admin blocked).
  3. Cloudflare dashboard / logs and `tgcloud status`.
- Fill out `.github/PULL_REQUEST_TEMPLATE.md` ("How it works", architecture, video link, checklist) and submit early!

## 6. Community & Support

- **Hub Bot & Mini App:** `@qworkersbot` (`https://workers.qrofessor.com`)
- **Public Group:** `https://t.me/workers_lab`
- **Course Q&A:** BGT207 Telegram group → *Soru & Cevap* topic
- **Lesson Slides:** `https://keyvanarasteh.github.io/teaching/invisibles/`
