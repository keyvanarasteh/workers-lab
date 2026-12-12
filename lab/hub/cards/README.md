# Group message cards: brief for the image designer

The hub posts to the `workers-lab` group. This is every message type, the values ("props") each one can have, and the
templates to draw. Sample values for every prop are in [`cards.json`](cards.json). Nothing renders these images yet.

## Message types

| Type | Topic | When | Sent today | Template |
|:--|:--|:--|:--|:--|
| `pr_opened` | PRs & CI | pull request `opened` or `reopened` | yes, silent | `pr.svg` |
| `pr_updated` | PRs & CI | `synchronize` (new commits), `edited`, `ready_for_review`, `converted_to_draft` | yes, silent | `pr.svg` |
| `pr_closed` | PRs & CI | `closed` without merging | yes, silent | `pr.svg` |
| `reservation` | PRs & CI | any of the above when the title starts with `reserve:` | yes, as a PR post | `reservation.svg` |
| `pr_other` | PRs & CI | every other action: `labeled`, `unlabeled`, `assigned`, `unassigned`, `review_requested`, `review_request_removed`, `locked`, `unlocked`, `enqueued`, `dequeued`, `auto_merge_enabled`, `auto_merge_disabled`, `milestoned`, `demilestoned`, and any GitHub adds later | yes, silent | `pr.svg` |
| `pr_merged` | Showcase | `closed` and merged, not by a bot account | yes, silent | `showcase.svg` |
| `daily_digest` | Announcements | cron, 09:00 UTC | yes, with sound | `digest.svg` |
| `security_alert` | Security | new CISA KEV advisory | yes, with sound | `alert.svg` |
| `announcement` | any | `/announce`, free text | yes, with sound | none |
| `ci_result` | PRs & CI | `check_suite` completed | **no**: the event arrives and is ignored | `ci.svg` |

Pull requests from bot accounts (Dependabot, Renovate) post nothing when merged or updated.

## Props

"Max" is the longest value the image must fit; the sender cuts longer values and ends them with `…`. A prop marked
optional can be missing: the template must still look complete without it.

### `pr.svg`, `reservation.svg`, `showcase.svg`

| Prop | Meaning | Max | Optional | Used in today's text |
|:--|:--|:--|:--|:--|
| `kind_label` | OPENED, UPDATED, CLOSED, MERGED, RESERVED | 10 | no | partly (action) |
| `number` | pull request number, without `#` | 5 | no | yes |
| `title_line1`, `title_line2` | the title, split by the sender | 38 each | line 2 | yes |
| `author` | GitHub login, without `@` | 39 | no | yes |
| `task_id` | `WRK-00`…`WRK-30`, `WPT-01`…`WPT-20` | 6 | yes | showcase |
| `bot_slug` | folder under `bots/` | 40 | yes | showcase |
| `files_changed`, `additions`, `deletions` | size of the change | 6 each | yes | showcase |
| `commits` | commit count | 4 | yes | no |
| `head_branch`, `base_branch` | branch names | 40 each | yes | no |
| `is_draft` | show a DRAFT mark | flag | yes | no |
| `labels` | up to 3 label names | 20 each | yes | no |
| `date` | `12 Dec 2026`, UTC | 11 | no | no |

### `ci.svg` (not sent yet)

`conclusion` (PASSED, FAILED, CANCELLED, TIMED OUT, OTHER), `number` (optional), `head_branch`, `short_sha` (7),
`app_name` (30), `date`.

### `digest.svg`

`date`, `free_tasks`, `taken_tasks`, `total_tasks` (2 digits each).

### `alert.svg`

`cve_id` (20), `source` (20), `cvss` (`9.8`, optional), `title_line1`, `title_line2` (38 each), `published` (optional).

## Caption (text under the image)

Long or clickable parts stay out of the image and go in the caption (1,024 characters):

- pull request types: the PR link and title;
- `pr_merged`: also the summary (up to 6 lines) and the proof video link;
- `security_alert`: the advisory link and full title.

A merged PR with its own screenshots or videos sends an album: the card first, then up to 9 of them.

## What to deliver

- One SVG per template above, 1280 × 640, with `{{prop}}` placeholders inside `<text>` elements (not outlined paths).
- SVG does not wrap text: one placeholder per line, sized for its "Max" with a wide font.
- A font with Turkish letters (`ğ ş ı İ ç ö ü`), embedded or named; no emoji inside the image.
- Keep 64 px margins and readable text at phone width: the image is shown about 380 px wide.
- Colour must not be the only difference between PASSED and FAILED, or OPENED and CLOSED: keep the word.
- For each template, a preview PNG filled with the sample values from `cards.json`.

## Before images can be sent (not for the designer)

Telegram does not accept SVG as a photo, so a PNG has to be rendered. Rendering in the hub Worker does not fit the
free plan's 10 ms CPU. A GitHub Actions job can render and send the pull request and CI cards; the digest and alert
cards need a decision of their own.
