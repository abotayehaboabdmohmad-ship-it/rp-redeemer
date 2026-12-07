# RP Redeemer Bot

Microsoft Rewards redeemer bot (@dicordnitrolinks_bot): cookie-based
gift-card redemption — admin-only, cookies only (no email:password
login). Accepts a cookie file, checks the Rewards balance/catalog,
and redeems via the rewards.bing.com backend.

## Status: NOT YET DEPLOYABLE — minimal file set

This repo currently holds only the core files, uploaded as a first
step toward a Render deployment. **It will not run as-is** — see the
known gaps below. The SQLite → Postgres migration is still pending
(`DEPLOY_NOTES.md`).

## Files

- `rp_bot.py` — the Telegram bot (cookie intake, check, redeem)
- `microsoft.py` — Rewards backend (balance, catalog, placeOrder,
  CETO handling)
- `requirements.txt` — Python dependencies
- `render.yaml` — Render Blueprint (Background Worker `rp-redeemer`)
- `DEPLOY_NOTES.md` — env vars the worker needs + migration status

## Known gaps (missing local modules — do NOT silently break imports)

`rp_bot.py` imports these local modules, which are NOT in this repo
yet (they live in the private workspace and are uploaded in a later
step, after a secret review):

- `accounts`, `cooldown`, `gate`, `inboxer`, `checker`, `menu`,
  `premium_emoji`, `promo_puller`, `puller`, `redeem`,
  `substrate_viewer`, `xbox_validate`

`microsoft.py` additionally imports these local modules:

- `accounts`, `captcha`, `sapphire`

Until those modules are added, `python rp_bot.py` fails at import
time with `ModuleNotFoundError`. That is expected at this stage —
do not "fix" it by committing the local files without a secret review.

## Secrets

No token, password, cookie, key, or session file is in this repo.
All secrets are Render environment variables (see `DEPLOY_NOTES.md`).
