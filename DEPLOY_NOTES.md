# RP Redeemer Bot — Deploy Notes (Render)

## Environment variables (names only — set values in the Render dashboard)

Required:

- `RP_BOT_TOKEN` — the @dicordnitrolinks_bot token (from @BotFather).
  Falls back to `BOT_TOKEN` in config.env if unset.
- `RP_ADMIN_IDS` — comma-separated Telegram user ids of the owner/admins

## SQLite → Postgres migration: PENDING

This bot uses SQLite today (`accounts.py`, `sqlite3`,
`bulk_accounts.db` for the checked-account store). The checker bot
needed no migration (it keeps no state), but this bot does. Before
this worker can run on Render for real:

1. Port the SQLite store to Postgres (psycopg adapter; `?` → `%s`,
   `INSERT OR REPLACE` → `ON CONFLICT`, `AUTOINCREMENT` → `IDENTITY`).
2. Point it at the shared `nexa-db` PostgreSQL (already live on
   Render) via `DATABASE_URL` — do NOT create a second Postgres.
3. Migrate the existing `bulk_accounts.db` data (one-off dump / `COPY`).
4. Add the missing local modules (see `README.md` known gaps).

## Worker

- Type: Background Worker `rp-redeemer`, plan starter ($7/mo)
- Build: `pip install -r requirements.txt`
- Start: `python rp_bot.py`
- No database is declared in `render.yaml` (uses shared `nexa-db` later).

## Notes

- Cookies only, no email:password login — the bot rejects
  email:password uploads by design.
- Redemption needs a CETO cookie minted by a real browser session;
  see the workspace docs before expecting live redeems from Render.
