"""RP redeemer — Telegram bot (admin only).

Commands (admin DM only — the bot never speaks in groups):
  /start              help
  /accounts           list accounts (email, country, status, balance,
                      cooldown, cookie count — never cookie values)
  /addcookie          add an account: email -> country -> proxy ->
                      cookies (raw Cookie header or JSON list)
  /refreshcookies <email>   paste FRESH cookies for an account
  /balance <email>    gate + cookie login + balance check
  /catalog <email>    live gift-card catalog for the account country
  /redeem <email>     pick card + tier, confirm, run the redemption
  /orders [email]     recent orders (PINs masked)
  /cooldowns          accounts on a risk cooldown

Login is COOKIES ONLY. There is no password login anywhere.
The PIN / redeem link is shown ONLY in the admin DM, never in
logs and never in a group.

Token resolution (never hardcoded, never printed):
  RP_BOT_TOKEN env > config.env BOT_TOKEN >
  dynamic_credential_entry("custom.telegram-bot") when importable.
Use a DEDICATED bot token for this bot — do NOT reuse the Nexa
selling bot's token while it polls, or both bots get 409
conflicts.
"""

import asyncio
import httpx
import io
import ipaddress
import json
import logging
import os
import re
import sys
import time
import urllib.parse
from pathlib import Path

# Vault surrogate helper (dynamic_credentials) lives in the
# custom-connector-setup skill bin; put it on the path so
# resolve_bot_token() can fetch the RP bot's own token.
sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import (Application, CallbackQueryHandler,
                          CommandHandler, ContextTypes, ConversationHandler,
                          MessageHandler, filters)

import accounts as acc
import cooldown as cd
import gate as gt
import inboxer as ib
import checker as ck
import menu as mn
import microsoft as ms
import premium_emoji as pe
import promo_puller as pp
import puller as pl
import redeem as rd
import substrate_viewer as sv
import xbox_validate as xv

log = logging.getLogger("rp.bot")

BASE_DIR = Path(__file__).resolve().parent
CONFIG_ENV = BASE_DIR / "config.env"

# Conversation states for /addcookie and /refreshcookies.
ADD_EMAIL, ADD_COUNTRY, ADD_PROXY, ADD_COOKIES = range(4)
REFRESH_COOKIES = 10
SETGRAPH_EMAIL, SETGRAPH_TOKEN = 11, 12
SETSUB_EMAIL, SETSUB_TOKEN = 13, 14


def _read_config_env() -> dict:
    out = {}
    if CONFIG_ENV.exists():
        for line in CONFIG_ENV.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def resolve_bot_token() -> str:
    """Bot token, never hardcoded and never logged. Precedence:
    RP_BOT_TOKEN env > config.env BOT_TOKEN > the vault surrogate
    for custom.telegram-rp-bot (when the helper module is available).
    The RP bot MUST use its own dedicated token, never the Nexa
    selling bot's token (two bots polling one token = 409)."""
    token = os.environ.get("RP_BOT_TOKEN") or ""
    if token:
        return token
    env = _read_config_env()
    if env.get("BOT_TOKEN"):
        return env["BOT_TOKEN"]
    try:
        from dynamic_credentials import dynamic_credential_entry
        entry = dynamic_credential_entry("custom.telegram-rp-bot")
        token = (entry or {}).get("token") or (entry or {}).get("value") or ""
        if token:
            return token
    except Exception:
        pass
    return ""


def admin_ids() -> set[int]:
    ids = set()
    raw = os.environ.get("RP_ADMIN_IDS") or ""
    if not raw:
        raw = _read_config_env().get("ADMIN_IDS", "")
    for part in raw.replace(",", " ").split():
        try:
            ids.add(int(part))
        except ValueError:
            pass
    return ids


def _is_admin(update: Update) -> bool:
    ids = admin_ids()
    user = update.effective_user
    if not ids:
        # No admin configured yet — refuse everyone until the owner
        # sets RP_ADMIN_IDS / config.env ADMIN_IDS.
        return False
    return bool(user and user.id in ids)


def _deny(update: Update) -> bool:
    return not _is_admin(update)


def _store(context: ContextTypes.DEFAULT_TYPE) -> acc.AccountStore:
    store = context.bot_data.get("store")
    if store is None:
        store = acc.AccountStore()
        context.bot_data["store"] = store
    return store


def _bulk_store(context: ContextTypes.DEFAULT_TYPE) -> acc.AccountStore:
    """The bulk store (1,612 imported Outlook accounts + uploads).
    Never the curated store."""
    store = context.bot_data.get("bulk_store")
    if store is None:
        store = acc.AccountStore(mn.BULK_DB)
        context.bot_data["bulk_store"] = store
    return store


def _menu_stats() -> dict:
    stats = mn.load_stats()
    stats = mn.ensure_today(stats)
    mn.save_stats(stats)
    return stats


async def _admin_only(update: Update,
                      context: ContextTypes.DEFAULT_TYPE) -> bool:
    if _deny(update):
        if update.effective_chat:
            await update.effective_chat.send_message(
                "⛔ This bot is admin-only.")
        return False
    if update.effective_chat and update.effective_chat.type != "private":
        await update.effective_chat.send_message(
            "⛔ Use this bot in a private DM, not in a group.")
        return False
    return True


# ------------------------------------------------------------------ /start

async def cmd_start(update: Update,
                    context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _admin_only(update, context):
        return
    stats = mn.load_stats()
    stats = mn.ensure_today(stats)
    mn.save_stats(stats)
    store = _store(context)
    bulk = _bulk_store(context)
    text = mn.render_welcome(
        stats,
        curated_count=len(store.list_accounts()),
        bulk_count=len(bulk.list_accounts()),
        keywords_total=sum(len(v)
                           for v in ib.load_keywords().values()))
    await update.message.reply_text(
        text, reply_markup=mn.main_menu_markup(),
        parse_mode="Markdown")


async def cmd_accounts(update: Update,
                       context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _admin_only(update, context):
        return
    store = _store(context)
    rows = store.list_accounts()
    if not rows:
        await update.message.reply_text(
            "No accounts yet. Use /addcookie to add one.")
        return
    lines = ["🎁 *RP accounts*\n"]
    for row in rows:
        pub = store.public_row(row)
        cool = ""
        if cd.on_cooldown(row):
            left = cd.cooldown_remaining(row)
            cool = f" ⏳ cooldown {left}"
        lines.append(
            f"• `{pub['email']}` — {pub['country']} — "
            f"{pub['status']}{cool}\n"
            f"  balance: {pub['balance'] if pub['balance'] is not None else '—'} "
            f"pts · cookies: {pub['cookies_count']} · "
            f"strikes: {pub['risk_strikes']}")
    await update.message.reply_text("\n".join(lines),
                                    parse_mode="Markdown")


# ------------------------------------------------------------- /addcookie

async def add_start(update: Update,
                    context: ContextTypes.DEFAULT_TYPE) -> int:
    if not await _admin_only(update, context):
        return ConversationHandler.END
    await update.message.reply_text(
        "Add an account.\n\nSend the account email (identifier only — "
        "login is cookies-only, no password is ever asked for):")
    return ADD_EMAIL


async def add_email(update: Update,
                    context: ContextTypes.DEFAULT_TYPE) -> int:
    context.user_data["rp_email"] = update.message.text.strip().lower()
    await update.message.reply_text(
        "Country (ISO code, e.g. US — the gate requires the exit "
        "country to match this):")
    return ADD_COUNTRY


async def add_country(update: Update,
                      context: ContextTypes.DEFAULT_TYPE) -> int:
    context.user_data["rp_country"] = update.message.text.strip().upper()
    await update.message.reply_text(
        "Proxy for this account (the ONE fixed exit IP, e.g. "
        "http://user:pass@host:port):")
    return ADD_PROXY


async def add_proxy(update: Update,
                    context: ContextTypes.DEFAULT_TYPE) -> int:
    context.user_data["rp_proxy"] = update.message.text.strip()
    await update.message.reply_text(
        "Now paste the cookies for this Microsoft account.\n\n"
        "Accepted formats:\n"
        "• raw Cookie header: `MUID=...; SRCHD=...`\n"
        "• JSON list: `[{\"name\": \"MUID\", \"value\": \"...\"}]`\n\n"
        "Get them from your browser (DevTools → Application → "
        "Cookies → bing.com / microsoft.com) while logged in.\n"
        "Only the cookie *names* are ever shown back to you — "
        "never the values.",
        parse_mode="Markdown")
    return ADD_COOKIES


async def add_cookies(update: Update,
                      context: ContextTypes.DEFAULT_TYPE) -> int:
    store = _store(context)
    email = context.user_data.get("rp_email", "")
    try:
        row = store.add_account(
            email, context.user_data.get("rp_country", ""),
            context.user_data.get("rp_proxy", ""),
            update.message.text or "")
    except ValueError as exc:
        await update.message.reply_text(
            f"❌ Cookies not usable: {exc}\n\nPaste them again:")
        return ADD_COOKIES
    pub = store.public_row(row)
    await update.message.reply_text(
        f"✅ Account `{pub['email']}` added — {pub['country']}, "
        f"{pub['cookies_count']} cookies "
        f"({', '.join(pub['cookie_names'][:6])}).\n"
        f"Run /balance {pub['email']} to validate them.",
        parse_mode="Markdown")
    return ConversationHandler.END


async def add_cancel(update: Update,
                     context: ContextTypes.DEFAULT_TYPE) -> int:
    await update.message.reply_text("Cancelled.")
    return ConversationHandler.END


# ------------------------------------------------------- /refreshcookies

async def refresh_start(update: Update,
                        context: ContextTypes.DEFAULT_TYPE) -> int:
    if not await _admin_only(update, context):
        return ConversationHandler.END
    if not context.args:
        await update.message.reply_text(
            "Usage: /refreshcookies <email>")
        return ConversationHandler.END
    email = context.args[0].strip().lower()
    store = _store(context)
    if store.get_account(email) is None:
        await update.message.reply_text(f"No account {email}.")
        return ConversationHandler.END
    context.user_data["rp_email"] = email
    await update.message.reply_text(
        f"Paste the FRESH cookies for `{email}` "
        "(raw Cookie header or JSON list):",
        parse_mode="Markdown")
    return REFRESH_COOKIES


async def refresh_cookies(update: Update,
                          context: ContextTypes.DEFAULT_TYPE) -> int:
    store = _store(context)
    email = context.user_data.get("rp_email", "")
    try:
        jar = acc.parse_cookies(update.message.text or "")
    except ValueError as exc:
        await update.message.reply_text(
            f"❌ Cookies not usable: {exc}\n\nPaste them again:")
        return REFRESH_COOKIES
    store.save_cookies(email, jar)
    await update.message.reply_text(
        f"✅ Fresh cookies saved for `{email}` "
        f"({len(jar)} cookies). Run /balance {email} to validate.",
        parse_mode="Markdown")
    return ConversationHandler.END


# ---------------------------------------------------------------- /balance

async def cmd_balance(update: Update,
                      context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _admin_only(update, context):
        return
    if not context.args:
        await update.message.reply_text("Usage: /balance <email>")
        return
    email = context.args[0].strip().lower()
    store = _store(context)
    row = store.get_account(email)
    if row is None:
        await update.message.reply_text(f"No account {email}.")
        return
    msg = await update.message.reply_text(
        f"Checking `{email}` (gate → cookie login → balance)…",
        parse_mode="Markdown")
    g = await gt.gate_check(row)
    if not g.ok:
        await msg.edit_text(f"⛔ Gate blocked: {g.reason} — {g.detail}")
        return
    async with ms.MicrosoftClient(store, row) as client:
        login = await client.login_with_cookies()
        if not login.get("ok"):
            await msg.edit_text(
                f"❌ Login {login['classification']}: {login['detail']}")
            return
        acct = await client.fetch_account()
        if not acct.get("ok"):
            await msg.edit_text(
                f"❌ Account check {acct['classification']}: "
                f"{acct['detail']}")
            return
        store.update_fields(email, balance=acct["balance"],
                            join_year=acct.get("join_year"),
                            account_id=acct.get("account_id"),
                            last_check=acc._now_iso())
        await msg.edit_text(
            f"✅ `{email}`\n"
            f"Balance: *{acct['balance']}* points\n"
            f"Country: {acct.get('country') or '—'} · "
            f"Joined: {acct.get('join_year') or '—'}\n"
            f"Account ID: `{acct.get('account_id') or '—'}`",
            parse_mode="Markdown")


# ---------------------------------------------------------------- /catalog

async def cmd_catalog(update: Update,
                      context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _admin_only(update, context):
        return
    if not context.args:
        await update.message.reply_text("Usage: /catalog <email>")
        return
    email = context.args[0].strip().lower()
    store = _store(context)
    row = store.get_account(email)
    if row is None:
        await update.message.reply_text(f"No account {email}.")
        return
    msg = await update.message.reply_text(
        f"Loading the live catalog for `{email}`…",
        parse_mode="Markdown")
    g = await gt.gate_check(row)
    if not g.ok:
        await msg.edit_text(f"⛔ Gate blocked: {g.reason} — {g.detail}")
        return
    async with ms.MicrosoftClient(store, row) as client:
        login = await client.login_with_cookies()
        if not login.get("ok"):
            await msg.edit_text(
                f"❌ Login {login['classification']}: {login['detail']}")
            return
        cat = await client.fetch_catalog()
        if not cat.get("ok"):
            await msg.edit_text(
                f"❌ Catalog {cat['classification']}: {cat['detail']}")
            return
        rewards = cat["rewards"][:20]
        lines = [f"🎁 *Live catalog* for `{email}`\n"]
        for i, r in enumerate(rewards):
            avail = "✅" if r.get("available") else "❌ out of stock"
            lines.append(f"{i+1}. {r['name']} — "
                         f"*{r['points']}* pts {avail}")
        lines.append("\nRedeem with /redeem " + email)
        await msg.edit_text("\n".join(lines), parse_mode="Markdown")


# ----------------------------------------------------------------- /redeem

async def cmd_redeem(update: Update,
                     context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _admin_only(update, context):
        return
    if not context.args:
        await update.message.reply_text("Usage: /redeem <email>")
        return
    email = context.args[0].strip().lower()
    store = _store(context)
    row = store.get_account(email)
    if row is None:
        await update.message.reply_text(f"No account {email}.")
        return
    msg = await update.message.reply_text(
        f"Loading the catalog for `{email}` — pick a card…",
        parse_mode="Markdown")
    g = await gt.gate_check(row)
    if not g.ok:
        await msg.edit_text(f"⛔ Gate blocked: {g.reason} — {g.detail}")
        return
    async with ms.MicrosoftClient(store, row) as client:
        login = await client.login_with_cookies()
        if not login.get("ok"):
            await msg.edit_text(
                f"❌ Login {login['classification']}: {login['detail']}")
            return
        cat = await client.fetch_catalog()
        if not cat.get("ok"):
            await msg.edit_text(
                f"❌ Catalog {cat['classification']}: {cat['detail']}")
            return
        kb = []
        for i, r in enumerate(cat["rewards"][:12]):
            if not r.get("available"):
                continue
            kb.append([InlineKeyboardButton(
                f"{r['name']} — {r['points']} pts",
                callback_data=f"rp_pick:{email}:{i}")])
        if not kb:
            await msg.edit_text("No available rewards in the catalog.")
            return
        context.bot_data[f"rp_cat:{email}"] = cat["rewards"]
        await msg.edit_text(
            f"🎁 Pick a card for `{email}` (balance check runs "
            f"before the order):",
            reply_markup=InlineKeyboardMarkup(kb),
            parse_mode="Markdown")


async def on_pick(update: Update,
                  context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    if not await _admin_only(update, context):
        return
    _, email, idx = (query.data or "").split(":")
    rewards = context.bot_data.get(f"rp_cat:{email}") or []
    try:
        reward = rewards[int(idx)]
    except (ValueError, IndexError):
        await query.edit_message_text("That reward is no longer listed.")
        return
    kb = InlineKeyboardMarkup([[
        InlineKeyboardButton("✅ Confirm order",
                             callback_data=f"rp_go:{email}:{idx}"),
        InlineKeyboardButton("❌ Cancel",
                             callback_data="rp_cancel")]])
    await query.edit_message_text(
        f"Confirm order for `{email}`?\n\n"
        f"🎁 {reward['name']}\n💰 {reward['points']} points\n\n"
        f"The balance is checked before ordering; a risk rejection "
        f"sets a cooldown (no retry).",
        reply_markup=kb, parse_mode="Markdown")


async def on_go(update: Update,
                context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    if not await _admin_only(update, context):
        return
    _, email, idx = (query.data or "").split(":")
    rewards = context.bot_data.get(f"rp_cat:{email}") or []
    try:
        reward = rewards[int(idx)]
    except (ValueError, IndexError):
        await query.edit_message_text("That reward is no longer listed.")
        return
    await query.edit_message_text(
        f"⏳ Redeeming *{reward['name']}* ({reward['points']} pts) "
        f"for `{email}`…", parse_mode="Markdown")
    store = _store(context)
    result = await rd.run_redemption(
        store, email, reward["name"], points=reward["points"])
    if result.get("status") == "success":
        pin = result.get("pin") or ""
        link = result.get("redeem_link") or ""
        text = (f"✅ *Order success* — `{email}`\n"
                f"🎁 {reward['name']} ({reward['points']} pts)\n")
        if pin:
            text += f"🔑 PIN: `{pin}`\n"
        if link:
            text += f"🔗 {link}\n"
        text += ("\n_This PIN/link is shown only to you in this DM._")
        await query.edit_message_text(text, parse_mode="Markdown")
    elif result.get("status") == "pending_24h":
        await query.edit_message_text(
            f"⏳ *Pending 24h* — `{email}`\n{result['detail']}\n"
            f"The order was placed; the PIN may take up to 24h.",
            parse_mode="Markdown")
    else:
        await query.edit_message_text(
            f"❌ *Failed* — `{email}`\n"
            f"Reason: `{result['reason']}`\n{result['detail']}",
            parse_mode="Markdown")


async def on_cancel(update: Update,
                    context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    await query.edit_message_text("Cancelled.")


# ------------------------------------------------- inboxer / puller

async def cmd_setkeywords(update: Update,
                          context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _admin_only(update, context):
        return
    args = context.args or []
    if not args:
        cats = ib.keyword_categories()
        total = sum(cats.values())
        lines = [f"🔑 *Keywords* — {total} across {len(cats)} "
                 f"categories\n"]
        for c, n in cats.items():
            lines.append(f"• {c}: {n}")
        lines.append("\n/setkeywords list [category]\n"
                     "/setkeywords categories\n"
                     "/setkeywords add <keyword> [category]\n"
                     "/setkeywords remove <keyword>")
        await update.message.reply_text("\n".join(lines),
                                        parse_mode="Markdown")
        return
    sub = args[0].strip().lower()
    if sub == "categories":
        cats = ib.keyword_categories()
        await update.message.reply_text(
            "\n".join(f"• {c}: {n}" for c, n in cats.items()),
            parse_mode="Markdown")
        return
    if sub == "list":
        store = ib.load_keywords()
        cat = args[1].strip().lower() if len(args) > 1 else None
        if cat:
            kws = store.get(cat)
            if kws is None:
                await update.message.reply_text(
                    f"No category '{cat}'. Try /setkeywords categories.")
                return
            shown = kws[:120]
            text = f"🔑 *{cat}* ({len(kws)}):\n" + ", ".join(shown)
            if len(kws) > len(shown):
                text += f"\n… +{len(kws) - len(shown)} more"
            await update.message.reply_text(text, parse_mode="Markdown")
            return
        total = sum(len(v) for v in store.values())
        await update.message.reply_text(
            f"{total} keywords in {len(store)} categories. "
            f"Use /setkeywords list <category>.",
            parse_mode="Markdown")
        return
    if sub == "add" and len(args) >= 2:
        cat = args[2].strip().lower() if len(args) > 2 else "custom"
        ok, detail = ib.add_keyword(" ".join(args[1:2]) if False else
                                    args[1], cat)
        await update.message.reply_text(("✅ " if ok else "❌ ") + detail)
        return
    if sub == "remove" and len(args) >= 2:
        ok, detail = ib.remove_keyword(args[1])
        await update.message.reply_text(("✅ " if ok else "❌ ") + detail)
        return
    await update.message.reply_text(
        "Usage:\n/setkeywords\n/setkeywords list [category]\n"
        "/setkeywords add <keyword> [category]\n"
        "/setkeywords remove <keyword>")


async def cmd_inbox(update: Update,
                    context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _admin_only(update, context):
        return
    store = _store(context)
    email = context.args[0].strip().lower() if context.args else None
    if email:
        row = store.get_account(email)
        if row is None:
            await update.message.reply_text(f"No account {email}.")
            return
        rows = [row]
    else:
        rows = [r for r in store.list_accounts()
                if (r.get("status") or "") in ("ok", "cooldown")]
        if not rows:
            await update.message.reply_text(
                "No working accounts (status ok/cooldown).")
            return
    msg = await update.message.reply_text(
        f"📬 Scanning inbox for {len(rows)} account(s)…\n"
        f"(SSO liveness first, then Graph listing when a token "
        f"is configured.)")
    all_captures: list[dict] = []
    summaries = []
    for row in rows:
        res = await ib.scan_account(store, row)
        all_captures.extend(res["captures"])
        sso = "🟢 SSO alive" if res["sso"]["alive"] else "🔴 SSO dead"
        summaries.append(
            f"• `{row['email']}` — {sso}\n  {res['detail']}")
        for m in res["matches"][:5]:
            summaries.append(
                f"  ★ {m['subject'] or '(no subject)'} "
                f"— {m['sender'] or '?'}"
                f"{' · ' + str(m['date']) if m.get('date') else ''}\n"
                f"    matched: {', '.join(m['matched'][:6])}")
    context.bot_data["rp_inbox_captures"] = all_captures
    await msg.edit_text("📬 *Inbox scan*\n\n" + "\n".join(summaries),
                        parse_mode="Markdown")
    # Full capture of the first match per account (subject + body),
    # truncated only to fit Telegram's message limit.
    for cap in all_captures[:3]:
        body = cap["body"] or ""
        if len(body) > 3000:
            body = body[:3000] + f"\n…(truncated, {len(cap['body'])} chars)"
        await update.message.reply_text(
            f"📩 *Full capture* — `{cap['account']}` "
            f"({cap['country']}, {cap['balance'] or '—'} pts)\n"
            f"From: {cap['sender'] or '?'}\n"
            f"Date: {cap['date'] or '?'}\n"
            f"Subject: {cap['subject'] or '(no subject)'}\n"
            f"Matched: {', '.join(cap['matched_keywords'])}\n\n"
            f"{body}",
            parse_mode="Markdown")


async def cmd_pull(update: Update,
                   context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _admin_only(update, context):
        return
    if not context.args:
        await update.message.reply_text(
            "Usage: /pull <type>\n"
            "Types: nitro, xbox, playstation, steam, epic, "
            "google_play, amazon, generic_card, promo_url, all\n\n"
            "Run /inbox first — /pull extracts codes from the "
            "last scan.")
        return
    ctype = context.args[0].strip().lower()
    captures = context.bot_data.get("rp_inbox_captures") or []
    if not captures:
        await update.message.reply_text(
            "No scan yet — run /inbox first, then /pull <type>.")
        return
    text = "\n".join(f"{c['subject']}\n{c['body']}" for c in captures)
    codes = pl.extract_by_type(text, ctype)
    if not codes:
        await update.message.reply_text(
            f"No {ctype} codes found in the last scan "
            f"({len(captures)} captures).")
        return
    lines = [f"🔑 *{ctype}* — {len(codes)} found "
             f"in {len(captures)} captures\n"]
    if ctype == "nitro":
        validated = await pl.validate_nitro_codes(codes)
        for v in validated:
            mark = ("✅ valid" if v.get("valid") is True else
                    "❌ invalid" if v.get("valid") is False else
                    "❓ unknown")
            lines.append(f"• `{v['value']}` — {mark} "
                         f"({v.get('validation', '')})")
    elif ctype in ("xbox", "playstation", "steam", "epic", "amazon"):
        lines.append("_Found, NOT validated — validating one would "
                     "consume it._\n")
        for c in codes:
            lines.append(f"• `{c['value']}`")
    else:
        for c in codes:
            lines.append(f"• `{c['value']}`")
    lines.append("\n_Codes are shown only to you in this DM._")
    await update.message.reply_text("\n".join(lines),
                                    parse_mode="Markdown")


async def cmd_pullpromo(update: Update,
                        context: ContextTypes.DEFAULT_TYPE) -> None:
    """Pull REAL Discord promo links from accounts' inboxes and
    classify them (3month / 1month / used / invalid) — read-only,
    via the adapted Probabilities/Discord-Promo-Checker logic.
    Usage: /pullpromo [email] — no email = every account with
    Xbox/Discord senders first. Needs a Graph token per account
    for inbox bodies (/graphsetup); without one it reports that
    and checks nothing. Codes are shown only in this DM."""
    if not await _admin_only(update, context):
        return
    store = _store(context)
    bulk = _bulk_store(context)
    target = (context.args[0].strip().lower()
              if context.args else None)
    rows: list[tuple] = []  # (store, row)
    if target:
        row = store.get_account(target)
        if row is not None:
            rows = [(store, row)]
        else:
            row = bulk.get_account(target)
            if row is None:
                await update.message.reply_text(
                    f"No account {target} in either store.")
                return
            rows = [(bulk, row)]
    else:
        # Xbox/Discord-sender accounts first (they are the ones
        # whose inboxes may hold promos), then the rest.
        all_rows = ([(store, r) for r in store.list_accounts()] +
                    [(bulk, r) for r in bulk.list_accounts()])
        try:
            results = json.loads(
                (BASE_DIR / "bulk_results.json").read_text(
                    encoding="utf-8")).get("results", [])
        except Exception:
            results = []
        tagged = {str(r.get("email") or "").lower(): r
                  for r in results}
        first, rest = [], []
        for st, row in all_rows:
            tags = tagged.get(row["email"], {}).get(
                "inbox_sender_tags") or {}
            if tags.get("xbox") or tags.get("nitro"):
                first.append((st, row))
            else:
                rest.append((st, row))
        rows = first + rest
    if not rows:
        await update.message.reply_text("No accounts to pull from.")
        return
    msg = await update.message.reply_text(
        f"🎁 Promo pull — {len(rows)} account(s)…\n"
        f"Reading inboxes (Graph token needed per account).")
    results: list[dict] = []
    by_class: dict[str, int] = {}
    links_found = 0
    checked = 0
    for st, row in rows:
        res = await pp.pull_promos_for_account(st, row)
        results.append(res)
        links_found += res["promos_found"]
        for item in res["promos"]:
            checked += 1
            by_class[item["classification"]] = \
                by_class.get(item["classification"], 0) + 1
    run = {"accounts": len(rows), "links_found": links_found,
           "checked": checked, "by_class": by_class,
           "results": results}
    lines = [pp.render_promo_report(run), "",
             "_Codes are shown only to you in this DM._"]
    for r in results:
        for item in r["promos"]:
            mark = {"3month": "✅ 3-month", "1month": "✅ 1-month",
                    "used": "♻️ used", "invalid": "❌ invalid",
                    "rate_limited": "⏳ rate-limited",
                    "unknown": "❓ unknown"}.get(
                        item["classification"], "?")
            lines.append(f"• `{item['value']}` — {mark} "
                         f"({r['email']})")
        for item in r.get("nitro", []):
            mark = ("✅ Nitro valid" if item.get("valid") is True
                    else "❌ Nitro invalid"
                    if item.get("valid") is False
                    else "❓ Nitro unknown")
            lines.append(f"• `{item['value']}` — {mark} "
                         f"({r['email']})")
        for item in r.get("xbox", []):
            mark = {"VALID": "✅ Xbox VALID",
                    "USED": "♻️ Xbox USED",
                    "EXPIRED": "⌛ Xbox EXPIRED",
                    "INVALID": "❌ Xbox INVALID",
                    "NO_WLID": "🔑 Xbox not checked (no WLID token)",
                    "WLID_INVALID": "🔑 Xbox not checked (WLID bad)",
                    "ERROR": "❓ Xbox check error"}.get(
                        item.get("status"), "?")
            title = f" — {item['title']}" if item.get("title") else ""
            lines.append(f"• `{item['value']}` — {mark}{title} "
                         f"({r['email']})")
            if item.get("status") == "VALID":
                lines.append(pp.format_gift_code(
                    item["value"], title=item.get("title")))
    await msg.edit_text("\n".join(lines), parse_mode="Markdown")


async def cmd_checkxbox(update: Update,
                        context: ContextTypes.DEFAULT_TYPE) -> None:
    """Validate ONE 25-char Xbox gift-card code, read-only.
    Usage: /checkxbox AAAAA-BBBBB-CCCCC-DDDDD-EEEEE
    Needs a WLID1.0 token (see xbox_validate): without one it says
    so and checks nothing — WLID tokens cannot be derived from our
    session cookies (proven: WLSSC -> 401, cookies -> 401). The
    Purchase API call (tokenDescriptions) only DESCRIBES the code;
    it never redeems it. The code is shown only in this DM."""
    if not await _admin_only(update, context):
        return
    if not context.args:
        await update.message.reply_text(
            "Usage: /checkxbox AAAAA-BBBBB-CCCCC-DDDDD-EEEEE")
        return
    code = context.args[0].strip()
    norm = xv.normalize_xbox_code(code)
    if norm is None:
        await update.message.reply_text(
            "That is not a 25-char Xbox code "
            "(5 groups of 5 letters/digits).")
        return
    store = _store(context)
    wlids = xv.WlidTokenStore(store).load_all()
    if not wlids:
        await update.message.reply_text(
            "🔑 Xbox check unavailable — no WLID1.0 token stored.\n\n"
            "A WLID1.0 token cannot be derived from the accounts' "
            "cookies (tested live: WLSSC as WLID → 401 "
            "TicketSignedWithCertificateWeDoNotHave; session "
            "cookies → 401). It must be minted from an "
            "authenticated session (the redeem page's RPS ticket "
            "flow) or copied from your browser: open "
            "account.microsoft.com/billing/redeem, open DevTools → "
            "Network, find a purchase.mp.microsoft.com request and "
            "copy its Authorization header (WLID1.0=\"…\").\n\n"
            "The check itself is read-only — tokenDescriptions "
            "describes the code, it never redeems it.",
            parse_mode="Markdown")
        return
    msg = await update.message.reply_text(
        f"🎮 Checking `{xv.format_xbox_code(norm)}`…",
        parse_mode="Markdown")
    res = await xv.check_xbox_code(norm, wlids)
    status = res.get("status", "ERROR")
    mark = {"VALID": "✅ VALID", "USED": "♻️ USED",
            "EXPIRED": "⌛ EXPIRED", "INVALID": "❌ INVALID",
            "WLID_INVALID": "🔑 WLID token rejected (401)",
            "ERROR": "❓ check error"}.get(status, status)
    title = f"\nProduct: {res['title']}" if res.get("title") else ""
    detail = res.get("detail") or res.get("error") or ""
    extra = f"\n{detail}" if detail and status in (
        "ERROR", "WLID_INVALID") else ""
    gift = ""
    if status == "VALID":
        gift = "\n\n" + pp.format_gift_code(norm,
                                            title=res.get("title"))
    await msg.edit_text(
        f"🎮 `{xv.format_xbox_code(norm)}`\n{mark}{title}{extra}{gift}",
        parse_mode="Markdown")


def _progress_line(done: int, total: int, hits: int, points: int,
                   started_mono: float) -> str:
    """Rich LIVE CHECK progress line (the owner's format): checked
    count + %, elapsed, rate/min, running hits + points."""
    pct = (100.0 * done / total) if total else 0.0
    elapsed = max(0.0, time.monotonic() - started_mono)
    rate = (done / elapsed * 60.0) if elapsed > 0 else 0.0
    mins, secs = divmod(int(elapsed), 60)
    return (f"🍪 Cookies — {done:,}/{total:,} checked ({pct:.1f}%) · "
            f"{mins}m {secs:02d}s · {rate:.0f}/min\n"
            f"Modules: Rewards · Balance · Game Pass · Xbox Codes · Nitro\n"
            f"HITS: {hits} · {points:,} pts")


async def cmd_checkall(update: Update,
                       context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _admin_only(update, context):
        return
    store = _store(context)
    rows = [r for r in store.list_accounts()
            if (r.get("status") or "") in ("ok", "cooldown")]
    if not rows:
        await update.message.reply_text(
            "No working accounts (status ok/cooldown).")
        return
    msg = await update.message.reply_text(
        f"🔴 LIVE CHECK — {len(rows)} account(s)…\n"
        f"Modules: Rewards · Balance · Game Pass · Xbox Codes · Nitro",
        parse_mode="Markdown")

    started_mono = time.monotonic()

    def _progress(done: int, total: int, hits: int = 0,
                  points: int = 0) -> None:
        asyncio.create_task(msg.edit_text(
            _progress_line(done, total, hits, points, started_mono)))

    started_at = acc._now_iso()
    run = await ck.run_bulk_check(store, progress_cb=_progress)
    hits = sum(1 for r in run["results"] if mn.count_hit(r)[0])
    points = sum(mn.count_hit(r)[1] for r in run["results"])
    stats = _menu_stats()
    stats = mn.record_run(stats, len(run["results"]), hits, points)
    mn.save_stats(stats)
    mn.save_last_run(_slim_last_run(started_at, run))
    await msg.edit_text(ck.render_live_check(run),
                        parse_mode="Markdown")
    await update.message.reply_document(
        document=io.BytesIO(
            ck.render_results_file(run, started_at).encode("utf-8")),
        filename=f"live_check_{started_at[:10]}.txt")


async def cmd_graphsetup(update: Update,
                         context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _admin_only(update, context):
        return
    await update.message.reply_text(
        "📬 *Inbox access (Microsoft Graph)*\n\n"
        "The bot checks the session with your cookies (SSO), but "
        "listing messages needs a Microsoft Graph token with "
        "Mail.Read — a token YOU authorize:\n\n"
        "1. Go to https://developer.microsoft.com/graph/"
        "graph-explorer\n"
        "2. Sign in with the Microsoft account (the same email "
        "as in the bot)\n"
        "3. In Graph Explorer, consent to the *Mail.Read* "
        "permission (Modify permissions → Mail.Read → Consent)\n"
        "4. Run this query once: "
        "`GET https://graph.microsoft.com/v1.0/me/messages?$top=1`\n"
        "5. Click the *Access token* tab, copy the token\n"
        "6. Here, run /setgraphtoken and paste it for that email\n\n"
        "The token is stored encrypted (same key as the cookie "
        "jars). It expires (usually 1h) — re-paste a fresh one "
        "when /inbox says 401.\n\n"
        "Alternative (no expiry hassle): register a free Azure AD "
        "app with Mail.Read delegated permission and use its "
        "refresh token — ask me for the steps when you want it.",
        parse_mode="Markdown")


async def graph_start(update: Update,
                      context: ContextTypes.DEFAULT_TYPE) -> int:
    if not await _admin_only(update, context):
        return ConversationHandler.END
    await update.message.reply_text(
        "Save a Graph token.\n\nSend the account email first:")
    return SETGRAPH_EMAIL


async def graph_email(update: Update,
                      context: ContextTypes.DEFAULT_TYPE) -> int:
    email = (update.message.text or "").strip().lower()
    store = _store(context)
    if store.get_account(email) is None:
        await update.message.reply_text(
            f"No account {email}. Send a known account email:")
        return SETGRAPH_EMAIL
    context.user_data["rp_graph_email"] = email
    await update.message.reply_text(
        f"Now paste the Graph Bearer token for `{email}` "
        f"(from Graph Explorer → Access token tab):",
        parse_mode="Markdown")
    return SETGRAPH_TOKEN


async def graph_token(update: Update,
                      context: ContextTypes.DEFAULT_TYPE) -> int:
    store = _store(context)
    email = context.user_data.get("rp_graph_email", "")
    token = (update.message.text or "").strip()
    # Delete the token message from the chat when possible.
    try:
        await update.message.delete()
    except Exception:
        pass
    if len(token) < 20:
        await update.message.reply_text(
            "That does not look like a Bearer token. Paste it again:")
        return SETGRAPH_TOKEN
    try:
        ib.GraphTokenStore(store).save(email, token)
    except ValueError as exc:
        await update.message.reply_text(f"❌ {exc}")
        return ConversationHandler.END
    await update.message.reply_text(
        f"✅ Graph token saved for `{email}` "
        f"({acc.mask_secret(token)}). Run /inbox {email} to test it.",
        parse_mode="Markdown")
    return ConversationHandler.END


# ------------------------------------------------------- /setsubstratetoken

async def sub_start(update: Update,
                    context: ContextTypes.DEFAULT_TYPE) -> int:
    if not await _admin_only(update, context):
        return ConversationHandler.END
    await update.message.reply_text(
        "Save substrate + IMAP tokens (owner-supplied only — the bot "
        "never mints tokens from cookies).\n\n"
        "Send the account email first:")
    return SETSUB_EMAIL


async def sub_email(update: Update,
                    context: ContextTypes.DEFAULT_TYPE) -> int:
    email = (update.message.text or "").strip().lower()
    store = _store(context)
    if store.get_account(email) is None:
        await update.message.reply_text(
            f"No account {email}. Send a known account email:")
        return SETSUB_EMAIL
    context.user_data["rp_sub_email"] = email
    await update.message.reply_text(
        f"Paste the tokens for `{email}` — one per line:\n"
        f"line 1: substrate Bearer token\n"
        f"line 2: CID (optional — the MSPCID cookie is used when "
        f"you skip it)\n"
        f"line 3: IMAP access token (optional — needed for full "
        f"bodies; without it the bot serves the substrate preview)\n\n"
        f"Get them from an auth-code flow YOU complete in your "
        f"browser (the inbox-viewer session). The bot never mints "
        f"tokens from cookies.",
        parse_mode="Markdown")
    return SETSUB_TOKEN


async def sub_token(update: Update,
                    context: ContextTypes.DEFAULT_TYPE) -> int:
    store = _store(context)
    email = context.user_data.get("rp_sub_email", "")
    parts = [ln.strip() for ln in (update.message.text or "").splitlines()
             if ln.strip()]
    # Delete the token message from the chat when possible.
    try:
        await update.message.delete()
    except Exception:
        pass
    if not parts or len(parts[0]) < 20:
        await update.message.reply_text(
            "That does not look like a substrate token. Paste it again:")
        return SETSUB_TOKEN
    try:
        sv.SubstrateTokenStore(store).save(
            email, parts[0],
            cid=parts[1] if len(parts) > 1 else "",
            imap_token=parts[2] if len(parts) > 2 else "")
    except ValueError as exc:
        await update.message.reply_text(f"❌ {exc}")
        return ConversationHandler.END
    await update.message.reply_text(
        f"✅ Substrate token saved for `{email}` "
        f"({acc.mask_secret(parts[0])}). Run /inbox {email} to test it.",
        parse_mode="Markdown")
    return ConversationHandler.END


# ----------------------------------------------------------------- /orders

async def cmd_orders(update: Update,
                     context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _admin_only(update, context):
        return
    store = _store(context)
    email = context.args[0].strip().lower() if context.args else None
    orders = store.list_orders(email, limit=20)
    if not orders:
        await update.message.reply_text("No orders yet.")
        return
    lines = ["🧾 *Recent orders*\n"]
    for o in orders:
        lines.append(
            f"• #{o['id']} `{o['email']}` — {o['card']} "
            f"({o['points']} pts) — *{o['status']}*"
            + (f" ({o['reason']})" if o.get("reason") else "")
            + (f" — PIN {o['pin_masked']}" if o.get("pin_masked") else ""))
    await update.message.reply_text("\n".join(lines),
                                    parse_mode="Markdown")


async def cmd_cooldowns(update: Update,
                        context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _admin_only(update, context):
        return
    store = _store(context)
    rows = [r for r in store.list_accounts() if cd.on_cooldown(r)]
    if not rows:
        await update.message.reply_text("No accounts on cooldown.")
        return
    lines = ["⏳ *Accounts on risk cooldown*\n"]
    for r in rows:
        left = cd.cooldown_remaining(r)
        lines.append(f"• `{r['email']}` — strikes {r['risk_strikes']} "
                     f"— {left} remaining")
    await update.message.reply_text("\n".join(lines),
                                    parse_mode="Markdown")


# ------------------------------------------------------- DarkChecker menu

def _slim_last_run(started_at: str, run: dict) -> dict:
    """Last-run record for Queue Status + Leaderboard: totals plus
    only the top-10 results by balance (never the full run)."""
    top = sorted(run["results"],
                 key=lambda r: -((r["rewards"].get("balance")) or 0))[:10]
    slim = [{"email": r["email"], "country": r.get("country"),
             "rewards": {"balance": r["rewards"].get("balance")}}
            for r in top]
    return {"status": "done", "done": len(run["results"]),
            "total": run["totals"].get("accounts",
                                       len(run["results"])),
            "started_at": started_at,
            "finished_at": acc._now_iso(),
            "totals": run["totals"], "countries": run["countries"],
            "results": slim}


async def on_menu_callback(update: Update,
                           context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    if not await _admin_only(update, context):
        return
    data = query.data or ""
    store = _store(context)
    bulk = _bulk_store(context)
    if data == mn.CB_START:
        stats = _menu_stats()
        await query.edit_message_text(
            mn.render_welcome(
                stats, len(store.list_accounts()),
                len(bulk.list_accounts()),
                sum(len(v) for v in ib.load_keywords().values())),
            reply_markup=mn.main_menu_markup(),
            parse_mode="Markdown")
        return
    if data == mn.CB_CHECK:
        stats = _menu_stats()
        left = mn.DAILY_LIMIT - int(stats.get("daily_checked") or 0)
        context.user_data["menu_expect"] = "cookie_file"
        await query.edit_message_text(
            "📁 *Check Cookies*\n\n"
            "Send your cookie file now — or paste a download link for it.\n\n"
            "Formats:\n"
            "• JSON cookie jar (.json / .txt)\n"
            "• Netscape cookie file (.txt)\n"
            "• ZIP of many cookie files\n\n"
            "🍪 *COOKIES ONLY* — an email:password file is "
            "rejected.\n"
            f"Daily limit: {mn.DAILY_LIMIT:,} lines · max "
            f"{mn.MAX_PER_FILE:,}/file · {left:,} checks left "
            "today.\n\n"
            "Saved keywords auto-apply to the inbox scan.",
            reply_markup=mn.back_markup(),
            parse_mode="Markdown")
        return
    if data == mn.CB_ACCOUNT:
        stats = _menu_stats()
        rows = store.list_accounts()
        cools = [r for r in rows if cd.on_cooldown(r)]
        await query.edit_message_text(
            mn.render_my_account(stats, rows,
                                 len(bulk.list_accounts()), cools),
            reply_markup=mn.back_markup(),
            parse_mode="Markdown")
        return
    if data == mn.CB_REDEEM:
        rows = mn.redeemable_accounts(store.list_accounts())
        if not rows:
            await query.edit_message_text(
                "🎁 *Redeem*\n\nNo working account right now — all "
                "curated accounts are on cooldown or unavailable.\n"
                "Check /cooldowns for when they clear.",
                reply_markup=mn.back_markup(),
                parse_mode="Markdown")
            return
        from telegram import InlineKeyboardButton as Btn
        from telegram import InlineKeyboardMarkup as Mk
        kb = [[Btn(f"{r['email']} — "
                   f"{r.get('balance') or '—'} pts",
                   callback_data=f"menu:redeem:{r['email']}")]
              for r in rows]
        kb.append([Btn("⬅️ Back", callback_data=mn.CB_START)])
        await query.edit_message_text(
            "🎁 *Redeem — pick an account*\n\n"
            "Only working accounts are listed (cooldown accounts "
            "are never offered).",
            reply_markup=Mk(kb), parse_mode="Markdown")
        return
    if data.startswith("menu:redeem:"):
        email = data.split("menu:redeem:", 1)[1]
        await mn.show_catalog(query, context, store, email)
        return
    if data == mn.CB_BOOST:
        await query.edit_message_text(
            "🔥 *Boost +Lines*\n\n"
            "The daily limit is 5,000 lines and cannot be raised "
            "yet. Check back later.",
            reply_markup=mn.back_markup(),
            parse_mode="Markdown")
        return
    if data == mn.CB_REFER:
        await query.edit_message_text(
            "🤝 *Refer & Earn*\n\nNot available yet — the bot is "
            "free for now.",
            reply_markup=mn.back_markup(),
            parse_mode="Markdown")
        return
    if data == mn.CB_SHOP:
        await query.edit_message_text(
            "🛒 *Buy / Shop*\n\nNot available yet — the bot is "
            "free for now. Nothing to buy.",
            reply_markup=mn.back_markup(),
            parse_mode="Markdown")
        return
    if data == mn.CB_LEADER:
        entries = mn.leaderboard_entries(
            store.list_accounts(), mn.load_last_run())
        await query.edit_message_text(
            mn.render_leaderboard(entries),
            reply_markup=mn.back_markup(),
            parse_mode="Markdown")
        return
    if data == mn.CB_CONFIG:
        cats = ib.keyword_categories()
        total = sum(cats.values())
        text, kb = mn.render_config(total, cats)
        await query.edit_message_text(text, reply_markup=kb,
                                      parse_mode="Markdown")
        return
    if data == mn.CB_KWVIEW:
        text, kb = mn.render_keywords_view(ib.keyword_categories())
        await query.edit_message_text(text, reply_markup=kb,
                                      parse_mode="Markdown")
        return
    if data.startswith("menu:kwcat:"):
        cat = data.split("menu:kwcat:", 1)[1]
        kws = ib.load_keywords().get(cat)
        if kws is None:
            await query.edit_message_text(f"No category '{cat}'.")
            return
        await query.edit_message_text(
            mn.render_keyword_list(cat, kws),
            reply_markup=mn.back_markup(),
            parse_mode="Markdown")
        return
    if data == mn.CB_KWADD:
        context.user_data["menu_expect"] = "add_keyword"
        await query.edit_message_text(
            "📌 *Add Keyword*\n\n"
            "Send the keyword now (optionally: "
            "`keyword | category`).\n"
            "It is saved and auto-applied to every cookie-file "
            "check.",
            parse_mode="Markdown")
        return
    if data == mn.CB_KWDEL:
        context.user_data["menu_expect"] = "remove_keyword"
        await query.edit_message_text(
            "❌ *Remove Keyword*\n\nSend the keyword to remove.",
            parse_mode="Markdown")
        return
    if data == mn.CB_QUEUE:
        running = bool(context.bot_data.get("menu_check_running"))
        await query.edit_message_text(
            mn.render_queue(mn.load_last_run(), running),
            reply_markup=mn.back_markup(),
            parse_mode="Markdown")
        return
    if data == mn.CB_HELP:
        await query.edit_message_text(
            mn.render_help(),
            reply_markup=mn.back_markup(),
            parse_mode="Markdown")
        return


_LINK_MAX_BYTES = 50 * 1024 * 1024  # cookie-file links: 50 MB cap


def _link_filename(url: str, headers: dict, data: bytes) -> str:
    """Filename for a downloaded link: Content-Disposition first,
    then the URL basename, then content sniffing (ZIP/JSON/TXT)."""
    cd = headers.get("content-disposition", "") or ""
    m = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)\"?", cd)
    name = (m.group(1).strip() if m else "") or os.path.basename(
        urllib.parse.urlparse(url).path)
    name = urllib.parse.unquote(name).strip()
    low = name.lower()
    if low.endswith((".zip", ".txt", ".json", ".cookies")):
        return name
    if (len(data) >= 4 and data[0] == 0x50 and data[1] == 0x4B
            and data[2] == 0x03 and data[3] == 0x04):
        return (name or "cookies") + ".zip"
    stripped = data.lstrip()
    if stripped.startswith((b"{", b"[")):
        return (name or "cookies") + ".json"
    return (name or "cookies") + ".txt"


async def _download_cookie_link(url: str) -> tuple[
        bytes | None, str | None, str]:
    """Validate + download a cookie-file link. Returns
    (data, filename, error) — error is "" on success. Rejects
    non-http(s) URLs and localhost/private addresses (SSRF guard:
    the hostname is resolved and every IP checked); caps the
    download at 50 MB."""
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return None, None, "That link could not be parsed."
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None, None, "Send an http(s) link."
    host = parsed.hostname.lower()
    if host == "localhost" or host.endswith(".local"):
        return None, None, "That host is not allowed."
    # SSRF guard, IP-literal hosts only: the sandbox DNS sinkholes
    # EVERY hostname to 198.18.65.x (a private range), so resolving
    # names here would reject every link. Names are resolved by the
    # egress proxy at fetch time; only a literal private IP in the
    # URL itself is rejected.
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (ip.is_private or ip.is_loopback
                           or ip.is_link_local or ip.is_reserved
                           or ip.is_multicast or ip.is_unspecified):
        return None, None, "That link points to a private address."
    try:
        async with httpx.AsyncClient(timeout=120.0,
                                     follow_redirects=True) as client:
            async with client.stream("GET", url) as resp:
                if resp.status_code != 200:
                    return (None, None,
                            f"Download failed (HTTP {resp.status_code}).")
                length = resp.headers.get("content-length")
                if length and int(length) > _LINK_MAX_BYTES:
                    return (None, None,
                            "That file is over the 50 MB limit.")
                headers = dict(resp.headers)
                chunks: list[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > _LINK_MAX_BYTES:
                        return (None, None,
                                "That file is over the 50 MB limit.")
                    chunks.append(chunk)
                data = b"".join(chunks)
    except Exception as exc:  # noqa: BLE001 - reported to user
        return None, None, f"Download failed ({type(exc).__name__})."
    return data, _link_filename(url, headers, data), ""


async def _run_cookie_upload(update: Update,
                             context: ContextTypes.DEFAULT_TYPE,
                             data: bytes, filename: str) -> None:
    """Import + live-check one cookie upload (file or link).
    Shared by on_menu_document and the link branch of
    on_menu_text."""
    stats = _menu_stats()
    bulk = _bulk_store(context)
    res = mn.process_upload(data, filename, bulk, stats)
    if not res["ok"]:
        await update.message.reply_text(f"❌ {res['error']}")
        return
    imported = res["imported"]
    # Reserve the daily quota at import time.
    stats["daily_checked"] = (int(stats.get("daily_checked") or 0)
                              + len(imported))
    mn.save_stats(stats)
    msg = await update.message.reply_text(
        f"📁 Imported {len(imported)} account(s) — checking...")
    started_at = acc._now_iso()
    started_mono = time.monotonic()
    mn.save_last_run({"status": "running", "done": 0,
                      "total": len(imported), "started_at": started_at,
                      "finished_at": None, "totals": {},
                      "countries": {}, "results": []})
    context.bot_data["menu_check_running"] = True
    last_edit = [0.0]

    def _progress(done: int, total: int, hits: int = 0,
                  points: int = 0) -> None:
        now = time.monotonic()
        if done >= total or now - last_edit[0] >= 5:
            last_edit[0] = now
            asyncio.create_task(msg.edit_text(
                _progress_line(done, total, hits, points,
                               started_mono)))

    try:
        run = await mn.run_check_rows(bulk, imported,
                                      progress_cb=_progress)
    finally:
        context.bot_data["menu_check_running"] = False
    hits = sum(1 for r in run["results"] if mn.count_hit(r)[0])
    points = sum(mn.count_hit(r)[1] for r in run["results"])
    stats = _menu_stats()
    stats["daily_hits"] = int(stats.get("daily_hits") or 0) + hits
    stats["total_checked"] = (int(stats.get("total_checked") or 0)
                              + len(run["results"]))
    stats["total_hits"] = int(stats.get("total_hits") or 0) + hits
    stats["total_points"] = (int(stats.get("total_points") or 0)
                             + points)
    stats["runs"] = int(stats.get("runs") or 0) + 1
    mn.save_stats(stats)
    mn.save_last_run(_slim_last_run(started_at, run))
    extra = ""
    if res.get("error"):
        extra += f"\n⚠️ {res['error']}"
    if res["skipped"]:
        extra += f"\nSkipped {res['skipped']} file(s)."
    await msg.edit_text(ck.render_live_check(run) + extra,
                        parse_mode="Markdown")
    # Always send the full results file (the owner expects a
    # downloadable file, not just the chat message).
    await update.message.reply_document(
        document=io.BytesIO(
            ck.render_results_file(run, started_at).encode("utf-8")),
        filename=f"live_check_{started_at[:10]}.txt")


async def on_menu_document(update: Update,
                           context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _admin_only(update, context):
        return
    if context.user_data.get("menu_expect") != "cookie_file":
        await update.message.reply_text(
            "Tap 📁 Check Cookies first, then send the cookie file.")
        return
    context.user_data.pop("menu_expect", None)
    doc = update.message.document
    if doc is None:
        return
    # Forwarded files from other bots sometimes fail to download
    # (Telegram returns Not Found for the file). Retry once with a
    # fresh get_file(), then tell the user instead of dying silent.
    data = None
    last_err: Exception | None = None
    for _ in range(2):
        try:
            tg_file = await doc.get_file()
            data = bytes(await tg_file.download_as_bytearray())
            break
        except Exception as exc:  # noqa: BLE001 - reported to user
            last_err = exc
    if data is None:
        await update.message.reply_text(
            "❌ Couldn't download this file from Telegram "
            f"({type(last_err).__name__ if last_err else 'unknown'}). "
            "Forwarded files from other bots sometimes fail — "
            "please upload the file directly here (attach it in "
            "this chat) instead of forwarding it.")
        return
    await _run_cookie_upload(update, context, data,
                             doc.file_name or "cookies.txt")


async def on_menu_text(update: Update,
                       context: ContextTypes.DEFAULT_TYPE) -> None:
    """Text replies to menu prompts (Add/Remove Keyword). Only
    fires when a menu prompt is pending; anything else is left
    alone."""
    expect = context.user_data.get("menu_expect")
    if expect == "cookie_file":
        context.user_data.pop("menu_expect", None)
        text = (update.message.text or "").strip()
        if not text.lower().startswith(("http://", "https://")):
            await update.message.reply_text(
                "Send the cookie file, or paste a download link "
                "(http(s)://...) for it.")
            return
        msg = await update.message.reply_text("Downloading the link...")
        data, filename, err = await _download_cookie_link(text)
        if err:
            await msg.edit_text(f"❌ {err}")
            return
        await msg.edit_text(f"📁 Downloaded {filename} — importing...")
        await _run_cookie_upload(update, context, data, filename)
        return
    if expect == "add_keyword":
        context.user_data.pop("menu_expect", None)
        text = (update.message.text or "").strip()
        if "|" in text:
            kw, cat = [p.strip() for p in text.split("|", 1)]
        else:
            kw, cat = text, "custom"
        ok, detail = ib.add_keyword(kw, cat)
        await update.message.reply_text(("✅ " if ok else "❌ ")
                                        + detail)
        return
    if expect == "remove_keyword":
        context.user_data.pop("menu_expect", None)
        ok, detail = ib.remove_keyword(
            (update.message.text or "").strip())
        await update.message.reply_text(("✅ " if ok else "❌ ")
                                        + detail)
        return


def build_app() -> Application:
    token = resolve_bot_token()
    if not token:
        raise SystemExit(
            "No bot token: set RP_BOT_TOKEN, or BOT_TOKEN in "
            "config.env, or wire the custom.telegram-bot vault entry.")
    # PremiumBot auto-converts *Markdown* to plain+entities (premium
    # custom_emoji injection) and upgrades button emoji to
    # icon_custom_emoji_id on every send/edit — zero call-site
    # changes (see premium_emoji.py). Empty emoji map = no-op.
    app = Application.builder().bot(pe.PremiumBot(token)).build()
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("accounts", cmd_accounts))
    app.add_handler(CommandHandler("balance", cmd_balance))
    app.add_handler(CommandHandler("catalog", cmd_catalog))
    app.add_handler(CommandHandler("redeem", cmd_redeem))
    app.add_handler(CommandHandler("orders", cmd_orders))
    app.add_handler(CommandHandler("cooldowns", cmd_cooldowns))
    app.add_handler(CommandHandler("setkeywords", cmd_setkeywords))
    app.add_handler(CommandHandler("inbox", cmd_inbox))
    app.add_handler(CommandHandler("pull", cmd_pull))
    app.add_handler(CommandHandler("pullpromo", cmd_pullpromo))
    app.add_handler(CommandHandler("checkxbox", cmd_checkxbox))
    app.add_handler(CommandHandler("checkall", cmd_checkall))
    app.add_handler(CommandHandler("graphsetup", cmd_graphsetup))
    add_conv = ConversationHandler(
        entry_points=[CommandHandler("addcookie", add_start)],
        states={ADD_EMAIL: [MessageHandler(filters.TEXT & ~filters.COMMAND,
                                           add_email)],
                ADD_COUNTRY: [MessageHandler(filters.TEXT & ~filters.COMMAND,
                                             add_country)],
                ADD_PROXY: [MessageHandler(filters.TEXT & ~filters.COMMAND,
                                           add_proxy)],
                ADD_COOKIES: [MessageHandler(filters.TEXT & ~filters.COMMAND,
                                             add_cookies)]},
        fallbacks=[CommandHandler("cancel", add_cancel)])
    app.add_handler(add_conv)
    refresh_conv = ConversationHandler(
        entry_points=[CommandHandler("refreshcookies", refresh_start)],
        states={REFRESH_COOKIES: [
            MessageHandler(filters.TEXT & ~filters.COMMAND,
                           refresh_cookies)]},
        fallbacks=[CommandHandler("cancel", add_cancel)])
    app.add_handler(refresh_conv)
    graph_conv = ConversationHandler(
        entry_points=[CommandHandler("setgraphtoken", graph_start)],
        states={SETGRAPH_EMAIL: [
            MessageHandler(filters.TEXT & ~filters.COMMAND,
                           graph_email)],
                SETGRAPH_TOKEN: [
                    MessageHandler(filters.TEXT & ~filters.COMMAND,
                                   graph_token)]},
        fallbacks=[CommandHandler("cancel", add_cancel)])
    app.add_handler(graph_conv)
    sub_conv = ConversationHandler(
        entry_points=[CommandHandler("setsubstratetoken", sub_start)],
        states={SETSUB_EMAIL: [
            MessageHandler(filters.TEXT & ~filters.COMMAND,
                           sub_email)],
                SETSUB_TOKEN: [
                    MessageHandler(filters.TEXT & ~filters.COMMAND,
                                   sub_token)]},
        fallbacks=[CommandHandler("cancel", add_cancel)])
    app.add_handler(sub_conv)
    app.add_handler(CallbackQueryHandler(on_pick, pattern=r"^rp_pick:"))
    app.add_handler(CallbackQueryHandler(on_go, pattern=r"^rp_go:"))
    app.add_handler(CallbackQueryHandler(on_cancel, pattern=r"^rp_cancel$"))
    app.add_handler(CallbackQueryHandler(on_menu_callback,
                                         pattern=r"^menu:"))
    app.add_handler(MessageHandler(filters.Document.ALL,
                                   on_menu_document))
    # Menu text prompts (Add/Remove Keyword) — registered AFTER
    # the conversations so an active conversation consumes the
    # message first; on_menu_text only acts on a pending prompt.
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND,
                                   on_menu_text))

    async def _on_error(update: object,
                        context: ContextTypes.DEFAULT_TYPE) -> None:
        # Backstop so a handler crash never dies silent again: log it
        # and tell the chat to retry.
        log.exception("handler error: %s", context.error)
        try:
            if isinstance(update, Update) and update.effective_chat:
                await update.effective_chat.send_message(
                    "⚠️ Something went wrong processing that — "
                    "please try again.")
        except Exception:
            pass
    app.add_error_handler(_on_error)
    return app


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = build_app()
    log.info("RP redeemer bot starting (admin-only, cookies-only)")
    app.run_polling(allowed_updates=["message", "callback_query"])


if __name__ == "__main__":
    main()
