"""
VALKYRION v4 - Bot de sécurité Telegram (multi-groupes)
Hébergement : Render  |  Base de données : Prisma Postgres

Variables d'environnement :
    BOT_TOKEN       token @BotFather
    DATABASE_URL    URL « pooled » Prisma Postgres
                    (postgres://USER:PASSWORD@pooled.db.prisma.io:5432/postgres?sslmode=require)
    GROUP_IDS       groupes protégés, séparés par des virgules.
                    Ex :  -1001111111111,-1002222222222
                    (l'ancienne variable GROUP_ID fonctionne toujours)
    ADMIN_CHAT_ID   chat privé des admins (rapports, preuves, décisions),
                    utilisé par défaut pour tous les groupes.
    BAN_ALL_GROUPS  (optionnel) 1 = /arnaque bannit aussi dans vos autres groupes
                    où vous êtes admin. Défaut : 0.
    WEBHOOK_URL     (optionnel) auto-détecté sur un Web Service Render.
    MIN_SUBSCRIBERS (optionnel) abonnés minimum du canal exigé. Défaut : 9000 (~10 k).
    ALLOW_PRIVATE_CHANNEL (optionnel) 1 = accepter un canal privé (non vérifiable). Défaut : 0.
    VERIFY_TIMEOUT_MIN (optionnel) minutes pour finir la vérification. Défaut : 15.
    (Ces 3 valeurs ne sont que des DÉFAUTS : chaque admin peut les régler par groupe
     avec /admin en message privé avec le bot. Les réglages sont gardés dans la base.)

Un groupe peut avoir son propre chat admin :
    GROUP_IDS=-1001111111111:-1009999999999,-1002222222222
    (format  groupe:chat_admin ; sans « :chat_admin » => ADMIN_CHAT_ID)
"""
import hashlib
import hmac
import html
import json
import logging
import os
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

import asyncpg
from telegram import (
    ChatMember, ChatPermissions, InlineKeyboardButton, InlineKeyboardMarkup,
    InputMediaPhoto, Update,
)
from telegram.constants import ParseMode
from telegram.ext import (
    Application, CallbackQueryHandler, ChatMemberHandler, CommandHandler,
    ContextTypes, MessageHandler, filters,
)

# ───────────────────────── CONFIG ─────────────────────────
BOT_TOKEN = os.environ["BOT_TOKEN"]
DATABASE_URL = os.environ["DATABASE_URL"]
if not re.search(r"[?&]sslmode=(require|verify-ca|verify-full)(&|$)", DATABASE_URL):
    raise SystemExit("DATABASE_URL doit imposer le chiffrement : ajoutez ?sslmode=require")
# Secret que Telegram renvoie à chaque appel du webhook (dérivé du token, jamais publié).
WEBHOOK_SECRET = hmac.new(BOT_TOKEN.encode(), b"valkyrion-webhook", hashlib.sha256).hexdigest()
WEBHOOK_URL = os.getenv("WEBHOOK_URL") or os.getenv("RENDER_EXTERNAL_URL")
PORT = int(os.getenv("PORT", "10000"))
BAN_ALL_GROUPS = os.getenv("BAN_ALL_GROUPS", "0").strip() in ("1", "true", "yes", "oui")

VERIFY_TIMEOUT_MIN = int(os.getenv("VERIFY_TIMEOUT_MIN", "15"))  # temps avant expulsion
MIN_SUBSCRIBERS = int(os.getenv("MIN_SUBSCRIBERS", "9000"))     # « environ 10 k »
ALLOW_PRIVATE_CHANNEL = os.getenv("ALLOW_PRIVATE_CHANNEL", "0").strip() in ("1", "true", "yes", "oui")


def parse_groups() -> dict[int, int]:
    """Retourne {id_groupe: id_chat_admin}."""
    raw = os.getenv("GROUP_IDS") or os.getenv("GROUP_ID") or ""
    default_admin = os.getenv("ADMIN_CHAT_ID")
    groups: dict[int, int] = {}
    for item in re.split(r"[,\s;]+", raw.strip()):
        if not item:
            continue
        g, _, a = item.partition(":")
        admin = a or default_admin
        if not admin:
            raise SystemExit(f"Pas de chat admin pour le groupe {g} : définissez ADMIN_CHAT_ID.")
        groups[int(g)] = int(admin)
    if not groups:
        raise SystemExit("Définissez GROUP_IDS (ex: -1001111111111,-1002222222222).")
    return groups


GROUPS: dict[int, int] = parse_groups()
ADMIN_CHATS: set[int] = set(GROUPS.values())

SUSPICIOUS_NAME = re.compile(
    r"(admin|support|official|officiel|binance|crypto|trader|invest|forex|"
    r"airdrop|giveaway|bot|helpdesk|moderator|mod)", re.I)
LINK_IN_NAME = re.compile(r"(t\.me|http|www\.|\.com|\.io|@)", re.I)

logging.basicConfig(format="%(asctime)s %(name)s %(levelname)s %(message)s", level=logging.INFO)
log = logging.getLogger("valkyrion")


class RedactSecrets(logging.Formatter):
    """Masque token, URL de base et secret webhook, y compris dans les traces d'erreur."""
    def format(self, record):
        out = super().format(record)
        for secret in (BOT_TOKEN, DATABASE_URL, WEBHOOK_SECRET):
            out = out.replace(secret, "***")
        return out


for _handler in logging.getLogger().handlers:
    _handler.setFormatter(RedactSecrets("%(asctime)s %(name)s %(levelname)s %(message)s"))
# httpx écrit l'URL complète des requêtes Telegram, token compris : on coupe ces logs.
for _noisy in ("httpx", "httpcore", "apscheduler"):
    logging.getLogger(_noisy).setLevel(logging.WARNING)

SCHEMA = """
CREATE TABLE IF NOT EXISTS pending (
    group_id    BIGINT NOT NULL,
    uid         BIGINT NOT NULL,
    name        TEXT,
    score       INT DEFAULT 0,
    photos      TEXT[] DEFAULT '{}',
    join_msg_id BIGINT,
    submitted   BOOLEAN DEFAULT FALSE,
    deadline    TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (group_id, uid)
);
CREATE TABLE IF NOT EXISTS members (
    group_id BIGINT NOT NULL,
    uid      BIGINT NOT NULL,
    username TEXT,
    name     TEXT,
    seen_at  TIMESTAMPTZ DEFAULT now(),
    PRIMARY KEY (group_id, uid)
);
CREATE INDEX IF NOT EXISTS members_username_idx ON members (group_id, lower(username));
CREATE TABLE IF NOT EXISTS reports (
    id              SERIAL PRIMARY KEY,
    group_id        BIGINT,
    target_id       BIGINT,
    target_username TEXT,
    target_name     TEXT,
    reported_by     BIGINT,
    reason          TEXT,
    evidence        TEXT,
    created_at      TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE IF NOT EXISTS group_settings (
    group_id        BIGINT PRIMARY KEY,
    min_subscribers INT,
    timeout_min     INT,
    allow_private   BOOLEAN,
    admin_chat      BIGINT
);
CREATE TABLE IF NOT EXISTS warns (
    group_id BIGINT NOT NULL,
    uid      BIGINT NOT NULL,
    count    INT NOT NULL DEFAULT 0,
    PRIMARY KEY (group_id, uid)
);
ALTER TABLE reports ADD COLUMN IF NOT EXISTS group_id BIGINT;
ALTER TABLE group_settings
    ADD COLUMN IF NOT EXISTS antiflood BOOLEAN,
    ADD COLUMN IF NOT EXISTS antifile  BOOLEAN,
    ADD COLUMN IF NOT EXISTS antiraid  BOOLEAN,
    ADD COLUMN IF NOT EXISTS newlinks  BOOLEAN,
    ADD COLUMN IF NOT EXISTS saved_perms TEXT,
    ADD COLUMN IF NOT EXISTS antichannel BOOLEAN;
ALTER TABLE members
    ADD COLUMN IF NOT EXISTS lang TEXT,
    ADD COLUMN IF NOT EXISTS joined_at TIMESTAMPTZ;
ALTER TABLE pending
    ADD COLUMN IF NOT EXISTS step TEXT DEFAULT 'channel_photo',
    ADD COLUMN IF NOT EXISTS channel_ref TEXT,
    ADD COLUMN IF NOT EXISTS channel_count INT,
    ADD COLUMN IF NOT EXISTS channel_owner TEXT,
    ADD COLUMN IF NOT EXISTS inviter_answer TEXT,
    ADD COLUMN IF NOT EXISTS inviter_id BIGINT,
    ADD COLUMN IF NOT EXISTS inviter_username TEXT,
    ADD COLUMN IF NOT EXISTS inviter_name TEXT,
    ADD COLUMN IF NOT EXISTS join_kind TEXT;
"""


# ───────────────────────── OUTILS ─────────────────────────
def db(ctx) -> asyncpg.Pool:
    return ctx.application.bot_data["db"]


def esc(s) -> str:
    return html.escape(str(s))


async def group_name(ctx, gid: int) -> str:
    cache = ctx.application.bot_data.setdefault("gnames", {})
    if gid not in cache:
        try:
            cache[gid] = (await ctx.bot.get_chat(gid)).title or str(gid)
        except Exception:
            return str(gid)
    return cache[gid]


async def remember(ctx, gid: int, user):
    """Mémorise id/@username pour retrouver quelqu'un via /arnaque @pseudo."""
    if user and not user.is_bot:
        await db(ctx).execute(
            """INSERT INTO members (group_id, uid, username, name, lang) VALUES ($1,$2,$3,$4,$5)
               ON CONFLICT (group_id, uid) DO UPDATE
               SET username=EXCLUDED.username, name=EXCLUDED.name, seen_at=now(),
                   lang=COALESCE(EXCLUDED.lang, members.lang)""",
            gid, user.id, user.username, user.full_name, user.language_code)


async def is_group_admin(ctx, gid: int, user_id: int) -> bool:
    try:
        m = await ctx.bot.get_chat_member(gid, user_id)
        return m.status in (ChatMember.ADMINISTRATOR, ChatMember.OWNER)
    except Exception:
        return False


async def has_right(ctx, gid: int, user_id: int, right: str) -> bool:
    """Propriétaire, ou admin possédant précisément ce droit."""
    try:
        m = await ctx.bot.get_chat_member(gid, user_id)
    except Exception:
        return False
    if m.status == ChatMember.OWNER:
        return True
    return m.status == ChatMember.ADMINISTRATOR and bool(getattr(m, right, False))


async def analyze_user(ctx, gid: int, user) -> tuple[int, list[str]]:
    score, why = 0, []
    full = f"{user.first_name or ''} {user.last_name or ''}".strip()

    if user.is_bot:
        score += 5; why.append("C'est un bot")
    if not user.username:
        score += 1; why.append("Pas de @username")
    try:
        photos = await ctx.bot.get_user_profile_photos(user.id, limit=1)
        if photos.total_count == 0:
            score += 2; why.append("Aucune photo de profil")
    except Exception:
        pass
    if SUSPICIOUS_NAME.search(full) or (user.username and SUSPICIOUS_NAME.search(user.username)):
        score += 2; why.append("Nom/pseudo avec mot-clé suspect")
    if LINK_IN_NAME.search(full):
        score += 3; why.append("Lien ou @ dans le nom")
    if re.search(r"[\u0400-\u04FF]", full) and re.search(r"[A-Za-z]", full):
        score += 2; why.append("Mélange de caractères (cyrillique + latin)")
    if len(full) <= 1:
        score += 1; why.append("Nom quasi vide")
    if getattr(user, "is_premium", False):
        score -= 1; why.append("Compte Premium (-1)")
    try:
        for a in await ctx.bot.get_chat_administrators(gid):
            an = (a.user.full_name or "").strip().lower()
            if an and an == full.lower() and a.user.id != user.id:
                score += 6; why.append(f"⚠️ Même nom que l'admin {a.user.full_name}")
    except Exception:
        pass
    return max(score, 0), why


def risk_label(score: int) -> str:
    return "🟢 Faible" if score <= 1 else "🟠 Moyen" if score <= 4 else "🔴 ÉLEVÉ"


async def lock_user(ctx, gid: int, uid: int):
    await ctx.bot.restrict_chat_member(
        gid, uid, permissions=ChatPermissions.no_permissions())


async def unlock_user(ctx, gid: int, uid: int):
    chat = await ctx.bot.get_chat(gid)
    saved = (await settings(ctx, gid))["saved_perms"]  # groupe verrouillé par /lock
    perms = (ChatPermissions.de_json(json.loads(saved), ctx.bot) if saved else chat.permissions) or ChatPermissions(
        can_send_messages=True, can_send_polls=True, can_send_other_messages=True,
        can_add_web_page_previews=True, can_invite_users=True)
    await ctx.bot.restrict_chat_member(gid, uid, permissions=perms)


async def kick(ctx, gid: int, uid: int, ban: bool, revoke: bool = False):
    await ctx.bot.ban_chat_member(gid, uid, revoke_messages=revoke)
    if not ban:  # simple expulsion : il pourra revenir
        await ctx.bot.unban_chat_member(gid, uid, only_if_banned=True)


async def delete_msg(ctx, chat_id, msg_id):
    if not msg_id:
        return
    try:
        await ctx.bot.delete_message(chat_id, msg_id)
    except Exception:
        pass


async def refresh_next_deadline(ctx):
    ctx.application.bot_data["next_deadline"] = await db(ctx).fetchval(
        "SELECT min(deadline) FROM pending WHERE NOT submitted")


# clé : (libellé, activé par défaut)
PROTECTIONS = {
    "antiflood": ("Anti-flood", True),
    "antifile": ("Bloquer les fichiers dangereux", True),
    "antiraid": ("Anti-raid", True),
    "newlinks": ("Bloquer les liens des nouveaux (24 h)", False),
    "antichannel": ("Bloquer les messages envoyés via un canal", True),
}
FLOOD_MAX, FLOOD_SECONDS, FLOOD_MUTE_MIN = 6, 8, 10
RAID_JOINS, RAID_SECONDS, RAID_LOCK_MIN = 8, 60, 10
DANGEROUS_FILE = re.compile(r"\.(apk|apks|apkm|xapk|exe|msi|msix|bat|cmd|scr|com|pif|vbs|vbe|js|jse|wsf|hta|jar|ps1|lnk|reg|dll|dex|sh)$", re.I)


async def settings(ctx, gid: int) -> dict:
    """Réglages d'un groupe : valeurs choisies par les admins en privé, sinon défauts Render."""
    row = await db(ctx).fetchrow("SELECT * FROM group_settings WHERE group_id=$1", gid)
    r = dict(row) if row else {}
    return {
        "min_subscribers": r.get("min_subscribers") or MIN_SUBSCRIBERS,
        "timeout_min": r.get("timeout_min") or VERIFY_TIMEOUT_MIN,
        "allow_private": ALLOW_PRIVATE_CHANNEL if r.get("allow_private") is None
                         else r["allow_private"],
        "admin_chat": r.get("admin_chat") or GROUPS[gid],
        **{k: default if r.get(k) is None else r[k] for k, (_, default) in PROTECTIONS.items()},
        "saved_perms": r.get("saved_perms"),
    }


def is_present(m) -> bool:
    """Vrai si la personne est réellement dans le groupe.
    Piège Telegram : un membre restreint (muté en attente de vérification) qui quitte
    garde le statut RESTRICTED avec is_member=False, il n'est pas « LEFT »."""
    if m.status in (ChatMember.MEMBER, ChatMember.ADMINISTRATOR, ChatMember.OWNER):
        return True
    if m.status == ChatMember.RESTRICTED:
        return bool(getattr(m, "is_member", True))
    return False


# ───────────────────── ARRIVÉE D'UN MEMBRE ─────────────────────
async def on_member_update(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    cmu = update.chat_member
    gid = cmu.chat.id
    if gid not in GROUPS:
        return
    cfg = await settings(ctx, gid)
    adm = cfg["admin_chat"]
    staff = (ChatMember.ADMINISTRATOR, ChatMember.OWNER)
    if cmu.old_chat_member.status in staff and cmu.new_chat_member.status not in staff:
        # un ex-admin ne doit plus recevoir les rapports ni les preuves
        await db(ctx).execute(
            "UPDATE group_settings SET admin_chat=NULL WHERE group_id=$1 AND admin_chat=$2",
            gid, cmu.new_chat_member.user.id)
        cfg = await settings(ctx, gid)
        adm = cfg["admin_chat"]
    was_in = is_present(cmu.old_chat_member)
    is_in = is_present(cmu.new_chat_member)

    # DÉPART : on efface le dossier en cours. S'il revient, tout est à refaire.
    if was_in and not is_in:
        u = cmu.new_chat_member.user
        p = await db(ctx).fetchrow(
            "DELETE FROM pending WHERE group_id=$1 AND uid=$2 RETURNING *", gid, u.id)
        if p:
            await delete_msg(ctx, gid, p["join_msg_id"])
            await refresh_next_deadline(ctx)
            if cmu.from_user and cmu.from_user.id == u.id:  # parti de lui-même
                try:
                    await ctx.bot.send_message(
                        adm,
                        f"🚪 [{esc(await group_name(ctx, gid))}] <b>{esc(u.full_name)}</b> "
                        f"(<code>{u.id}</code>) a quitté pendant la vérification. "
                        "S'il revient, il devra tout refaire.", parse_mode=ParseMode.HTML)
                except Exception as e:
                    log.warning("notif départ %s/%s: %s", gid, u.id, e)
        return

    # ARRIVÉE (ou retour) : nouvelle vérification complète
    if not (is_in and not was_in):
        return

    user = cmu.new_chat_member.user
    uid = user.id
    if user.is_bot:
        if not await is_group_admin(ctx, gid, cmu.from_user.id):
            await kick(ctx, gid, uid, ban=True)
            await ctx.bot.send_message(
                adm,
                f"🤖 [{esc(await group_name(ctx, gid))}] Bot <b>{esc(user.full_name)}</b> "
                "ajouté par un non-admin : banni.", parse_mode=ParseMode.HTML)
        return
    if await is_group_admin(ctx, gid, uid):
        return

    if cfg["antiraid"] and await raid_check(ctx, gid, adm):
        try:
            await kick(ctx, gid, uid, ban=False)  # expulsion simple : il pourra revenir
        except Exception as e:
            log.warning("anti-raid %s/%s: %s", gid, uid, e)
        return

    # Un ancien dossier encore là (départ manqué, bot arrêté…) : on le jette.
    old_msg = await db(ctx).fetchval(
        "SELECT join_msg_id FROM pending WHERE group_id=$1 AND uid=$2", gid, uid)
    await delete_msg(ctx, gid, old_msg)

    await remember(ctx, gid, user)
    await db(ctx).execute(
        "UPDATE members SET joined_at=$3 WHERE group_id=$1 AND uid=$2", gid, uid, cmu.date)
    await lock_user(ctx, gid, uid)  # mute immédiat

    score, why = await analyze_user(ctx, gid, user)
    deadline = datetime.now(timezone.utc) + timedelta(minutes=cfg["timeout_min"])
    kind, i_id, i_user, i_name = get_inviter(cmu, user)
    await db(ctx).execute(
        """INSERT INTO pending (group_id, uid, name, score, photos, join_msg_id, submitted, deadline,
                                step, channel_ref, channel_count, channel_owner, inviter_answer,
                                join_kind, inviter_id, inviter_username, inviter_name)
           VALUES ($1,$2,$3,$4,'{}',NULL,FALSE,$5,'channel_photo',NULL,NULL,NULL,NULL,$6,$7,$8,$9)
           ON CONFLICT (group_id, uid) DO UPDATE SET name=$3, score=$4, photos='{}',
           join_msg_id=NULL, submitted=FALSE, deadline=$5, step='channel_photo',
           channel_ref=NULL, channel_count=NULL, channel_owner=NULL, inviter_answer=NULL,
           join_kind=$6, inviter_id=$7, inviter_username=$8, inviter_name=$9""",
        gid, uid, user.full_name, score, deadline, kind, i_id, i_user, i_name)
    nd = ctx.application.bot_data.get("next_deadline")
    if nd is None or deadline < nd:
        ctx.application.bot_data["next_deadline"] = deadline

    uname = f"@{user.username}" if user.username else "—"
    report = (
        f"🛡 <b>Valkyrion — Nouveau membre</b>\n"
        f"🏷 Groupe : <b>{esc(await group_name(ctx, gid))}</b>\n"
        f"👤 {esc(user.full_name)} ({esc(uname)})\n🆔 <code>{uid}</code>\n"
        f"🌐 Langue de l'appli : {esc(user.language_code or 'inconnue')}\n"
        f"📊 Risque : {risk_label(score)} (score {score})\n"
        + ("• " + "\n• ".join(map(esc, why)) if why else "• Rien d'anormal détecté")
        + f"\n⏳ En attente de preuves ({cfg['timeout_min']} min)."
    )
    try:
        await ctx.bot.send_message(
            adm, report, parse_mode=ParseMode.HTML,
            reply_markup=InlineKeyboardMarkup([[
                InlineKeyboardButton("✅ Approuver", callback_data=f"ok:{gid}:{uid}"),
                InlineKeyboardButton("🚫 Bannir", callback_data=f"ban:{gid}:{uid}"),
            ]]))
    except Exception as e:
        log.error("❌ Impossible d'écrire dans le chat admin %s : %s "
                  "(ADMIN_CHAT_ID incorrect, ou le bot n'a pas été démarré/ajouté là-bas)", adm, e)

    bot_username = (await ctx.bot.get_me()).username
    msg = await ctx.bot.send_message(
        gid,
        f"🛡 <a href='tg://user?id={uid}'>{esc(user.first_name)}</a>, "
        "vérification requise pour pouvoir écrire.",
        parse_mode=ParseMode.HTML,
        reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton(
            "🔐 Commencer la vérification",
            url=f"https://t.me/{bot_username}?start=verify")]]),
    )
    await db(ctx).execute(
        "UPDATE pending SET join_msg_id=$3 WHERE group_id=$1 AND uid=$2", gid, uid, msg.message_id)

async def check_expired(ctx: ContextTypes.DEFAULT_TYPE):
    """Toutes les 30 s : expulse ceux qui n'ont pas envoyé leurs preuves à temps.
    Basé sur la base de données : survit aux redémarrages de Render."""
    nd = ctx.application.bot_data.get("next_deadline")
    if nd is None or datetime.now(timezone.utc) < nd:
        return  # rien à expirer : on ne touche pas à la base
    rows = await db(ctx).fetch(
        "SELECT * FROM pending WHERE deadline < now() AND NOT submitted")
    for p in rows:
        gid, uid = p["group_id"], p["uid"]
        try:
            await kick(ctx, gid, uid, ban=False)
        except Exception as e:
            log.warning("kick %s/%s: %s", gid, uid, e)
        await delete_msg(ctx, gid, p["join_msg_id"])
        await db(ctx).execute("DELETE FROM pending WHERE group_id=$1 AND uid=$2", gid, uid)
        if gid in GROUPS:
            await ctx.bot.send_message(
                (await settings(ctx, gid))["admin_chat"],
                f"⌛ [{esc(await group_name(ctx, gid))}] <b>{esc(p['name'])}</b> "
                f"(<code>{uid}</code>) expulsé : preuves non fournies à temps.",
                parse_mode=ParseMode.HTML)
    await refresh_next_deadline(ctx)


# ───────────────────── TEST EN MESSAGE PRIVÉ ─────────────────────
def _fmt(n: int) -> str:
    return f"{n:,}".replace(",", " ")


STEP_TEXT = {
    "channel_photo": (
        "📸 <b>Étape 1/4</b> — Envoyez une <b>capture d'écran de votre canal</b> "
        "où l'on voit clairement son nom et son nombre d'abonnés."),
    "owner_photo": (
        "👑 <b>Étape 2/4</b> — Envoyez une <b>capture prouvant que vous en êtes le propriétaire</b> "
        "(Infos du canal → Administrateurs, avec la mention « Propriétaire » à côté de votre nom)."),
    "channel_link": (
        "🔗 <b>Étape 3/4</b> — Envoyez le <b>@username ou le lien public</b> de ce canal "
        "(ex : @moncanal ou t.me/moncanal). Je vérifie moi-même le nombre d'abonnés."),
    "inviter": (
        "🤝 <b>Étape 4/4</b> — Quel est le <b>@username de la personne qui vous a invité</b> "
        "dans le groupe ? Répondez par un message texte."),
}


def parse_channel(text: str):
    """Retourne ('public', username) / ('private', None) / (None, None)."""
    t = text.strip()
    if re.fullmatch(r"(?i)(priv[ée]e?|private)", t) or "t.me/+" in t or "joinchat" in t:
        return "private", None
    m = re.search(r"(?:t\.me/|telegram\.me/|@)([A-Za-z][A-Za-z0-9_]{3,31})", t)
    if m:
        return "public", m.group(1)
    return None, None


def norm(s: str) -> str:
    s = (s or "").strip().lower()
    s = re.sub(r"^(https?://)?(t\.me/|telegram\.me/)", "", s)
    return s.lstrip("@").strip()


def get_inviter(cmu, user):
    """Qui a fait entrer la personne ? (ajoutée par un membre, ou via le lien d'un membre)."""
    if cmu.from_user and cmu.from_user.id != user.id:
        u = cmu.from_user
        return "added", u.id, u.username, u.full_name
    il = getattr(cmu, "invite_link", None)
    if il and il.creator:
        u = il.creator
        return "link", u.id, u.username, u.full_name
    return "unknown", None, None, None


def match_inviter(answer, kind, iusername, iname) -> str:
    if kind not in ("added", "link") or not (iusername or iname):
        return "⚠️ Non vérifiable (arrivée sans invitant identifiable : lien public ou recherche)"
    a = norm(answer)
    if (iusername and a == norm(iusername)) or (iname and a == norm(iname)):
        return "✅ Concordant avec l'invitant réel"
    return "❌ DIFFÉRENT de l'invitant réel"


async def send_proofs(ctx, p):
    """Envoie le dossier complet aux admins du groupe concerné."""
    gid, uid = p["group_id"], p["uid"]
    if gid not in GROUPS:
        return
    adm, gname = (await settings(ctx, gid))["admin_chat"], await group_name(ctx, gid)
    ph = list(p["photos"])[:2]
    try:
        await ctx.bot.send_media_group(adm, [
            InputMediaPhoto(ph[0], caption=f"📸 Canal — {p['name']} ({uid}) — {gname}"),
            InputMediaPhoto(ph[1], caption="👑 Preuve de propriété"),
        ])
    except Exception as e:
        log.warning("media %s/%s: %s", gid, uid, e)

    if p["channel_ref"] == "privé":
        canal = "⚠️ Canal PRIVÉ : abonnés non vérifiables automatiquement"
    else:
        canal = f"✅ {esc(p['channel_ref'])} — <b>{_fmt(p['channel_count'])}</b> abonnés (vérifié par le bot)"
    owner = {
        "yes": "✅ Telegram confirme que cette personne est la propriétaire",
        "no": "❌ Telegram indique un AUTRE propriétaire pour ce canal",
    }.get(p["channel_owner"], "⚠️ Propriété non vérifiable automatiquement : jugez la capture")

    kind = p["join_kind"]
    who = f"{p['inviter_name'] or '?'}" + (f" (@{p['inviter_username']})" if p["inviter_username"] else "")
    real = {"added": f"ajouté par {who}", "link": f"via un lien créé par {who}"}.get(
        kind, "inconnu (lien public ou recherche)")
    verdict = match_inviter(p["inviter_answer"], kind, p["inviter_username"], p["inviter_name"])

    await ctx.bot.send_message(
        adm,
        f"📬 <b>Dossier de vérification</b>\n"
        f"🏷 Groupe : <b>{esc(gname)}</b>\n"
        f"👤 <b>{esc(p['name'])}</b> — <code>{uid}</code> — risque {risk_label(p['score'])}\n\n"
        f"📺 {canal}\n👑 {owner}\n\n"
        f"🤝 Réponse donnée : <b>{esc(p['inviter_answer'])}</b>\n"
        f"📋 Arrivée réelle : {esc(real)}\n{verdict}\n\n"
        "Décision ?",
        parse_mode=ParseMode.HTML,
        reply_markup=InlineKeyboardMarkup([[
            InlineKeyboardButton("✅ Approuver", callback_data=f"ok:{gid}:{uid}"),
            InlineKeyboardButton("🚫 Bannir", callback_data=f"ban:{gid}:{uid}"),
        ]]))


def too_fast(ctx, uid: int, limit: int = 10, seconds: int = 30) -> bool:
    """Limite les messages privés traités (chacun coûte des requêtes)."""
    now = datetime.now(timezone.utc)
    hist = ctx.application.bot_data.setdefault("private_rate", defaultdict(deque))[uid]
    while hist and (now - hist[0]).total_seconds() > seconds:
        hist.popleft()
    if len(hist) >= limit:
        return True
    hist.append(now)
    return False


async def start_private(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if too_fast(ctx, uid):
        return
    rows = await db(ctx).fetch(
        "SELECT step, group_id FROM pending WHERE uid=$1 AND NOT submitted", uid)
    if not rows:
        if await db(ctx).fetchval("SELECT 1 FROM pending WHERE uid=$1", uid):
            await update.message.reply_text("✅ Votre dossier est chez les admins. Patientez.")
            return
        text, kb = await admin_home(ctx, uid)   # un admin voit son panneau de réglages
        if text is not None:
            await update.message.reply_text(text, parse_mode=ParseMode.HTML, reply_markup=kb)
        else:
            await update.message.reply_text("Aucune vérification en cours pour vous.")
        return
    cfgs = [await settings(ctx, r["group_id"]) for r in rows]
    need = max(c["min_subscribers"] for c in cfgs)
    delay = max(c["timeout_min"] for c in cfgs)
    await update.message.reply_text(
        "🛡 <b>Valkyrion — Vérification</b>\n\n"
        "Pour rejoindre le groupe, vous devez être <b>propriétaire d'un canal Telegram "
        f"d'environ 10 000 abonnés</b> (minimum {_fmt(need)}).\n\n"
        f"⏳ Vous avez {delay} minutes pour les 4 étapes.\n"
        "⚠️ Toute fausse preuve entraîne un bannissement.\n\n"
        + STEP_TEXT[rows[0]["step"]],
        parse_mode=ParseMode.HTML)


async def on_private_photo(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if too_fast(ctx, uid):
        return
    rows = await db(ctx).fetch("SELECT step FROM pending WHERE uid=$1 AND NOT submitted", uid)
    if not rows:
        return
    step = rows[0]["step"]
    if step not in ("channel_photo", "owner_photo"):
        await update.message.reply_text(
            "✍️ Cette étape demande un <b>message texte</b>.\n\n" + STEP_TEXT[step],
            parse_mode=ParseMode.HTML)
        return
    nxt = "owner_photo" if step == "channel_photo" else "channel_link"
    await db(ctx).execute(
        """UPDATE pending SET photos = array_append(photos, $2), step = $3
           WHERE uid=$1 AND NOT submitted AND step=$4""",
        uid, update.message.photo[-1].file_id, nxt, step)
    await update.message.reply_text("📥 Reçu.\n\n" + STEP_TEXT[nxt], parse_mode=ParseMode.HTML)


async def on_private_text(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if too_fast(ctx, uid):
        return
    rows = await db(ctx).fetch(
        "SELECT step, group_id FROM pending WHERE uid=$1 AND NOT submitted", uid)
    if not rows:
        return
    step = rows[0]["step"]
    text = (update.message.text or "").strip()
    reply = update.message.reply_text
    cfgs = [await settings(ctx, r["group_id"]) for r in rows]
    need = max(c["min_subscribers"] for c in cfgs)          # le plus strict des groupes
    allow_private = all(c["allow_private"] for c in cfgs)

    if step in ("channel_photo", "owner_photo"):
        await reply("📷 Cette étape demande une <b>photo</b>.\n\n" + STEP_TEXT[step],
                    parse_mode=ParseMode.HTML)
        return

    if step == "channel_link":
        kind, uname = parse_channel(text)
        if kind is None:
            await reply("❓ @username ou lien non reconnu.\n\n" + STEP_TEXT[step],
                        parse_mode=ParseMode.HTML)
            return
        count, owner = None, None
        if kind == "private":
            if not allow_private:
                await reply("🔒 Les canaux privés ne sont pas acceptés : donnez un canal "
                            "<b>public</b> pour que je vérifie ses abonnés.", parse_mode=ParseMode.HTML)
                return
            ref = "privé"
        else:
            try:
                chat = await ctx.bot.get_chat(f"@{uname}")
            except Exception:
                await reply("❌ Canal introuvable. Vérifiez le @ (le canal doit être public).")
                return
            if chat.type != "channel":
                await reply("❌ Ce n'est pas un canal Telegram.")
                return
            try:
                count = await ctx.bot.get_chat_member_count(chat.id)
            except Exception:
                await reply("⚠️ Impossible de lire le nombre d'abonnés. Réessayez dans un instant.")
                return
            if count < need:
                await reply(f"❌ Ce canal a <b>{_fmt(count)}</b> abonnés : le minimum est "
                            f"<b>{_fmt(need)}</b>. Envoyez un autre canal si vous en avez un.",
                            parse_mode=ParseMode.HTML)
                return
            ref = f"@{chat.username or uname}"
            owner = "unknown"
            try:  # meilleur effort : Telegram peut refuser selon le canal
                for a in await ctx.bot.get_chat_administrators(chat.id):
                    if a.status == ChatMember.OWNER:
                        owner = "yes" if a.user.id == uid else "no"
                        break
            except Exception:
                pass
        await db(ctx).execute(
            """UPDATE pending SET channel_ref=$2, channel_count=$3, channel_owner=$4, step='inviter'
               WHERE uid=$1 AND NOT submitted""", uid, ref, count, owner)
        ok = f"✅ Canal reçu ({_fmt(count)} abonnés).\n\n" if count else "✅ Canal reçu.\n\n"
        await reply(ok + STEP_TEXT["inviter"], parse_mode=ParseMode.HTML)
        return

    if step == "inviter":
        if len(text) < 2:
            await reply(STEP_TEXT["inviter"], parse_mode=ParseMode.HTML)
            return
        done = await db(ctx).fetch(
            """UPDATE pending SET inviter_answer=$2, submitted=TRUE, step='done'
               WHERE uid=$1 AND NOT submitted RETURNING *""", uid, text[:100])
        for p in done:
            await send_proofs(ctx, p)
        await reply("✅ Dossier transmis aux admins. Patientez pour la décision.")


# ───────────────────── DÉCISION ADMIN ─────────────────────
async def on_decision(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    action, gid_s, uid_s = q.data.split(":")
    gid, uid = int(gid_s), int(uid_s)
    if gid not in GROUPS or not await has_right(ctx, gid, q.from_user.id, "can_restrict_members"):
        await q.answer("Réservé aux admins de ce groupe.", show_alert=True)
        return
    p = await db(ctx).fetchrow(
        "SELECT * FROM pending WHERE group_id=$1 AND uid=$2", gid, uid)
    if not p:
        await q.answer("Déjà traité ou expiré.", show_alert=True)
        return
    gname = await group_name(ctx, gid)

    if action == "ok":
        await unlock_user(ctx, gid, uid)
        try:
            await ctx.bot.send_message(
                uid, f"✅ Vérification validée pour « {gname} ». Bienvenue !")
        except Exception:
            pass
        verdict = f"✅ Approuvé par {esc(q.from_user.full_name)}"
    else:
        await kick(ctx, gid, uid, ban=True)
        try:
            await ctx.bot.send_message(uid, f"🚫 Vérification refusée pour « {gname} ».")
        except Exception:
            pass
        verdict = f"🚫 Banni par {esc(q.from_user.full_name)}"

    await delete_msg(ctx, gid, p["join_msg_id"])
    await db(ctx).execute("DELETE FROM pending WHERE group_id=$1 AND uid=$2", gid, uid)
    await q.answer("Fait.")
    await q.edit_message_text(
        f"[{esc(gname)}] {esc(p['name'])} (<code>{uid}</code>) — {verdict}",
        parse_mode=ParseMode.HTML)


# ───────────────────── /arnaque et /deban (ADMINS) ─────────────────────
def allowed_chat(update: Update) -> bool:
    c = update.effective_chat
    return c.id in GROUPS or c.id in ADMIN_CHATS or c.type == "private"


async def resolve_group(ctx, update: Update, args: list[str]) -> tuple[int | None, list[str]]:
    """Groupe visé par une commande :
       • écrite dans un groupe protégé  -> ce groupe
       • écrite en privé               -> votre seul groupe, sinon 1er argument = id du groupe
       • écrite dans un chat admin     -> son groupe (ou 1er argument si partagé)"""
    chat = update.effective_chat
    if chat.id in GROUPS:
        return chat.id, args
    if chat.type == "private":
        mine = await my_groups(ctx, update.effective_user.id)
        if len(mine) == 1:
            return mine[0], args
        if args and args[0].lstrip("-").isdigit() and int(args[0]) in mine:
            return int(args[0]), args[1:]
        return None, args
    linked = [g for g, a in GROUPS.items() if a == chat.id]
    if len(linked) == 1:
        return linked[0], args
    if args and args[0].lstrip("-").isdigit() and int(args[0]) in linked:
        return int(args[0]), args[1:]
    return None, args


def anonymous_admin(update: Update) -> bool:
    """Admin qui écrit en mode « anonyme » dans son groupe."""
    sc = update.effective_message.sender_chat
    return bool(sc and sc.id == update.effective_chat.id and sc.id in GROUPS)


async def command_context(ctx, update: Update, right: str | None = None):
    """Vérifie le groupe et les droits. Retourne (gid, args), ou (None, []) avec explication."""
    msg = update.effective_message
    user = update.effective_user
    if not allowed_chat(update):
        return None, []
    gid, args = await resolve_group(ctx, update, list(ctx.args or []))
    if gid is None:
        if update.effective_chat.type == "private" and not await my_groups(ctx, user.id):
            await msg.reply_text("Réservé aux admins des groupes protégés.")
        else:
            await msg.reply_text(
                "Précisez le groupe, par exemple : /ban ID_GROUPE @pseudo\n"
                "/groupes affiche les identifiants.")
        return None, []
    if not anonymous_admin(update) and not await is_group_admin(ctx, gid, user.id):
        await msg.reply_text("⛔ Commande réservée aux admins du groupe.")
        return None, []
    if right and anonymous_admin(update):
        await msg.reply_text("⛔ Désactivez le mode anonyme : je dois vérifier vos droits.")
        return None, []
    if right and not await has_right(ctx, gid, user.id, right):
        await msg.reply_text("⛔ Votre rôle d'admin ne vous donne pas ce droit.")
        return None, []
    return gid, args


async def find_target(ctx, update: Update, gid: int, args: list[str]):
    """Personne visée : réponse à son message, mention, @pseudo ou ID.
    Retourne (id, nom, pseudo, reste_des_arguments, message_visé)."""
    msg = update.effective_message
    in_group = update.effective_chat.id == gid
    r = msg.reply_to_message
    # Dans un groupe à sujets, un message « répond » techniquement à la création du sujet.
    if r and not r.forum_topic_created:
        user = r.from_user
        if not in_group:  # message transféré : on vise son auteur d'origine
            origin = r.forward_origin
            user = getattr(origin, "sender_user", None) if origin else user
        elif r.sender_chat:
            user = None
        if user:
            await remember(ctx, gid, user)
            return user.id, user.full_name, user.username, args, r
        return None, None, None, args, r

    for e, text in msg.parse_entities(["text_mention"]).items():
        u = e.user
        rest = " ".join(args).replace(text, "", 1).split()
        return u.id, u.full_name, u.username, rest, None

    if not args:
        return None, None, None, args, None
    key, rest = args[0], args[1:]
    if key.isdigit():
        row = await db(ctx).fetchrow(
            "SELECT * FROM members WHERE group_id=$1 AND uid=$2", gid, int(key))
        if row:
            return row["uid"], row["name"], row["username"], rest, None
        return int(key), "inconnu", None, rest, None
    if key.startswith("@"):
        row = await db(ctx).fetchrow(
            "SELECT * FROM members WHERE group_id=$1 AND lower(username)=lower($2) "
            "ORDER BY seen_at DESC LIMIT 1", gid, key[1:])
        if row:
            return row["uid"], row["name"], row["username"], rest, None
    return None, None, None, args, None


NOT_FOUND = (
    "❓ Personne introuvable. Répondez à son message, ou donnez son ID.\n"
    "Un @pseudo ne marche que si la personne a déjà écrit dans le groupe "
    "(ou y est entrée) depuis que le bot est là.")


def explain(error: Exception) -> str:
    e = str(error).lower()
    if "not enough rights" in e or "chat_admin_required" in e:
        return ("le bot n'a pas le droit. Mettez-le admin avec « Bannir des utilisateurs » "
                "et « Supprimer des messages ».")
    if "user is an administrator" in e or "can't remove chat owner" in e:
        return "cette personne est admin du groupe."
    if "participant_id_invalid" in e or "user not found" in e:
        return "Telegram ne trouve pas cet utilisateur (vérifiez l'ID)."
    if "supergroup" in e:
        return "action possible seulement dans un supergroupe."
    log.warning("erreur non traduite : %r", error)
    return "erreur interne (détails dans les logs)."


async def moderation_target(ctx, update: Update):
    """Partie commune des commandes de modération."""
    gid, args = await command_context(ctx, update, "can_restrict_members")
    if gid is None:
        return None
    tid, name, uname, rest, target_msg = await find_target(ctx, update, gid, args)
    if tid is None:
        await update.effective_message.reply_text(NOT_FOUND)
        return None
    if tid == ctx.bot.id or tid == update.effective_user.id or await is_group_admin(ctx, gid, tid):
        await update.effective_message.reply_text("Impossible : cette personne est admin (ou c'est vous / le bot).")
        return None
    return gid, tid, name, rest, target_msg


async def forget_pending(ctx, gid: int, tid: int):
    p = await db(ctx).fetchrow(
        "DELETE FROM pending WHERE group_id=$1 AND uid=$2 RETURNING join_msg_id", gid, tid)
    if p:
        await delete_msg(ctx, gid, p["join_msg_id"])


async def done(ctx, update: Update, gid: int, text: str):
    where = "" if update.effective_chat.id == gid else f"\n🏷 {esc(await group_name(ctx, gid))}"
    await update.effective_message.reply_text(text + where, parse_mode=ParseMode.HTML)


def who(tid: int, name: str) -> str:
    return f"<a href='tg://user?id={tid}'>{esc(name)}</a> (<code>{tid}</code>)"


async def cmd_ban(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    t = await moderation_target(ctx, update)
    if not t:
        return
    gid, tid, name, rest, _ = t
    try:
        await kick(ctx, gid, tid, ban=True)
    except Exception as e:
        await update.effective_message.reply_text(f"❌ Ban échoué : {explain(e)}")
        return
    await forget_pending(ctx, gid, tid)
    reason = f"\n📝 {esc(' '.join(rest))}" if rest else ""
    await done(ctx, update, gid, f"🔨 {who(tid, name)} banni.{reason}")


async def cmd_kick(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    t = await moderation_target(ctx, update)
    if not t:
        return
    gid, tid, name, _, _ = t
    try:
        member = await ctx.bot.get_chat_member(gid, tid)
        if member.status in (ChatMember.LEFT, ChatMember.BANNED):
            await update.effective_message.reply_text("Cette personne n'est pas dans le groupe.")
            return
        await kick(ctx, gid, tid, ban=False)
    except Exception as e:
        await update.effective_message.reply_text(f"❌ Expulsion échouée : {explain(e)}")
        return
    await forget_pending(ctx, gid, tid)
    await done(ctx, update, gid, f"👢 {who(tid, name)} expulsé (il peut revenir).")


async def cmd_mute(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/mute @pseudo [30m|2h|1j]  (sans durée : jusqu'à /unmute)."""
    t = await moderation_target(ctx, update)
    if not t:
        return
    gid, tid, name, rest, _ = t
    until, label = None, "jusqu'à /unmute"
    if rest:
        m = re.fullmatch(r"(\d{1,3})([mhjd])", rest[0].lower())
        if not m or int(m.group(1)) == 0:
            await update.effective_message.reply_text("Durée non reconnue. Exemples : 30m, 2h, 1j.")
            return
        n, unit = int(m.group(1)), m.group(2)
        delta = {"m": timedelta(minutes=n), "h": timedelta(hours=n)}.get(unit, timedelta(days=n))
        if delta > timedelta(days=365):
            await update.effective_message.reply_text("Durée trop longue (365 jours maximum).")
            return
        until, label = datetime.now(timezone.utc) + delta, f"pendant {rest[0]}"
    try:
        await ctx.bot.restrict_chat_member(
            gid, tid, permissions=ChatPermissions.no_permissions(), until_date=until)
    except Exception as e:
        await update.effective_message.reply_text(f"❌ Mute échoué : {explain(e)}")
        return
    await done(ctx, update, gid, f"🔇 {who(tid, name)} réduit au silence {label}.")


async def cmd_unmute(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    t = await moderation_target(ctx, update)
    if not t:
        return
    gid, tid, name, _, _ = t
    try:
        await unlock_user(ctx, gid, tid)
    except Exception as e:
        await update.effective_message.reply_text(f"❌ Échec : {explain(e)}")
        return
    await forget_pending(ctx, gid, tid)
    await done(ctx, update, gid, f"🔊 {who(tid, name)} peut de nouveau écrire.")


async def cmd_warn(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """3 avertissements = bannissement."""
    t = await moderation_target(ctx, update)
    if not t:
        return
    gid, tid, name, rest, _ = t
    n = await db(ctx).fetchval(
        """INSERT INTO warns (group_id, uid, count) VALUES ($1,$2,1)
           ON CONFLICT (group_id, uid) DO UPDATE SET count = warns.count + 1
           RETURNING count""", gid, tid)
    reason = f"\n📝 {esc(' '.join(rest))}" if rest else ""
    if n < 3:
        await done(ctx, update, gid, f"⚠️ {who(tid, name)} averti ({n}/3).{reason}")
        return
    try:
        await kick(ctx, gid, tid, ban=True)
    except Exception as e:
        await update.effective_message.reply_text(f"❌ 3/3 atteint mais ban échoué : {explain(e)}")
        return
    await forget_pending(ctx, gid, tid)
    await db(ctx).execute("DELETE FROM warns WHERE group_id=$1 AND uid=$2", gid, tid)
    await done(ctx, update, gid, f"🔨 {who(tid, name)} banni (3/3 avertissements).{reason}")


async def cmd_unwarn(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    t = await moderation_target(ctx, update)
    if not t:
        return
    gid, tid, name, _, _ = t
    await db(ctx).execute("DELETE FROM warns WHERE group_id=$1 AND uid=$2", gid, tid)
    await done(ctx, update, gid, f"✅ Avertissements de {who(tid, name)} effacés.")


async def cmd_del(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """En réponse à un message du groupe : le supprime."""
    gid, _ = await command_context(ctx, update, "can_delete_messages")
    if gid is None:
        return
    msg = update.effective_message
    r = msg.reply_to_message
    if msg.chat_id != gid or not r or r.forum_topic_created:
        await msg.reply_text("Dans le groupe, répondez au message à supprimer avec /del.")
        return
    try:
        await ctx.bot.delete_message(gid, r.message_id)
    except Exception as e:
        await msg.reply_text(f"❌ Suppression échouée : {explain(e)}")
        return
    await delete_msg(ctx, gid, msg.message_id)


async def cmd_info(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    gid, args = await command_context(ctx, update)
    if gid is None:
        return
    tid, name, uname, _, _ = await find_target(ctx, update, gid, args)
    if tid is None:
        await update.effective_message.reply_text(NOT_FOUND)
        return
    try:
        status = (await ctx.bot.get_chat_member(gid, tid)).status
    except Exception:
        status = "inconnu"
    warns = await db(ctx).fetchval(
        "SELECT count FROM warns WHERE group_id=$1 AND uid=$2", gid, tid) or 0
    row = await db(ctx).fetchrow(
        "SELECT lang, joined_at FROM members WHERE group_id=$1 AND uid=$2", gid, tid)
    lang = (row and row["lang"]) or "inconnue"
    joined = (f"{row['joined_at']:%d/%m/%Y à %H:%M} UTC" if row and row["joined_at"]
              else "inconnue (entré avant cette mise à jour)")
    await done(ctx, update, gid,
               f"👤 {who(tid, name)}\n{esc('@' + uname if uname else 'pas de @username')}\n"
               f"Statut : {esc(status)}\n📅 Entré dans le groupe : {joined}\n"
               f"🌐 Langue de l'appli : {esc(lang)}\nAvertissements : {warns}/3")


async def cmd_diag(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """Montre les droits réels du bot dans le groupe."""
    gid, _ = await command_context(ctx, update)
    if gid is None:
        return
    try:
        me = await ctx.bot.get_chat_member(gid, ctx.bot.id)
    except Exception as e:
        await update.effective_message.reply_text(f"❌ Groupe inaccessible : {explain(e)}")
        return
    def ok(attr):
        return "✅" if getattr(me, attr, False) else "❌"
    await done(ctx, update, gid,
               "🩺 <b>Droits du bot</b>\n"
               f"{'✅' if me.status == ChatMember.ADMINISTRATOR else '❌'} Administrateur\n"
               f"{ok('can_restrict_members')} Bannir / restreindre\n"
               f"{ok('can_delete_messages')} Supprimer des messages")


HELP = (
    "🛡 <b>Commandes admin</b>\n"
    "En répondant au message, ou avec @pseudo / ID :\n"
    "/ban [raison] — bannir\n/deban — débannir\n/kick — expulser\n"
    "/mute [30m|2h|1j] — faire taire\n/unmute — rendre la parole\n"
    "/warn [raison] — avertir (3 = ban)\n/unwarn — effacer les avertissements\n"
    "/arnaque [raison] — ban, suppression des messages et rapport\n"
    "/info — fiche d'un membre\n/del — supprimer un message\n"
    "/lock — fermer le groupe\n/unlock — le rouvrir\n"
    "/diag — droits du bot\n/groupes — liste des groupes\n/admin — réglages (en privé)\n\n"
    "En privé avec plusieurs groupes : /ban ID_GROUPE @pseudo")


async def cmd_aide(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    gid_ok = allowed_chat(update) and (
        anonymous_admin(update) or await my_groups(ctx, update.effective_user.id))
    if gid_ok:
        await update.effective_message.reply_text(HELP, parse_mode=ParseMode.HTML)


async def on_error(update: object, ctx: ContextTypes.DEFAULT_TYPE):
    log.error("Erreur", exc_info=ctx.error)
    if isinstance(update, Update) and update.effective_message and update.effective_message.text \
            and update.effective_message.text.startswith("/"):
        try:
            await update.effective_message.reply_text(f"❌ Erreur : {explain(ctx.error)}")
        except Exception:
            pass


async def cmd_arnaque(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """
    Admins uniquement. Dans un groupe protégé ou dans un chat admin :
      • en RÉPONSE au message de l'arnaqueur :   /arnaque [raison]
      • avec un pseudo :                         /arnaque @pseudo [raison]
      • avec un id :                             /arnaque 123456789 [raison]
    Chat admin partagé par plusieurs groupes : /arnaque ID_GROUPE @pseudo [raison]
    """
    msg = update.effective_message
    admin = update.effective_user
    chat_id = update.effective_chat.id
    gid, args = await command_context(ctx, update, "can_restrict_members")
    if gid is None:
        return
    adm = (await settings(ctx, gid))["admin_chat"]

    tid, tname, tuser, args, evidence_msg = await find_target(ctx, update, gid, args)
    if tid is None:
        await msg.reply_text(NOT_FOUND)
        return
    if tid == admin.id or await is_group_admin(ctx, gid, tid):
        await msg.reply_text("Impossible : cette personne est admin.")
        return

    reason = " ".join(args).strip()[:500] or "Arnaque / tentative d'escroquerie"
    evidence = ""
    in_group = chat_id == gid
    if evidence_msg:
        evidence = (evidence_msg.text or evidence_msg.caption or "[message sans texte]")[:1000]
        if in_group:
            try:  # copie la preuve dans le chat admin avant suppression
                await evidence_msg.forward(adm)
            except Exception:
                pass

    # Groupes concernés
    targets = [gid]
    if BAN_ALL_GROUPS:
        for g in GROUPS:
            if g != gid and await has_right(ctx, g, admin.id, "can_restrict_members"):
                targets.append(g)

    banned_in = []
    for g in targets:
        try:
            await kick(ctx, g, tid, ban=True, revoke=True)
            banned_in.append(await group_name(ctx, g))
        except Exception as e:
            log.warning("ban %s dans %s: %s", tid, g, e)

    if evidence_msg and in_group:
        await delete_msg(ctx, gid, evidence_msg.message_id)
    if in_group:
        await delete_msg(ctx, gid, msg.message_id)

    await db(ctx).execute(
        "DELETE FROM pending WHERE uid=$1 AND group_id = ANY($2::bigint[])", tid, targets)
    rid = await db(ctx).fetchval(
        """INSERT INTO reports (group_id, target_id, target_username, target_name,
                                reported_by, reason, evidence)
           VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id""",
        gid, tid, tuser, tname, admin.id, reason, evidence)

    uname = f"@{tuser}" if tuser else "(pas de @username)"
    tg_text = (
        f"Scam report\nUser ID: {tid}\nUsername: {uname}\nName: {tname}\n"
        f"Reason: {reason}\n" + (f"Message: {evidence}\n" if evidence else "")
    )
    if not banned_in:
        await msg.reply_text("❌ Ban échoué. Tapez /diag pour vérifier les droits du bot.")
    await ctx.bot.send_message(
        adm,
        f"🚨 <b>Arnaque #{rid}</b> — "
        f"{'🔨 banni de : ' + esc(', '.join(banned_in)) if banned_in else '⚠️ ban échoué'}"
        f"\nPar {esc(admin.full_name)}\n"
        f"👤 <a href='tg://user?id={tid}'>{esc(tname)}</a> ({esc(uname)}) — <code>{tid}</code>\n"
        f"📝 {esc(reason)}\n\n"
        "📨 <b>Pour le signaler à Telegram</b> (le bot ne peut pas le faire lui-même) :\n"
        "1. Ouvrez son profil → ⋮ → <i>Signaler</i> → <i>Arnaque</i>, ou\n"
        "2. Envoyez le texte ci-dessous au support / à abuse@telegram.org :\n"
        f"<pre>{esc(tg_text)}</pre>",
        parse_mode=ParseMode.HTML,
        reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton(
            "🔗 Support Telegram", url="https://telegram.org/support")]]),
    )
    if update.effective_chat.type == "private" and chat_id != adm:
        await msg.reply_text("✅ Fait. Le rapport a été envoyé dans votre chat admin.")


async def cmd_deban(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/deban @pseudo | ID, ou en réponse à un message."""
    gid, args = await command_context(ctx, update, "can_restrict_members")
    if gid is None:
        return
    tid, name, _, _, _ = await find_target(ctx, update, gid, args)
    if tid is None:
        await update.effective_message.reply_text(NOT_FOUND)
        return
    try:
        await ctx.bot.unban_chat_member(gid, tid, only_if_banned=True)
    except Exception as e:
        await update.effective_message.reply_text(f"❌ Échec : {explain(e)}")
        return
    await done(ctx, update, gid, f"✅ {who(tid, name)} n'est plus banni.")


async def cmd_groupes(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/groupes : liste des groupes protégés (admins)."""
    chat_id = update.effective_chat.id
    if not allowed_chat(update):
        return
    mine = await my_groups(ctx, update.effective_user.id)
    if not mine:
        return
    lines = []
    for g in mine:
        a = (await settings(ctx, g))["admin_chat"]
        try:
            await ctx.bot.send_chat_action(a, "typing")
            etat = "✅ chat admin joignable"
        except Exception:
            etat = "❌ chat admin INJOIGNABLE (vérifiez ADMIN_CHAT_ID)"
        lines.append(f"• {esc(await group_name(ctx, g))} — <code>{g}</code>\n   {etat} (<code>{a}</code>)")
    await update.effective_message.reply_text(
        "🛡 <b>Groupes protégés par Valkyrion</b>\n" + "\n".join(lines),
        parse_mode=ParseMode.HTML)


# ───────────────────── ADMINISTRATION EN MESSAGE PRIVÉ ─────────────────────
_SETTING_COLUMNS = {"min_subscribers", "timeout_min", "allow_private", "admin_chat",
                    "saved_perms", *PROTECTIONS}


async def set_setting(ctx, gid: int, col: str, val):
    assert col in _SETTING_COLUMNS
    await db(ctx).execute(
        f"""INSERT INTO group_settings (group_id, {col}) VALUES ($1, $2)
            ON CONFLICT (group_id) DO UPDATE SET {col} = $2""", gid, val)


async def my_groups(ctx, uid: int) -> list[int]:
    """Groupes protégés dont cette personne est admin."""
    return [g for g in GROUPS if await is_group_admin(ctx, g, uid)]


def _btn(label: str, data: str) -> InlineKeyboardButton:
    return InlineKeyboardButton(label, callback_data=data)


async def panel(ctx, gid: int, single: bool):
    cfg = await settings(ctx, gid)
    custom = cfg["admin_chat"] != GROUPS[gid]
    text = (
        f"🛡 <b>Réglages — {esc(await group_name(ctx, gid))}</b>\n\n"
        f"👥 Abonnés minimum du canal : <b>{_fmt(cfg['min_subscribers'])}</b>\n"
        f"⏳ Délai de vérification : <b>{cfg['timeout_min']} min</b>\n"
        f"🔒 Canal privé : <b>{'accepté' if cfg['allow_private'] else 'refusé'}</b>\n"
        f"📩 Rapports et preuves : <b>{'dans un chat privé personnalisé' if custom else 'dans le chat admin par défaut'}</b>\n\n"
        "Commandes utilisables ici en privé : /arnaque, /deban, /groupes"
    )
    rows = [
        [_btn("➖ 1 000", f"cfg:{gid}:min:-1000"), _btn(f"👥 {_fmt(cfg['min_subscribers'])}", "noop"),
         _btn("➕ 1 000", f"cfg:{gid}:min:1000")],
        [_btn("➖ 5 min", f"cfg:{gid}:time:-5"), _btn(f"⏳ {cfg['timeout_min']} min", "noop"),
         _btn("➕ 5 min", f"cfg:{gid}:time:5")],
        [_btn(f"🔒 Canal privé : {'accepté' if cfg['allow_private'] else 'refusé'} (changer)",
              f"cfg:{gid}:priv")],
        [_btn("📩 Recevoir les rapports ICI", f"cfg:{gid}:here")],
        [_btn("↩️ Remettre le chat admin par défaut", f"cfg:{gid}:reset")],
    ]
    for key, (label, _) in PROTECTIONS.items():
        rows.append([_btn(f"{'✅' if cfg[key] else '❌'} {label}", f"cfg:{gid}:tog:{key}")])
    if not single:
        rows.append([_btn("⬅️ Mes groupes", "cfg:list")])
    return text, InlineKeyboardMarkup(rows)


async def admin_home(ctx, uid: int):
    mine = await my_groups(ctx, uid)
    if not mine:
        return None, None
    if len(mine) == 1:
        return await panel(ctx, mine[0], single=True)
    rows = [[_btn(await group_name(ctx, g), f"cfg:{g}:open")] for g in mine]
    return ("🛡 <b>Valkyrion — Administration</b>\nChoisissez le groupe à configurer :",
            InlineKeyboardMarkup(rows))


async def cmd_admin(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if update.effective_chat.type != "private":
        return
    text, kb = await admin_home(ctx, update.effective_user.id)
    if text is None:
        await update.message.reply_text("Réservé aux admins des groupes protégés par Valkyrion.")
        return
    await update.message.reply_text(text, parse_mode=ParseMode.HTML, reply_markup=kb)


async def on_cfg(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    if q.data == "noop":
        await q.answer()
        return
    if q.message.chat.type != "private":
        await q.answer("La configuration se fait uniquement en privé avec le bot.", show_alert=True)
        return
    uid = q.from_user.id
    p = q.data.split(":")

    if p[1] == "list":
        text, kb = await admin_home(ctx, uid)
    else:
        gid = int(p[1])
        if gid not in GROUPS or not await is_group_admin(ctx, gid, uid):
            await q.answer("Réservé aux admins de ce groupe.", show_alert=True)
            return
        act = p[2]
        if act in ("here", "reset"):  # destination des preuves : propriétaire seulement
            m = await ctx.bot.get_chat_member(gid, uid)
            if m.status != ChatMember.OWNER:
                await q.answer("Réservé au propriétaire du groupe.", show_alert=True)
                return
        elif act != "open" and not await has_right(ctx, gid, uid, "can_restrict_members"):
            await q.answer("Il vous faut le droit de bannir.", show_alert=True)
            return
        cfg = await settings(ctx, gid)
        if act == "min":
            await set_setting(ctx, gid, "min_subscribers",
                              max(1000, min(1_000_000, cfg["min_subscribers"] + int(p[3]))))
        elif act == "time":
            await set_setting(ctx, gid, "timeout_min",
                              max(5, min(120, cfg["timeout_min"] + int(p[3]))))
        elif act == "priv":
            await set_setting(ctx, gid, "allow_private", not cfg["allow_private"])
        elif act == "tog" and p[3] in PROTECTIONS:
            await set_setting(ctx, gid, p[3], not cfg[p[3]])
        elif act == "here":
            await set_setting(ctx, gid, "admin_chat", q.message.chat.id)
        elif act == "reset":
            await set_setting(ctx, gid, "admin_chat", None)
        single = len(await my_groups(ctx, uid)) == 1
        text, kb = await panel(ctx, gid, single=single)

    if text is None:
        await q.answer("Réservé aux admins.", show_alert=True)
        return
    try:
        await q.edit_message_text(text, parse_mode=ParseMode.HTML, reply_markup=kb)
    except Exception:
        pass  # contenu identique : rien à mettre à jour
    await q.answer("✅ Enregistré" if len(p) > 2 and p[2] != "open" else None)


# ───────────────────── PROTECTIONS ─────────────────────
async def alert(ctx, gid: int, text: str):
    try:
        await ctx.bot.send_message(
            (await settings(ctx, gid))["admin_chat"],
            f"🛡 [{esc(await group_name(ctx, gid))}] {text}", parse_mode=ParseMode.HTML)
    except Exception as e:
        log.warning("alerte %s: %s", gid, e)


async def raid_check(ctx, gid: int, adm: int) -> bool:
    """Vrai si trop d'arrivées à la fois : les nouveaux sont expulsés quelques minutes."""
    now = datetime.now(timezone.utc)
    until = ctx.application.bot_data.setdefault("raid_until", {})
    if gid in until and now < until[gid]:
        return True
    joins = ctx.application.bot_data.setdefault("joins", defaultdict(deque))[gid]
    joins.append(now)
    while joins and (now - joins[0]).total_seconds() > RAID_SECONDS:
        joins.popleft()
    if len(joins) < RAID_JOINS:
        return False
    until[gid] = now + timedelta(minutes=RAID_LOCK_MIN)
    joins.clear()
    await alert(ctx, gid, f"🚨 <b>Raid détecté</b> : les nouvelles arrivées sont expulsées "
                          f"pendant {RAID_LOCK_MIN} min. /lock pour fermer aussi le groupe.")
    return True


async def protect(update: Update, ctx, gid: int):
    msg, user = update.effective_message, update.effective_message.from_user
    cfg = await settings(ctx, gid)
    tag = f"<b>{esc(user.full_name)}</b> (<code>{user.id}</code>)"

    doc = msg.document
    # caractères invisibles et points/espaces finaux servent à déguiser l'extension
    fname = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]", "", (doc and doc.file_name) or "").rstrip(" .")
    apk = doc and doc.mime_type == "application/vnd.android.package-archive"
    if cfg["antifile"] and doc and (apk or DANGEROUS_FILE.search(fname)):
        await delete_msg(ctx, gid, msg.message_id)
        await alert(ctx, gid, f"Fichier dangereux supprimé ({esc(doc.file_name)}), envoyé par {tag}.")
        return

    if cfg["newlinks"]:
        types = ["url", "text_link"]
        has_link = msg.parse_entities(types) or msg.parse_caption_entities(types)
        if has_link and await db(ctx).fetchval(
                "SELECT 1 FROM members WHERE group_id=$1 AND uid=$2 "
                "AND joined_at > now() - interval '24 hours'", gid, user.id):
            await delete_msg(ctx, gid, msg.message_id)
            await alert(ctx, gid, f"Lien d'un nouveau membre supprimé : {tag}.")
            return

    if cfg["antiflood"] and not update.edited_message:
        now = msg.date
        hist = ctx.application.bot_data.setdefault("flood", defaultdict(deque))[(gid, user.id)]
        album = msg.media_group_id
        if not (album and any(a == album for _, _, a in hist)):  # un album compte pour 1
            hist.append((now, msg.message_id, album))
        while hist and (now - hist[0][0]).total_seconds() > FLOOD_SECONDS:
            hist.popleft()
        if len(hist) >= FLOOD_MAX:
            ids = [m for _, m, _ in hist]
            hist.clear()
            try:
                await ctx.bot.restrict_chat_member(
                    gid, user.id, permissions=ChatPermissions.no_permissions(),
                    until_date=now + timedelta(minutes=FLOOD_MUTE_MIN))
            except Exception as e:
                log.warning("flood %s/%s: %s", gid, user.id, e)
                return
            for m in ids:
                await delete_msg(ctx, gid, m)
            await alert(ctx, gid, f"Flood : {tag} réduit au silence {FLOOD_MUTE_MIN} min.")


async def cmd_lock(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """Seuls les admins peuvent écrire."""
    gid, _ = await command_context(ctx, update, "can_restrict_members")
    if gid is None:
        return
    if (await settings(ctx, gid))["saved_perms"]:
        await done(ctx, update, gid, "🔒 Le groupe est déjà verrouillé. /unlock pour rouvrir.")
        return
    perms = (await ctx.bot.get_chat(gid)).permissions
    await ctx.bot.set_chat_permissions(gid, ChatPermissions.no_permissions())
    if perms:
        await set_setting(ctx, gid, "saved_perms", json.dumps(perms.to_dict()))
    await done(ctx, update, gid, "🔒 Groupe verrouillé : seuls les admins peuvent écrire.")


async def cmd_unlock(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    gid, _ = await command_context(ctx, update, "can_restrict_members")
    if gid is None:
        return
    saved = (await settings(ctx, gid))["saved_perms"]
    if not saved:
        await done(ctx, update, gid, "Le groupe n'a pas été verrouillé par /lock.")
        return
    await ctx.bot.set_chat_permissions(gid, ChatPermissions.de_json(json.loads(saved), ctx.bot))
    await set_setting(ctx, gid, "saved_perms", None)
    await done(ctx, update, gid, "🔓 Groupe rouvert.")


# ───────────────────── SURVEILLANCE DES GROUPES ─────────────────────
async def on_group_message(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    msg = update.effective_message
    if not msg or not msg.from_user:
        return
    gid = msg.chat_id
    if msg.new_chat_members or msg.left_chat_member:
        await delete_msg(ctx, gid, msg.message_id)
        return
    uid = msg.from_user.id
    await remember(ctx, gid, msg.from_user)
    if await is_group_admin(ctx, gid, uid):
        return
    # Un membre non vérifié qui parviendrait à écrire : message supprimé
    if await db(ctx).fetchval(
            "SELECT 1 FROM pending WHERE group_id=$1 AND uid=$2", gid, uid):
        await delete_msg(ctx, gid, msg.message_id)
        return
    if msg.sender_chat:
        if msg.sender_chat.id == gid or msg.is_automatic_forward:  # admin anonyme, canal lié
            return
        if (await settings(ctx, gid))["antichannel"] \
                and msg.sender_chat.id != (await ctx.bot.get_chat(gid)).linked_chat_id:
            await delete_msg(ctx, gid, msg.message_id)
            await alert(ctx, gid, f"Message envoyé via un canal supprimé : "
                                  f"<b>{esc(msg.sender_chat.title)}</b>.")
            return
    await protect(update, ctx, gid)
    # Les discussions sur les arnaques restent libres.


async def on_foreign_chat(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """Le bot ne travaille que pour VOS groupes : il quitte tous les autres."""
    chat = update.effective_chat
    if chat and chat.type in ("group", "supergroup", "channel") \
            and chat.id not in GROUPS and chat.id not in ADMIN_CHATS:
        await ctx.bot.leave_chat(chat.id)


# ───────────────────────── MAIN ─────────────────────────
async def post_init(app: Application):
    pool = await asyncpg.create_pool(
        DATABASE_URL, min_size=1, max_size=3,
        statement_cache_size=0,               # requis avec le pooler (pgbouncer)
        max_inactive_connection_lifetime=30)  # évite les connexions mortes après inactivité
    app.bot_data["db"] = pool

    # Migration depuis la v2 (un seul groupe) : ces deux tables sont temporaires/reconstruites
    for table in ("pending", "members"):
        cols = {r["column_name"] for r in await pool.fetch(
            "SELECT column_name FROM information_schema.columns WHERE table_name=$1", table)}
        if cols and "group_id" not in cols:
            await pool.execute(f"DROP TABLE {table}")
            log.info("Table %s migrée vers le mode multi-groupes.", table)

    await pool.execute(SCHEMA)
    app.bot_data["next_deadline"] = await pool.fetchval(
        "SELECT min(deadline) FROM pending WHERE NOT submitted")
    log.info("Base Prisma Postgres prête. Groupes protégés : %s", list(GROUPS))
    for g, a in GROUPS.items():
        try:
            await app.bot.send_chat_action(a, "typing")
            log.info("✅ Chat admin %s joignable (groupe %s)", a, g)
        except Exception as e:
            log.error("❌ Chat admin %s INJOIGNABLE pour le groupe %s : %s", a, g, e)


async def post_shutdown(app: Application):
    pool = app.bot_data.get("db")
    if pool:
        await pool.close()


def main():
    app = (Application.builder().token(BOT_TOKEN)
           .post_init(post_init).post_shutdown(post_shutdown).build())

    groups_filter = filters.Chat(chat_id=list(GROUPS))
    known_chats = filters.Chat(chat_id=list(GROUPS) + list(ADMIN_CHATS))

    app.add_handler(ChatMemberHandler(on_foreign_chat, ChatMemberHandler.MY_CHAT_MEMBER))
    app.add_handler(ChatMemberHandler(on_member_update, ChatMemberHandler.CHAT_MEMBER))
    app.add_handler(CommandHandler("start", start_private, filters.ChatType.PRIVATE))
    for names, fn in (
        ("arnaque", cmd_arnaque), ("ban", cmd_ban), (["deban", "unban"], cmd_deban),
        ("kick", cmd_kick), ("mute", cmd_mute), ("unmute", cmd_unmute),
        ("warn", cmd_warn), ("unwarn", cmd_unwarn), ("del", cmd_del),
        ("info", cmd_info), ("diag", cmd_diag), ("lock", cmd_lock), ("unlock", cmd_unlock), (["aide", "help"], cmd_aide),
    ):
        # UpdateType.MESSAGE : modifier un ancien message ne relance pas la commande
        app.add_handler(CommandHandler(names, fn, filters.UpdateType.MESSAGE))
    app.add_error_handler(on_error)
    app.add_handler(CommandHandler("groupes", cmd_groupes))
    app.add_handler(CommandHandler("admin", cmd_admin, filters.ChatType.PRIVATE))
    app.add_handler(CallbackQueryHandler(on_cfg, pattern=r"^(cfg:|noop$)"))
    app.add_handler(MessageHandler(filters.PHOTO & filters.ChatType.PRIVATE, on_private_photo))
    app.add_handler(MessageHandler(
        filters.TEXT & ~filters.COMMAND & filters.ChatType.PRIVATE, on_private_text))
    app.add_handler(CallbackQueryHandler(on_decision, pattern=r"^(ok|ban):"))
    app.add_handler(MessageHandler(groups_filter, on_group_message), group=1)
    app.add_handler(MessageHandler(filters.ChatType.GROUPS & ~known_chats, on_foreign_chat),
                    group=2)

    app.job_queue.run_repeating(check_expired, interval=30, first=10)

    if WEBHOOK_URL:  # Web Service Render
        app.run_webhook(
            listen="0.0.0.0", port=PORT, url_path="telegram",
            webhook_url=f"{WEBHOOK_URL.rstrip('/')}/telegram",
            secret_token=WEBHOOK_SECRET,
            allowed_updates=Update.ALL_TYPES, drop_pending_updates=False)
    else:            # Background Worker Render / local
        app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
