"""
VALKYRION v2 - Bot de sécurité Telegram (un seul groupe)
Hébergement : Render  |  Base de données : Neon (Postgres)

Variables d'environnement :
    BOT_TOKEN       token @BotFather
    GROUP_ID        id du groupe protégé (ex: -1001234567890)
    ADMIN_CHAT_ID   id du chat privé des admins (rapports, preuves, décisions)
    OWNER_ID        (optionnel) votre id Telegram : toujours reconnu comme admin
    DATABASE_URL    URL Neon (postgresql://...?sslmode=require)
    WEBHOOK_URL     (optionnel) auto-détecté sur un Web Service Render
                    via RENDER_EXTERNAL_URL. Absent => mode polling (Background Worker)
"""
import asyncio
import base64
import hashlib
import html
import io
import json
import logging
import os
import re
import sys
from datetime import datetime, timedelta, timezone

import asyncpg
from cryptography.fernet import Fernet
from PIL import Image, ImageDraw, ImageFont
from telegram import (
    Bot, BotCommand, BotCommandScopeChat, BotCommandScopeChatAdministrators, ChatMember, ChatPermissions,
    InlineKeyboardButton, InlineKeyboardMarkup, InputMediaPhoto, Update,
)
from telegram.constants import ParseMode
from telegram.error import BadRequest
from telegram.ext import (
    Application, CallbackQueryHandler, ChatJoinRequestHandler, ChatMemberHandler, CommandHandler,
    ContextTypes, MessageHandler, filters,
)

# ───────────────────────── CONFIG ─────────────────────────
BOT_TOKEN = os.environ["BOT_TOKEN"]
GROUP_ID = int(os.environ["GROUP_ID"])
ADMIN_CHAT_ID = int(os.environ["ADMIN_CHAT_ID"])
DATABASE_URL = os.environ["DATABASE_URL"]
# Créateur : variable OWNER_ID, ou ADMIN_CHAT_ID s'il s'agit d'un chat privé (id positif)
OWNER_ID = int(os.getenv("OWNER_ID") or (ADMIN_CHAT_ID if ADMIN_CHAT_ID > 0 else 0))
WEBHOOK_URL = os.getenv("WEBHOOK_URL") or os.getenv("RENDER_EXTERNAL_URL")
PORT = int(os.getenv("PORT", "10000"))
# Les validations ne doivent être visibles que des admins
if ADMIN_CHAT_ID == GROUP_ID:
    raise SystemExit("ADMIN_CHAT_ID doit être différent de GROUP_ID (chat réservé aux admins).")

VERIFY_TIMEOUT_MIN = 15        # temps pour envoyer les preuves avant expulsion
MIN_PHOTOS, MAX_PHOTOS = 1, 5  # nombre de captures demandées
SECURITY_OPTIONS = {
    "questions": "Questions sur le but",
    "preuves": "Captures d'écran",
    "blacklist": "Arnaqueurs connus refusés",
    "antibot": "Bots non autorisés bannis",
    "doublons": "Alerte preuves suspectes",
    "essai": "Période d'essai (texte seul)",
}
DEFAULT_SECURITY = "questions,preuves,blacklist,antibot,doublons"
FEATURES = {x.strip() for x in os.getenv("SECURITY", DEFAULT_SECURITY).split(",")}
PROBATION_HOURS = int(os.getenv("PROBATION_HOURS", "24")) if "essai" in FEATURES else 0
IS_CLONE = os.getenv("IS_CLONE") == "1"
DB_SCHEMA = os.getenv("DB_SCHEMA")  # espace de données séparé pour chaque clone
MAX_CLONES = int(os.getenv("MAX_CLONES", "3"))  # chaque clone consomme de la mémoire
# Les tokens des clones sont chiffrés en base
CIPHER = Fernet(base64.urlsafe_b64encode(
    hashlib.sha256((os.getenv("CLONE_KEY") or BOT_TOKEN).encode()).digest()))
QUESTIONS = [
    "Quel est votre but dans ce groupe ?",
    "Comment avez-vous connu le groupe ?",
    "Quelle est votre activité (et vos canaux, si vous en avez) ?",
]

SUSPICIOUS_NAME = re.compile(
    r"(admin|support|official|officiel|binance|crypto|trader|invest|forex|"
    r"airdrop|giveaway|bot|helpdesk|moderator|mod)", re.I)
LINK_IN_NAME = re.compile(r"(t\.me|http|www\.|\.com|\.io|@)", re.I)

logging.basicConfig(format="%(asctime)s %(name)s %(levelname)s %(message)s", level=logging.INFO)
log = logging.getLogger("valkyrion")
logging.getLogger("httpx").setLevel(logging.WARNING)  # sinon les tokens apparaissent dans les logs

SCHEMA = """
CREATE TABLE IF NOT EXISTS pending (
    uid         BIGINT PRIMARY KEY,
    name        TEXT,
    score       INT DEFAULT 0,
    photos      TEXT[] DEFAULT '{}',
    join_msg_id BIGINT,
    submitted   BOOLEAN DEFAULT FALSE,
    deadline    TIMESTAMPTZ NOT NULL
);
ALTER TABLE pending ADD COLUMN IF NOT EXISTS via_request BOOLEAN DEFAULT FALSE;
ALTER TABLE pending ADD COLUMN IF NOT EXISTS answers TEXT[] DEFAULT '{}';
CREATE TABLE IF NOT EXISTS members (
    uid      BIGINT PRIMARY KEY,
    username TEXT,
    name     TEXT,
    seen_at  TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS members_username_idx ON members (lower(username));
CREATE TABLE IF NOT EXISTS reports (
    id              SERIAL PRIMARY KEY,
    target_id       BIGINT,
    target_username TEXT,
    target_name     TEXT,
    reported_by     BIGINT,
    reason          TEXT,
    evidence        TEXT,
    created_at      TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE IF NOT EXISTS warns (
    id         SERIAL PRIMARY KEY,
    uid        BIGINT NOT NULL,
    reason     TEXT,
    warned_by  BIGINT,
    created_at TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS warns_uid_idx ON warns (uid);
ALTER TABLE reports ADD COLUMN IF NOT EXISTS lifted BOOLEAN DEFAULT FALSE;
CREATE TABLE IF NOT EXISTS probation (uid BIGINT PRIMARY KEY, until TIMESTAMPTZ NOT NULL);
CREATE TABLE IF NOT EXISTS proofs (file_uid TEXT, uid BIGINT, PRIMARY KEY (file_uid, uid));
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS verified (uid BIGINT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS clones (
    owner_id BIGINT PRIMARY KEY, bot_id BIGINT UNIQUE, token TEXT NOT NULL,
    group_id BIGINT UNIQUE NOT NULL, security TEXT NOT NULL);
"""


# ───────────────────────── OUTILS ─────────────────────────
def db(ctx) -> asyncpg.Pool:
    return ctx.application.bot_data["db"]


def esc(s) -> str:
    return html.escape(str(s))


async def remember(ctx, user):
    """Mémorise id/@username pour pouvoir retrouver quelqu'un via /arnaque @pseudo."""
    if user and not user.is_bot:
        await db(ctx).execute(
            """INSERT INTO members (uid, username, name) VALUES ($1,$2,$3)
               ON CONFLICT (uid) DO UPDATE
               SET username=EXCLUDED.username, name=EXCLUDED.name, seen_at=now()""",
            user.id, user.username, user.full_name)


async def is_group_admin(ctx, user_id: int) -> bool:
    if OWNER_ID and user_id == OWNER_ID:
        return True
    try:
        m = await ctx.bot.get_chat_member(GROUP_ID, user_id)
        return m.status in (ChatMember.ADMINISTRATOR, ChatMember.OWNER)
    except Exception as e:
        log.warning("is_group_admin(%s) a échoué : %s", user_id, e)
        return False


async def analyze_user(ctx, user) -> tuple[int, list[str]]:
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
        for a in await ctx.bot.get_chat_administrators(GROUP_ID):
            an = (a.user.full_name or "").strip().lower()
            if an and an == full.lower() and a.user.id != user.id:
                score += 6; why.append(f"⚠️ Même nom que l'admin {a.user.full_name}")
    except Exception:
        pass
    return max(score, 0), why


def risk_label(score: int) -> str:
    return "🟢 Faible" if score <= 1 else "🟠 Moyen" if score <= 4 else "🔴 ÉLEVÉ"


async def lock_user(ctx, uid: int):
    await ctx.bot.restrict_chat_member(GROUP_ID, uid, permissions=no_perms())


async def unlock_user(ctx, uid: int):
    # Lève les restrictions individuelles ; les permissions du groupe restent appliquées
    await ctx.bot.restrict_chat_member(GROUP_ID, uid, permissions=ChatPermissions.all_permissions())


async def kick(ctx, uid: int, ban: bool, revoke: bool = False):
    await ctx.bot.ban_chat_member(GROUP_ID, uid, revoke_messages=revoke)
    if not ban:  # simple expulsion : il pourra revenir
        await ctx.bot.unban_chat_member(GROUP_ID, uid, only_if_banned=True)


async def delete_msg(ctx, chat_id, msg_id):
    if not msg_id:
        return
    try:
        await ctx.bot.delete_message(chat_id, msg_id)
    except Exception:
        pass


# ───────────────────── ANIMATIONS ─────────────────────
ANIMS = {  # nom : (titre, sous-titre, couleur)
    "scan": ("VALKYRION", "Scan en cours...", (0, 220, 255)),
    "ok": ("FEU VERT", "Bienvenue dans le groupe", (40, 255, 140)),
    "ban": ("STOP", "Menace hors du groupe", (255, 55, 80)),
}


def make_gif(title: str, sub: str, color, frames: int = 30) -> bytes:
    """Radar tournant, bouclier pulsant, ligne de scan et barre de chargement."""
    w, h, cx, cy = 480, 270, 240, 100
    big, small = ImageFont.load_default(size=34), ImageFont.load_default(size=18)
    dim = lambda k: tuple(int(c * k) for c in color)
    out = []
    for i in range(frames):
        t = i / frames
        im = Image.new("RGB", (w, h), (6, 10, 22))
        d = ImageDraw.Draw(im)
        for x in range(0, w, 30):
            d.line([(x, 0), (x, h)], fill=dim(0.10))
        for y in range((i * 2) % 30, h, 30):
            d.line([(0, y), (w, y)], fill=dim(0.10))
        for k in range(3):  # ondes
            r = 30 + ((t + k / 3) % 1) * 100
            d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=dim(1 - (r - 30) / 110), width=2)
        for k in range(8):  # traînée du radar
            a = t * 360 - k * 7
            d.pieslice([cx - 75, cy - 75, cx + 75, cy + 75], a - 7, a, fill=dim(0.45 - k * 0.05))
        p = 1 + (0.08 if i % 10 < 5 else 0)
        shield = [(0, -48), (40, -32), (34, 18), (0, 48), (-34, 18), (-40, -32)]
        d.polygon([(cx + x * p, cy + y * p) for x, y in shield], fill=(6, 10, 22), outline=color, width=5)
        d.text((cx, cy), "V", font=big, fill=color, anchor="mm")
        d.line([(0, t * h), (w, t * h)], fill=dim(0.6), width=2)
        d.text((cx, 190), title, font=big, fill=color, anchor="mm")
        d.text((cx, 222), sub, font=small, fill=(210, 220, 235), anchor="mm")
        d.rectangle([90, 244, 390, 252], outline=dim(0.5))
        d.rectangle([90, 244, 90 + 300 * (i + 1) / frames, 252], fill=color)
        out.append(im)
    buf = io.BytesIO()
    out[0].save(buf, "GIF", save_all=True, append_images=out[1:], duration=70, loop=0)
    return buf.getvalue()


async def send_fx(ctx, chat_id, kind: str, caption: str, **kwargs):
    """Envoie une animation ; si Telegram la refuse, envoie le texte seul."""
    cache = ctx.application.bot_data.setdefault("fx", {})
    try:
        if kind not in cache:
            cache[kind] = await asyncio.to_thread(make_gif, *ANIMS[kind])
        m = await ctx.bot.send_animation(
            chat_id, cache[kind], filename=f"{kind}.gif", caption=caption,
            parse_mode=ParseMode.HTML, **kwargs)
        if m.animation:
            cache[kind] = m.animation.file_id  # réutilisé : envoi instantané
        return m
    except Exception as e:
        log.warning("animation %s: %s", kind, e)
        return await ctx.bot.send_message(chat_id, caption, parse_mode=ParseMode.HTML, **kwargs)


async def animate_submit(q):
    try:
        for pct, label in ((20, "Chiffrement"), (60, "Transfert"), (100, "Réception")):
            bar = "▰" * (pct // 10) + "▱" * (10 - pct // 10)
            await q.edit_message_text(f"🛰 {label}…\n{bar} {pct}%")
            await asyncio.sleep(0.8)
        await q.edit_message_text("✅ Dossier transmis aux admins. Patientez pour la décision.")
    except BadRequest as e:
        log.info("animation envoi : %s", e)


# ───────────────── SÉCURITÉ DES NOUVEAUX ─────────────────
def probation_perms() -> ChatPermissions:
    """Texte et réactions seulement : ni médias, ni liens, ni invitations."""
    return ChatPermissions(**{**no_perms().to_dict(),
                              "can_send_messages": True, "can_react_to_messages": True})


async def start_probation(ctx, uid: int):
    if PROBATION_HOURS <= 0:
        await unlock_user(ctx, uid)
        return
    until = datetime.now(timezone.utc) + timedelta(hours=PROBATION_HOURS)
    await ctx.bot.restrict_chat_member(
        GROUP_ID, uid, permissions=probation_perms(), until_date=until,
        use_independent_chat_permissions=True)
    await db(ctx).execute(
        "INSERT INTO probation (uid, until) VALUES ($1,$2) "
        "ON CONFLICT (uid) DO UPDATE SET until=$2", uid, until)


async def is_blacklisted(ctx, uid: int) -> bool:
    return "blacklist" in FEATURES and bool(await db(ctx).fetchval(
        "SELECT 1 FROM reports WHERE target_id=$1 AND NOT lifted LIMIT 1", uid))


def has_link_or_forward(msg) -> bool:
    ents = list(msg.entities or []) + list(msg.caption_entities or [])
    return msg.forward_origin is not None or any(e.type in ("url", "text_link") for e in ents)


# ───────────────────── ARRIVÉE D'UN MEMBRE ─────────────────────
def in_chat(m) -> bool:
    """Vrai si la personne est réellement présente (un « restreint » peut être parti)."""
    if m.status == ChatMember.RESTRICTED:
        return m.is_member
    return m.status in (ChatMember.MEMBER, ChatMember.ADMINISTRATOR, ChatMember.OWNER)


async def notify_admins(ctx, text: str, **kwargs):
    await ctx.bot.send_message(ADMIN_CHAT_ID, text, parse_mode=ParseMode.HTML, **kwargs)


async def open_verification(ctx, user, via_request: bool):
    """Enregistre la vérification, puis envoie la fiche dans le chat admin uniquement."""
    uid = user.id
    await remember(ctx, user)
    score, why = await analyze_user(ctx, user)
    deadline = datetime.now(timezone.utc) + timedelta(minutes=VERIFY_TIMEOUT_MIN)
    await db(ctx).execute(
        """INSERT INTO pending (uid, name, score, photos, join_msg_id, submitted, deadline, via_request)
           VALUES ($1,$2,$3,'{}',NULL,FALSE,$4,$5)
           ON CONFLICT (uid) DO UPDATE SET name=$2, score=$3, photos='{}',
           join_msg_id=NULL, submitted=FALSE, deadline=$4, via_request=$5, answers='{}'""",
        uid, user.full_name, score, deadline, via_request)
    nd = ctx.application.bot_data.get("next_deadline")
    if nd is None or deadline < nd:
        ctx.application.bot_data["next_deadline"] = deadline

    uname = f"@{user.username}" if user.username else "—"
    title = "Demande d'adhésion" if via_request else "Nouveau membre"
    report = (
        f"🛡 <b>Valkyrion — {title}</b>\n"
        f"👤 {esc(user.full_name)} ({esc(uname)})\n🆔 <code>{uid}</code>\n"
        f"📊 Risque : {risk_label(score)} (score {score})\n"
        + ("• " + "\n• ".join(map(esc, why)) if why else "• Rien d'anormal détecté")
        + f"\n⏳ En attente de ses réponses ({VERIFY_TIMEOUT_MIN} min)."
    )
    await notify_admins(ctx, report, reply_markup=decision_kb(uid))
    if not FEATURES & {"questions", "preuves"}:  # rien à demander : décision directe
        await db(ctx).execute("UPDATE pending SET submitted=TRUE WHERE uid=$1", uid)


def decision_kb(uid: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([[
        InlineKeyboardButton("✅ Approuver", callback_data=f"ok:{uid}"),
        InlineKeyboardButton("🚫 Bannir", callback_data=f"ban:{uid}"),
    ]])


async def on_join_request(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """Mode recommandé : rien n'apparaît dans le groupe avant la validation."""
    req = update.chat_join_request
    if req.chat.id != GROUP_ID:
        return
    if await is_blacklisted(ctx, req.from_user.id):
        await ctx.bot.decline_chat_join_request(GROUP_ID, req.from_user.id)
        await notify_admins(ctx, f"⛔ Arnaqueur connu <code>{req.from_user.id}</code> : demande refusée.")
        return
    await open_verification(ctx, req.from_user, via_request=True)
    try:
        await send_fx(ctx, req.user_chat_id, "scan", VERIFY_TEXT)
        await ask_next(ctx, req.from_user.id)
    except Exception as e:
        log.warning("MP %s: %s", req.from_user.id, e)
        await notify_admins(ctx, f"⚠️ Impossible d'écrire à <code>{req.from_user.id}</code> en privé.")


async def on_member_update(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    cmu = update.chat_member
    if cmu.chat.id != GROUP_ID:
        return
    was, now = in_chat(cmu.old_chat_member), in_chat(cmu.new_chat_member)
    user = cmu.new_chat_member.user
    uid = user.id

    if was and not now:  # départ : on ferme sa vérification
        p = await db(ctx).fetchrow("DELETE FROM pending WHERE uid=$1 RETURNING join_msg_id", uid)
        if p:
            await delete_msg(ctx, GROUP_ID, p["join_msg_id"])
        return
    if was or not now:
        return

    if user.is_bot:
        if "antibot" in FEATURES and not await is_group_admin(ctx, cmu.from_user.id):
            await kick(ctx, uid, ban=True)
            await notify_admins(ctx, f"🤖 Bot <b>{esc(user.full_name)}</b> ajouté par un non-admin : banni.")
        return
    approved = ctx.application.bot_data.setdefault("approved", set())
    if uid in approved:  # demande d'adhésion déjà validée via le bot
        approved.discard(uid)
        return
    if await is_group_admin(ctx, uid):
        return

    added_by_admin = cmu.from_user.id != uid and await is_group_admin(ctx, cmu.from_user.id)
    if not added_by_admin and await is_blacklisted(ctx, uid):
        await kick(ctx, uid, ban=True)
        await notify_admins(ctx, f"⛔ Arnaqueur connu <code>{uid}</code> : banni à son retour.")
        return

    try:
        await lock_user(ctx, uid)  # mute immédiat
    except Exception as e:
        log.warning("mute %s: %s", uid, e)
        await notify_admins(ctx, f"⚠️ Mute impossible pour <code>{uid}</code> : {esc(e)}. Tapez /diag.")
    await open_verification(ctx, user, via_request=False)

    # Ajout direct : un court message est nécessaire pour que le membre trouve le bot
    msg = await send_fx(
        ctx, GROUP_ID, "scan",
        f"🛡 <a href='tg://user?id={uid}'>{esc(user.first_name)}</a>\n"
        "<blockquote>🔒 Vérification requise pour pouvoir écrire.</blockquote>",
        reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton(
            "🔐 Commencer la vérification",
            url=f"https://t.me/{ctx.bot.username}?start=verify")]]),
    )
    await db(ctx).execute("UPDATE pending SET join_msg_id=$2 WHERE uid=$1", uid, msg.message_id)


async def check_expired(ctx: ContextTypes.DEFAULT_TYPE):
    """Tourne toutes les 30 s : expulse ceux qui n'ont pas envoyé leurs preuves à temps.
    Basé sur la base de données : survit aux redémarrages de Render."""
    nd = ctx.application.bot_data.get("next_deadline")
    if nd is None or datetime.now(timezone.utc) < nd:
        return  # rien à expirer : on ne touche pas à Neon (il peut rester en veille)
    rows = await db(ctx).fetch(
        "SELECT * FROM pending WHERE deadline < now() AND NOT submitted")
    for p in rows:
        uid = p["uid"]
        try:
            if p["via_request"]:
                await ctx.bot.decline_chat_join_request(GROUP_ID, uid)
            else:
                await kick(ctx, uid, ban=False)
        except Exception as e:
            log.warning("expiration %s: %s", uid, e)
        await delete_msg(ctx, GROUP_ID, p["join_msg_id"])
        await db(ctx).execute("DELETE FROM pending WHERE uid=$1", uid)
        await ctx.bot.send_message(
            ADMIN_CHAT_ID,
            f"⌛ <b>{esc(p['name'])}</b> (<code>{uid}</code>) refusé / expulsé : "
            "dossier non envoyé à temps.", parse_mode=ParseMode.HTML)
    ctx.application.bot_data["next_deadline"] = await db(ctx).fetchval(
        "SELECT min(deadline) FROM pending WHERE NOT submitted")


async def set_private_menu(bot, uid: int):
    """Affiche le menu « / » dans le chat privé d'un admin (il doit avoir démarré le bot)."""
    try:
        await bot.set_my_commands(ADMIN_COMMANDS, scope=BotCommandScopeChat(uid))
    except Exception as e:
        log.info("menu privé %s : %s", uid, e)


# ───────────────────── TEST EN MESSAGE PRIVÉ ─────────────────────
VERIFY_TEXT = (
    "🛡 <b>Valkyrion — Vérification</b>\n\n"
    + (f"💬 Répondez à {len(QUESTIONS)} questions.\n" if "questions" in FEATURES else "")
    + (f"📸 Envoyez {MIN_PHOTOS} à {MAX_PHOTOS} captures montrant vos canaux et votre statut "
       "de propriétaire/admin.\n" if "preuves" in FEATURES else "")
    + f"⏳ Vous avez {VERIFY_TIMEOUT_MIN} minutes. Les admins prendront la décision."
)


def submit_kb(uid: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([[InlineKeyboardButton("📤 Envoyer aux admins",
                                                       callback_data=f"submit:{uid}")]])


async def ask_next(ctx, uid: int):
    """Pose la question suivante, puis demande les preuves ou propose l'envoi."""
    p = await db(ctx).fetchrow("SELECT * FROM pending WHERE uid=$1", uid)
    if not p or p["submitted"]:
        return
    n = len(p["answers"])
    if "questions" in FEATURES and n < len(QUESTIONS):
        await ctx.bot.send_message(uid, f"❓ Question {n + 1}/{len(QUESTIONS)}\n{QUESTIONS[n]}")
    elif "preuves" in FEATURES and len(p["photos"]) < MIN_PHOTOS:
        await ctx.bot.send_message(uid, "📸 Envoyez maintenant vos captures d'écran.")
    else:
        await ctx.bot.send_message(uid, "✅ Tout est prêt.", reply_markup=submit_kb(uid))


async def on_private_text(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if ctx.user_data.get("step"):
        await clone_step(update, ctx)
        return
    uid = update.effective_user.id
    p = await db(ctx).fetchrow("SELECT * FROM pending WHERE uid=$1", uid)
    if not p or p["submitted"] or "questions" not in FEATURES or len(p["answers"]) >= len(QUESTIONS):
        return
    await db(ctx).execute("UPDATE pending SET answers = array_append(answers, $2) WHERE uid=$1",
                          uid, update.message.text[:500])
    await ask_next(ctx, uid)


def answers_report(p) -> str:
    text = "\n\n".join(f"❓ <b>{esc(q)}</b>\n💬 {esc(a)}" for q, a in zip(QUESTIONS, p["answers"]))
    joined = " ".join(p["answers"])
    flags = []
    if LINK_IN_NAME.search(joined):
        flags.append("lien ou @ dans les réponses")
    if re.search(r"(invest|profit|forex|crypto|gain|argent)", joined, re.I):
        flags.append("vocabulaire d'argent / investissement")
    return text + (f"\n\n🚩 À vérifier : {', '.join(flags)}" if flags else "")


# ───────────────────── CLONAGE ─────────────────────
def clone_kb(chosen: set) -> InlineKeyboardMarkup:
    rows = [[InlineKeyboardButton(f"{'✅' if k in chosen else '⬜'} {label}", callback_data=f"clone:{k}")]
            for k, label in SECURITY_OPTIONS.items()]
    rows.append([InlineKeyboardButton("➡️ Continuer", callback_data="clone:go")])
    return InlineKeyboardMarkup(rows)


async def may_clone(ctx, uid: int) -> bool:
    """Personnes vérifiées encore présentes dans le groupe, et admins."""
    if IS_CLONE:
        return False
    if await is_group_admin(ctx, uid):
        return True
    if not await db(ctx).fetchval("SELECT 1 FROM verified WHERE uid=$1", uid):
        return False
    try:
        return in_chat(await ctx.bot.get_chat_member(GROUP_ID, uid))
    except Exception:
        return False


async def offer_clone(ctx, uid: int):
    if IS_CLONE:
        return
    button = InlineKeyboardButton("🧬 Créer mon clone", callback_data="clone:start")
    try:
        await ctx.bot.send_message(uid, "🎉 Vous êtes vérifié ! Voulez-vous créer votre propre bot ?",
                                   reply_markup=InlineKeyboardMarkup([[button]]))
    except Exception as e:
        log.info("offre de clone %s : %s", uid, e)


async def cmd_cloner(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if not await may_clone(ctx, update.effective_user.id):
        await update.message.reply_text("⛔ Clonage réservé aux personnes vérifiées.")
        return
    ctx.user_data.pop("step", None)
    chosen = ctx.user_data["clone"] = set(DEFAULT_SECURITY.split(","))
    await update.message.reply_text("🧬 Choisissez les protections de votre bot :",
                                    reply_markup=clone_kb(chosen))


async def on_clone_cb(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    if not await may_clone(ctx, q.from_user.id):
        await q.answer("Réservé aux personnes vérifiées.", show_alert=True)
        return
    await q.answer()
    key = q.data.split(":")[1]
    chosen = ctx.user_data.setdefault("clone", set(DEFAULT_SECURITY.split(",")))
    if key == "go":
        ctx.user_data["step"] = "token"
        await q.edit_message_text(
            "Avant de continuer :\n1. Créez un bot avec @BotFather (/newbot).\n"
            "2. Ouvrez ce nouveau bot et appuyez sur Démarrer.\n"
            "3. Ajoutez-le comme administrateur de votre groupe.\n\n"
            "🔑 Envoyez maintenant son token ici. Il sera confié à l'hébergeur de ce bot : "
            "n'utilisez qu'un bot créé pour cela.")
        return
    if key in SECURITY_OPTIONS:
        chosen ^= {key}
    await q.edit_message_text("🧬 Choisissez les protections de votre bot :",
                              reply_markup=clone_kb(chosen))


async def clone_step(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """Assistant : token, puis ID du propriétaire, puis ID du groupe."""
    msg, uid = update.message, update.effective_user.id
    text, data = msg.text.strip(), ctx.user_data

    async def say(t):
        await ctx.bot.send_message(uid, t)

    if text.lower() == "annuler" or not await may_clone(ctx, uid):
        data.pop("step", None)
        data.pop("token", None)
        await say("Clonage annulé.")
        return
    step = data["step"]
    if step == "token":
        await delete_msg(ctx, uid, msg.message_id)  # le token ne reste pas dans le chat
        try:
            async with Bot(text) as bot:
                bot_id = bot.id
        except Exception:
            await say("❌ Token invalide. Renvoyez-le, ou écrivez « annuler ».")
            return
        if bot_id == ctx.bot.id:
            await say("❌ Ce token est celui du bot principal.")
            return
        data.update(token=text, step="owner")
        await say(f"✅ Bot reconnu. Envoyez votre ID Telegram (le vôtre est {uid}).")
    elif step == "owner":
        if text != str(uid):
            await say(f"❌ Vous ne pouvez inscrire que votre propre ID : {uid}")
            return
        data["step"] = "group"
        await say("Envoyez l'ID de votre groupe (il commence par -100).")
    else:
        if not re.fullmatch(r"-100\d+", text) or int(text) == GROUP_ID:
            await say("❌ ID de groupe invalide (il doit commencer par -100).")
            return
        gid = int(text)
        try:
            async with Bot(data["token"]) as bot:
                me = await bot.get_chat_member(gid, bot.id)
                boss = await bot.get_chat_member(gid, uid)
                if (me.status != ChatMember.ADMINISTRATOR or not me.can_restrict_members
                        or not me.can_invite_users or not me.can_delete_messages):
                    raise ValueError("le bot doit être admin avec bannir, inviter et supprimer")
                if boss.status != ChatMember.OWNER:
                    raise ValueError("vous devez être le créateur de ce groupe, hors mode anonyme")
                await bot.send_message(uid, "🛡 Je suis votre bot de sécurité. Démarrage…")
                bot_id = bot.id
        except Exception as e:
            await say(f"❌ Vérification impossible : {e}\nCorrigez puis renvoyez l'ID du groupe.")
            return
        clones = ctx.application.bot_data["clones"]
        if uid not in clones and len(clones) >= MAX_CLONES:
            await say("❌ Nombre maximal de clones atteint.")
            return
        security = ",".join(k for k in SECURITY_OPTIONS if k in data["clone"]) or "aucune"
        token = CIPHER.encrypt(data["token"].encode()).decode()
        try:
            await db(ctx).execute(
                "INSERT INTO clones (owner_id, bot_id, token, group_id, security) VALUES ($1,$2,$3,$4,$5) "
                "ON CONFLICT (owner_id) DO UPDATE SET bot_id=$2, token=$3, group_id=$4, security=$5",
                uid, bot_id, token, gid, security)
        except asyncpg.UniqueViolationError:
            await say("❌ Ce bot ou ce groupe a déjà un clone.")
            return
        await stop_clone(ctx.application, uid)
        clones[uid] = {"token": token, "group_id": gid, "security": security}
        data.pop("step", None)
        data.pop("token", None)
        await start_clone(ctx.application, uid)
        await say("✅ Clone lancé. Ouvrez-le et tapez /diag. Pour l'arrêter : /stopclone ici.")
        await notify_admins(ctx, f"🧬 Nouveau clone créé par {who(uid, update.effective_user.full_name)}.")


async def start_clone(app, owner: int):
    c = app.bot_data["clones"][owner]
    env = dict(os.environ)
    for key in ("WEBHOOK_URL", "RENDER_EXTERNAL_URL", "CLONE_KEY"):
        env.pop(key, None)
    env.update(
        BOT_TOKEN=CIPHER.decrypt(c["token"].encode()).decode(), GROUP_ID=str(c["group_id"]),
        ADMIN_CHAT_ID=str(owner), OWNER_ID=str(owner), SECURITY=c["security"],
        IS_CLONE="1", DB_SCHEMA=f"clone_{owner}",
        DATABASE_URL=DATABASE_URL.replace("-pooler.", "."))  # connexion directe Neon
    app.bot_data["procs"][owner] = await asyncio.create_subprocess_exec(
        sys.executable, os.path.abspath(__file__), env=env)


async def stop_clone(app, owner: int):
    proc = app.bot_data["procs"].pop(owner, None)
    if proc and proc.returncode is None:
        proc.terminate()
        await proc.wait()


async def watch_clones(ctx: ContextTypes.DEFAULT_TYPE):
    """Démarre ou relance les clones (liste en mémoire : Neon n'est pas réveillé)."""
    for owner in list(ctx.application.bot_data["clones"]):
        proc = ctx.application.bot_data["procs"].get(owner)
        if proc is None or proc.returncode is not None:
            try:
                await start_clone(ctx.application, owner)
            except Exception as e:
                log.error("clone %s : %s", owner, type(e).__name__)


async def cmd_stopclone(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/stopclone : son propre clone ; le créateur peut ajouter l'ID d'un autre."""
    if IS_CLONE:
        return
    uid = update.effective_user.id
    if ctx.args and uid == OWNER_ID and ctx.args[0].isdigit():
        uid = int(ctx.args[0])
    ctx.application.bot_data["clones"].pop(uid, None)
    await stop_clone(ctx.application, uid)
    await db(ctx).execute("DELETE FROM clones WHERE owner_id=$1", uid)
    await update.message.reply_text("🛑 Clone arrêté et token effacé.")


async def start_private(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if ctx.args == ["clone"]:
        await cmd_cloner(update, ctx)
        return
    if await is_group_admin(ctx, uid):
        await set_private_menu(ctx.bot, uid)
        await update.message.reply_text("🛡 Valkyrion — tapez /aide pour ouvrir le menu admin.")
        return
    if not await db(ctx).fetchval("SELECT 1 FROM pending WHERE uid=$1", uid):
        await update.message.reply_text("Aucune vérification en cours. Pour créer votre propre bot : /cloner")
        return
    await send_fx(ctx, uid, "scan", VERIFY_TEXT)
    await ask_next(ctx, uid)


async def on_private_photo(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    p = await db(ctx).fetchrow("SELECT * FROM pending WHERE uid=$1", uid)
    if not p or p["submitted"] or "preuves" not in FEATURES:
        return
    if len(p["photos"]) >= MAX_PHOTOS:
        await update.message.reply_text(f"Maximum {MAX_PHOTOS} photos atteint.")
        return
    await db(ctx).execute(
        "UPDATE pending SET photos = array_append(photos, $2) WHERE uid=$1",
        uid, update.message.photo[-1].file_id)
    n = len(p["photos"]) + 1
    file_uid = update.message.photo[-1].file_unique_id
    other = await db(ctx).fetchval(
        "SELECT uid FROM proofs WHERE file_uid=$1 AND uid<>$2 LIMIT 1", file_uid, uid)
    await db(ctx).execute(
        "INSERT INTO proofs (file_uid, uid) VALUES ($1,$2) ON CONFLICT DO NOTHING", file_uid, uid)
    if other and "doublons" in FEATURES:
        await notify_admins(ctx, f"🚩 <code>{uid}</code> envoie une image déjà fournie par <code>{other}</code>.")
    if "doublons" in FEATURES and update.message.forward_origin is not None:
        await notify_admins(ctx, f"🚩 La preuve de <code>{uid}</code> est un message transféré.")
    await update.message.reply_text("📥 Photo reçue.", reply_markup=InlineKeyboardMarkup(
        [[InlineKeyboardButton(f"📤 Envoyer aux admins ({n})", callback_data=f"submit:{uid}")]]))


async def on_submit(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    uid = int(q.data.split(":")[1])
    if q.from_user.id != uid:
        await q.answer("Ce bouton n'est pas pour vous.", show_alert=True)
        return
    p = await db(ctx).fetchrow("SELECT * FROM pending WHERE uid=$1", uid)
    if not p or p["submitted"]:
        await q.answer()
        return
    if "questions" in FEATURES and len(p["answers"]) < len(QUESTIONS):
        await q.answer("Répondez d'abord à toutes les questions.", show_alert=True)
        return
    if "preuves" in FEATURES and len(p["photos"]) < MIN_PHOTOS:
        await q.answer("Envoyez d'abord au moins une photo.", show_alert=True)
        return
    await q.answer()

    media = [InputMediaPhoto(fid, caption=(f"📸 Preuves de {p['name']} ({uid})" if i == 0 else None))
             for i, fid in enumerate(p["photos"])]
    if not p["photos"]:
        pass
    elif len(p["photos"]) == 1:
        await ctx.bot.send_photo(ADMIN_CHAT_ID, p["photos"][0],
                                 caption=f"📸 Preuve de {p['name']} ({uid})")
    else:
        await ctx.bot.send_media_group(ADMIN_CHAT_ID, media)
    await ctx.bot.send_message(
        ADMIN_CHAT_ID,
        f"📬 <b>{esc(p['name'])}</b> (<code>{uid}</code>)\n📊 Analyse : {risk_label(p['score'])}\n\n"
        f"{answers_report(p)}\n\nDécision ?",
        parse_mode=ParseMode.HTML,
        reply_markup=decision_kb(uid))
    # marqué « envoyé » seulement après réception par les admins
    await db(ctx).execute("UPDATE pending SET submitted=TRUE WHERE uid=$1", uid)
    ctx.application.create_task(animate_submit(q))  # sans bloquer le bot


# ───────────────────── DÉCISION ADMIN ─────────────────────
async def on_decision(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    action, uid = q.data.split(":")[0], int(q.data.split(":")[1])
    if not await is_group_admin(ctx, q.from_user.id):
        await q.answer("Réservé aux admins.", show_alert=True)
        return
    p = await db(ctx).fetchrow("SELECT * FROM pending WHERE uid=$1", uid)
    if not p:
        await q.answer("Déjà traité ou expiré.", show_alert=True)
        return

    approved = ctx.application.bot_data.setdefault("approved", set())
    try:
        if action == "ok":
            if p["via_request"]:
                approved.add(uid)
                await ctx.bot.approve_chat_join_request(GROUP_ID, uid)
            try:
                if PROBATION_HOURS > 0 or not p["via_request"]:  # sinon : membre normal, intact
                    await start_probation(ctx, uid)
            except Exception as e:
                if not p["via_request"]:
                    raise
                await notify_admins(ctx, f"⚠️ <code>{uid}</code> admis sans période d'essai : {esc(e)}")
        else:
            if p["via_request"]:
                await ctx.bot.decline_chat_join_request(GROUP_ID, uid)
            await kick(ctx, uid, ban=True)
    except Exception as e:
        approved.discard(uid)
        log.warning("décision %s: %s", uid, e)
        await q.answer(f"Échec : {e}"[:190], show_alert=True)
        return

    if action == "ok":
        notice = "✅ <b>Vérification validée.</b> Bienvenue dans le groupe !"
        if PROBATION_HOURS > 0:
            notice += (f"\n⏱ Pendant {PROBATION_HOURS} h : texte et réactions uniquement "
                       "(pas de médias, liens ni transferts).")
        verdict = f"✅ Approuvé par {esc(q.from_user.full_name)}"
    else:
        notice = "🚫 Vérification refusée."
        verdict = f"🚫 Banni par {esc(q.from_user.full_name)}"
    try:
        await send_fx(ctx, uid, "ok" if action == "ok" else "ban", notice)
    except Exception:
        pass

    await delete_msg(ctx, GROUP_ID, p["join_msg_id"])
    await db(ctx).execute("DELETE FROM pending WHERE uid=$1", uid)
    if action == "ok":
        await db(ctx).execute("INSERT INTO verified (uid) VALUES ($1) ON CONFLICT DO NOTHING", uid)
        await offer_clone(ctx, uid)
    await q.answer("Fait.")
    await q.edit_message_text(f"{esc(p['name'])} (<code>{uid}</code>) — {verdict}",
                              parse_mode=ParseMode.HTML)


HIDDEN_MSG = ("⚠️ L'auteur de ce message transféré est masqué. "
              "Envoyez la commande sans répondre, avec son ID ou son @pseudo.")


def hidden_author(m) -> bool:
    fo = getattr(m, "forward_origin", None)
    return fo is not None and not getattr(fo, "sender_user", None)


# ───────────────────── /arnaque (ADMINS) ─────────────────────
async def cmd_arnaque(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """
    Utilisation (admins uniquement, dans le groupe ou le chat admin) :
      • en RÉPONSE au message de l'arnaqueur :   /arnaque [raison]
      • avec un pseudo :                         /arnaque @pseudo [raison]
      • avec un id :                             /arnaque 123456789 [raison]
    """
    msg = update.effective_message
    admin = update.effective_user
    if not await admin_only(update, ctx):
        return

    tid = tname = tuser = None
    evidence_msg = None
    args = list(ctx.args or [])

    r = msg.reply_to_message
    if r and update.effective_chat.id != GROUP_ID and hidden_author(r):
        await msg.reply_text(HIDDEN_MSG)
        return
    if r:
        evidence_msg = r
        tu = r.from_user
        fo = getattr(r, "forward_origin", None)
        if fo is not None and getattr(fo, "sender_user", None):
            tu = fo.sender_user
        if tu:
            tid, tname, tuser = tu.id, tu.full_name, tu.username
    else:
        for e in (msg.entities or []):
            if e.type == "text_mention" and e.user:
                tid, tname, tuser = e.user.id, e.user.full_name, e.user.username
                break
        if tid is None and args:
            key = args.pop(0)
            if key.lstrip("-").isdigit():
                tid = int(key)
                row = await db(ctx).fetchrow("SELECT * FROM members WHERE uid=$1", tid)
            else:
                row = await db(ctx).fetchrow(
                    "SELECT * FROM members WHERE lower(username)=lower($1)", key.lstrip("@"))
            if row:
                tid, tname, tuser = row["uid"], row["name"], row["username"]
            elif tid is not None:
                tname = "inconnu"
    if tid is None:
        await msg.reply_text(
            "Utilisation : répondez au message de l'arnaqueur avec /arnaque [raison],\n"
            "ou /arnaque @pseudo [raison] / /arnaque ID [raison].\n"
            "(Le @pseudo doit avoir déjà écrit dans le groupe, sinon utilisez l'ID ou répondez à son message.)")
        return
    if tid == admin.id or await is_group_admin(ctx, tid):
        await msg.reply_text("Impossible : cette personne est admin.")
        return

    reason = " ".join(args).strip() or "Arnaque / tentative d'escroquerie"
    evidence = ""
    if evidence_msg:
        evidence = (evidence_msg.text or evidence_msg.caption or "[message sans texte]")[:1000]
        if update.effective_chat.id == GROUP_ID:
            try:  # copie la preuve dans le chat admin avant suppression
                await evidence_msg.forward(ADMIN_CHAT_ID)
            except Exception:
                pass

    # 1) Ban + suppression de ses messages récents
    try:
        await kick(ctx, tid, ban=True, revoke=True)
        banned = True
    except Exception as e:
        banned = False
        log.warning("ban %s: %s", tid, e)
    if evidence_msg and update.effective_chat.id == GROUP_ID:
        await delete_msg(ctx, GROUP_ID, evidence_msg.message_id)
    if update.effective_chat.id == GROUP_ID:
        await delete_msg(ctx, GROUP_ID, msg.message_id)

    # 2) Archivage en base
    await db(ctx).execute("DELETE FROM pending WHERE uid=$1", tid)
    rid = await db(ctx).fetchval(
        """INSERT INTO reports (target_id, target_username, target_name, reported_by, reason, evidence)
           VALUES ($1,$2,$3,$4,$5,$6) RETURNING id""",
        tid, tuser, tname, admin.id, reason, evidence)

    # 3) Rapport prêt à envoyer à Telegram
    uname = f"@{tuser}" if tuser else "(pas de @username)"
    tg_text = (
        f"Scam report\nUser ID: {tid}\nUsername: {uname}\nName: {tname}\n"
        f"Reason: {reason}\n"
        + (f"Message: {evidence}\n" if evidence else "")
    )
    await ctx.bot.send_message(
        ADMIN_CHAT_ID,
        f"🚨 <b>Arnaque #{rid}</b> — {'🔨 banni' if banned else '⚠️ ban échoué'} par "
        f"{esc(admin.full_name)}\n"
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


async def cmd_deban(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/deban @pseudo|ID : annule un bannissement."""
    if not await admin_only(update, ctx):
        return
    t = await resolve_target(update, ctx, "/deban @pseudo|ID", protect=False)
    if not t:
        return
    try:
        await ctx.bot.unban_chat_member(GROUP_ID, t[0], only_if_banned=True)
    except Exception as e:
        await update.effective_message.reply_text(f"⚠️ Échec : {e}")
        return
    await db(ctx).execute("UPDATE reports SET lifted=TRUE WHERE target_id=$1", t[0])
    await done(update, ctx, f"✅ {who(t[0], t[1])} débanni.")


# ───────────────────── COMMANDES ADMIN + MENU /aide ─────────────────────
WARN_LIMIT = 3                       # nb d'avertissements avant mute automatique
WARN_MUTE = timedelta(hours=24)      # durée du mute automatique
DEFAULT_MUTE = timedelta(hours=1)    # durée par défaut de /mute
CONFIRM_TTL = 20                     # secondes avant effacement des confirmations (groupe)
HELP_TTL = 300                       # secondes avant effacement du menu /aide (groupe)

ADMIN_COMMANDS = [
    BotCommand("aide", "Menu d'aide des admins (boutons)"),
    BotCommand("addadmin", "Ajouter des admins (créateur)"),
    BotCommand("deladmin", "Retirer des admins (créateur)"),
    BotCommand("admins", "Liste des admins"),
    BotCommand("ban", "Bannir un membre"),
    BotCommand("deban", "Débannir un membre"),
    BotCommand("kick", "Expulser un membre (il peut revenir)"),
    BotCommand("mute", "Réduire au silence (ex: /mute 2h)"),
    BotCommand("unmute", "Rendre la parole"),
    BotCommand("warn", "Avertir un membre"),
    BotCommand("unwarn", "Retirer le dernier avertissement"),
    BotCommand("warns", "Voir les avertissements d'un membre"),
    BotCommand("arnaque", "Bannir un arnaqueur + rapport"),
    BotCommand("del", "Supprimer le message ciblé"),
    BotCommand("purge", "Supprimer les messages depuis le message ciblé"),
    BotCommand("pin", "Épingler le message ciblé"),
    BotCommand("unpin", "Désépingler le message ciblé"),
    BotCommand("info", "Fiche d'un membre"),
    BotCommand("verifs", "Vérifications en attente"),
    BotCommand("rapports", "Derniers rapports d'arnaque"),
    BotCommand("stats", "Statistiques du groupe"),
    BotCommand("diag", "Diagnostic des droits du bot"),
    BotCommand("lock", "Verrouiller le groupe"),
    BotCommand("unlock", "Déverrouiller le groupe"),
]

DURATION_RE = re.compile(r"^(\d+)([mhjdw])$", re.I)
DURATION_UNITS = {"m": 60, "h": 3600, "j": 86400, "d": 86400, "w": 604800}


def parse_duration(s: str):
    m = DURATION_RE.match(s or "")
    if not m:
        return None
    return timedelta(seconds=int(m.group(1)) * DURATION_UNITS[m.group(2).lower()])


def fmt_duration(td: timedelta) -> str:
    s = int(td.total_seconds())
    if s % 86400 == 0:
        return f"{s // 86400} j"
    if s % 3600 == 0:
        return f"{s // 3600} h"
    return f"{max(s // 60, 1)} min"


def who(uid: int, name) -> str:
    return f"<a href='tg://user?id={uid}'>{esc(name or uid)}</a>"


def no_perms() -> ChatPermissions:
    return ChatPermissions(
        can_send_messages=False, can_send_audios=False, can_send_documents=False,
        can_send_photos=False, can_send_videos=False, can_send_video_notes=False,
        can_send_voice_notes=False, can_send_polls=False, can_send_other_messages=False,
        can_add_web_page_previews=False, can_invite_users=False, can_react_to_messages=False)


def default_perms() -> ChatPermissions:
    return ChatPermissions(
        can_send_messages=True, can_send_audios=True, can_send_documents=True,
        can_send_photos=True, can_send_videos=True, can_send_video_notes=True,
        can_send_voice_notes=True, can_send_polls=True, can_send_other_messages=True,
        can_add_web_page_previews=True, can_invite_users=True, can_react_to_messages=True)


async def admin_only(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> bool:
    """Commande réservée aux admins : dans le groupe, le chat admin ou en message privé au bot."""
    chat, user, msg = update.effective_chat, update.effective_user, update.effective_message
    if not chat or not user:
        return False
    if chat.id not in (GROUP_ID, ADMIN_CHAT_ID) and chat.type != "private":
        return False
    # Admin « anonyme » : Telegram envoie son message au nom du groupe (seuls les admins peuvent)
    if msg and msg.sender_chat and msg.sender_chat.id == GROUP_ID:
        return True
    if await is_group_admin(ctx, user.id):
        return True
    if chat.type == "private":
        await msg.reply_text(
            "⛔ Commande réservée aux admins du groupe.\n"
            "Si vous l'êtes, le bot doit lui-même être admin du groupe : tapez /diag.")
    return False


async def group_only(update: Update) -> bool:
    if update.effective_chat.id != GROUP_ID:
        await update.effective_message.reply_text("Cette commande s'utilise dans le groupe.")
        return False
    return True


async def _autodelete(ctx: ContextTypes.DEFAULT_TYPE):
    chat_id, msg_id = ctx.job.data
    await delete_msg(ctx, chat_id, msg_id)


async def done(update: Update, ctx: ContextTypes.DEFAULT_TYPE, text: str):
    """Confirmation d'une action : efface la commande, confirmation éphémère dans le groupe,
    trace permanente dans le chat admin."""
    chat_id = update.effective_chat.id
    if chat_id == GROUP_ID:
        await delete_msg(ctx, GROUP_ID, update.effective_message.message_id)
    m = await ctx.bot.send_message(chat_id, text, parse_mode=ParseMode.HTML)
    if chat_id == GROUP_ID:
        ctx.job_queue.run_once(_autodelete, CONFIRM_TTL, data=(chat_id, m.message_id))
    if chat_id != ADMIN_CHAT_ID:  # groupe ou MP : trace permanente dans le chat admin
        try:
            await ctx.bot.send_message(
                ADMIN_CHAT_ID, f"{text}\n<i>— par {esc(update.effective_user.full_name)}</i>",
                parse_mode=ParseMode.HTML)
        except Exception:
            pass


async def resolve_target(update: Update, ctx: ContextTypes.DEFAULT_TYPE, usage: str,
                         protect: bool = True):
    """Trouve la cible : réponse à un message, @pseudo ou ID.
    Retourne (id, nom, username, args_restants) ou None (message d'erreur déjà envoyé)."""
    msg = update.effective_message
    args = list(ctx.args or [])
    tid = tname = tuser = None

    r = msg.reply_to_message
    if r and update.effective_chat.id != GROUP_ID and hidden_author(r):
        await msg.reply_text(HIDDEN_MSG)
        return None
    if r and r.from_user:
        tu = r.from_user
        fo = getattr(r, "forward_origin", None)
        if update.effective_chat.id != GROUP_ID and fo is not None \
                and getattr(fo, "sender_user", None):
            tu = fo.sender_user  # message transféré à l'admin : on vise l'auteur d'origine
        tid, tname, tuser = tu.id, tu.full_name, tu.username
    elif args:
        key = args.pop(0)
        if key.lstrip("-").isdigit():
            tid = int(key)
            row = await db(ctx).fetchrow("SELECT * FROM members WHERE uid=$1", tid)
        else:
            row = await db(ctx).fetchrow(
                "SELECT * FROM members WHERE lower(username)=lower($1)", key.lstrip("@"))
        if row:
            tid, tname, tuser = row["uid"], row["name"], row["username"]
        elif tid is not None:
            tname = "inconnu"

    if tid is None:
        await msg.reply_text(
            f"Utilisation : {usage}\n"
            "Répondez au message du membre (ou à un message transféré), ou donnez son @pseudo / son ID.\n"
            "(Un @pseudo doit avoir déjà écrit dans le groupe, sinon utilisez l'ID ou répondez à son message.)")
        return None
    if tid == ctx.bot.id:
        await msg.reply_text("Je ne peux pas me cibler moi-même.")
        return None
    if protect and (tid == update.effective_user.id or await is_group_admin(ctx, tid)):
        await msg.reply_text("Impossible : cette personne est admin.")
        return None
    return tid, tname, tuser, args


# ── Modération ──
async def cmd_ban(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/ban [@pseudo|ID] [raison]"""
    if not await admin_only(update, ctx):
        return
    t = await resolve_target(update, ctx, "/ban [@pseudo|ID] [raison]")
    if not t:
        return
    tid, tname, _, args = t
    reason = " ".join(args).strip()
    try:
        await kick(ctx, tid, ban=True)
    except Exception as e:
        await update.effective_message.reply_text(f"⚠️ Échec du ban : {e}")
        return
    await db(ctx).execute("DELETE FROM pending WHERE uid=$1", tid)
    await done(update, ctx, f"🔨 {who(tid, tname)} (<code>{tid}</code>) banni."
               + (f"\n📝 {esc(reason)}" if reason else ""))


async def cmd_kick(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/kick [@pseudo|ID] [raison]"""
    if not await admin_only(update, ctx):
        return
    t = await resolve_target(update, ctx, "/kick [@pseudo|ID] [raison]")
    if not t:
        return
    tid, tname, _, args = t
    reason = " ".join(args).strip()
    try:
        await kick(ctx, tid, ban=False)
    except Exception as e:
        await update.effective_message.reply_text(f"⚠️ Échec de l'expulsion : {e}")
        return
    await db(ctx).execute("DELETE FROM pending WHERE uid=$1", tid)
    await done(update, ctx, f"👢 {who(tid, tname)} (<code>{tid}</code>) expulsé."
               + (f"\n📝 {esc(reason)}" if reason else ""))


async def cmd_mute(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/mute [@pseudo|ID] [durée] [raison]   durée : 30m, 2h, 1j, 1w (défaut 1h)"""
    if not await admin_only(update, ctx):
        return
    t = await resolve_target(update, ctx, "/mute [@pseudo|ID] [durée: 30m, 2h, 1j] [raison]")
    if not t:
        return
    tid, tname, _, args = t
    dur = DEFAULT_MUTE
    if args:
        d = parse_duration(args[0])
        if d:
            dur = d
            args.pop(0)
    reason = " ".join(args).strip()
    try:
        await ctx.bot.restrict_chat_member(
            GROUP_ID, tid, permissions=no_perms(),
            until_date=datetime.now(timezone.utc) + dur)
    except Exception as e:
        await update.effective_message.reply_text(f"⚠️ Échec du mute : {e}")
        return
    await done(update, ctx, f"🔇 {who(tid, tname)} (<code>{tid}</code>) muet pendant "
               f"{fmt_duration(dur)}." + (f"\n📝 {esc(reason)}" if reason else ""))


async def cmd_unmute(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/unmute [@pseudo|ID]"""
    if not await admin_only(update, ctx):
        return
    t = await resolve_target(update, ctx, "/unmute [@pseudo|ID]")
    if not t:
        return
    tid, tname, _, _ = t
    if await db(ctx).fetchval("SELECT 1 FROM pending WHERE uid=$1", tid):
        await update.effective_message.reply_text(
            "Ce membre est encore en vérification : utilisez les boutons ✅ Approuver / 🚫 Bannir.")
        return
    try:
        await unlock_user(ctx, tid)
    except Exception as e:
        await update.effective_message.reply_text(f"⚠️ Échec : {e}")
        return
    await db(ctx).execute("DELETE FROM probation WHERE uid=$1", tid)
    await done(update, ctx, f"🔊 {who(tid, tname)} (<code>{tid}</code>) peut de nouveau écrire.")


async def cmd_warn(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/warn [@pseudo|ID] [raison] — WARN_LIMIT avertissements = mute automatique."""
    if not await admin_only(update, ctx):
        return
    t = await resolve_target(update, ctx, "/warn [@pseudo|ID] [raison]")
    if not t:
        return
    tid, tname, tuser, args = t
    reason = " ".join(args).strip() or "—"
    await db(ctx).execute(
        "INSERT INTO warns (uid, reason, warned_by) VALUES ($1,$2,$3)",
        tid, reason, update.effective_user.id)
    n = await db(ctx).fetchval("SELECT count(*) FROM warns WHERE uid=$1", tid)
    text = (f"⚠️ {who(tid, tname)} (<code>{tid}</code>) averti ({n}/{WARN_LIMIT}).\n"
            f"📝 {esc(reason)}")
    if n >= WARN_LIMIT:
        try:
            await ctx.bot.restrict_chat_member(
                GROUP_ID, tid, permissions=no_perms(),
                until_date=datetime.now(timezone.utc) + WARN_MUTE)
            await db(ctx).execute("DELETE FROM warns WHERE uid=$1", tid)
            text += f"\n🔇 Limite atteinte : muet {fmt_duration(WARN_MUTE)}, compteur remis à zéro."
        except Exception as e:
            text += f"\n⚠️ Mute automatique échoué : {esc(e)}"
    await done(update, ctx, text)


async def cmd_unwarn(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/unwarn [@pseudo|ID] — retire le dernier avertissement."""
    if not await admin_only(update, ctx):
        return
    t = await resolve_target(update, ctx, "/unwarn [@pseudo|ID]", protect=False)
    if not t:
        return
    tid, tname, _, _ = t
    deleted = await db(ctx).fetchval(
        "DELETE FROM warns WHERE id=(SELECT max(id) FROM warns WHERE uid=$1) RETURNING id", tid)
    if deleted is None:
        await update.effective_message.reply_text("Aucun avertissement à retirer.")
        return
    n = await db(ctx).fetchval("SELECT count(*) FROM warns WHERE uid=$1", tid)
    await done(update, ctx, f"✅ Avertissement retiré à {who(tid, tname)} ({n}/{WARN_LIMIT}).")


async def cmd_warns(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/warns [@pseudo|ID]"""
    if not await admin_only(update, ctx):
        return
    t = await resolve_target(update, ctx, "/warns [@pseudo|ID]", protect=False)
    if not t:
        return
    tid, tname, _, _ = t
    rows = await db(ctx).fetch(
        "SELECT reason, created_at FROM warns WHERE uid=$1 ORDER BY id DESC LIMIT 5", tid)
    if not rows:
        await update.effective_message.reply_text("Aucun avertissement.")
        return
    lines = [f"• {r['created_at']:%d/%m %H:%M} — {esc(r['reason'])}" for r in rows]
    await update.effective_message.reply_text(
        f"⚠️ <b>Avertissements de {esc(tname)}</b> ({len(rows)}/{WARN_LIMIT})\n" + "\n".join(lines),
        parse_mode=ParseMode.HTML)


# ── Messages ──
def parse_msg_ref(ref: str):
    """ID de message, ou lien copié depuis le groupe (https://t.me/c/123/456)."""
    m = re.search(r"(?:^|/)(\d+)(?:\?\S*)?$", ref)
    return int(m.group(1)) if m else None


def target_msg_id(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """Message visé : réponse (dans le groupe) ou ID donné en argument (MP / chat admin)."""
    msg = update.effective_message
    if update.effective_chat.id == GROUP_ID and msg.reply_to_message:
        return msg.reply_to_message.message_id
    if ctx.args:
        return parse_msg_ref(ctx.args[0])
    return None


async def cmd_del(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/del — dans le groupe : en réponse à un message. En MP : /del ID_du_message."""
    if not await admin_only(update, ctx):
        return
    msg = update.effective_message
    mid = target_msg_id(update, ctx)
    if mid is None:
        await msg.reply_text("Utilisation : répondez au message avec /del (dans le groupe), "
                             "ou /del ID_du_message (en privé).")
        return
    await delete_msg(ctx, GROUP_ID, mid)
    if update.effective_chat.id == GROUP_ID:
        await delete_msg(ctx, GROUP_ID, msg.message_id)
    else:
        await msg.reply_text("🗑 Message supprimé (si l'ID existe et a moins de 48 h).")


async def cmd_purge(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/purge — groupe : en réponse au premier message. Privé : /purge lien_debut lien_fin."""
    if not await admin_only(update, ctx):
        return
    msg = update.effective_message
    in_group = update.effective_chat.id == GROUP_ID
    start = end = None
    if in_group and msg.reply_to_message:
        start, end = msg.reply_to_message.message_id, msg.message_id
    elif len(ctx.args or []) >= 2:
        start, end = parse_msg_ref(ctx.args[0]), parse_msg_ref(ctx.args[1])
    if start is None or end is None or end < start:
        await msg.reply_text("Utilisation : répondez au premier message avec /purge (groupe), "
                             "ou /purge lien_début lien_fin (en privé).")
        return
    if end - start >= 100:
        await msg.reply_text("Maximum 100 messages à la fois.")
        return
    try:
        await ctx.bot.delete_messages(GROUP_ID, list(range(start, end + 1)))
    except Exception as e:
        await msg.reply_text(f"⚠️ Échec : {e}")
        return
    if in_group:
        m = await ctx.bot.send_message(GROUP_ID, "🧹 Messages supprimés.")
        ctx.job_queue.run_once(_autodelete, CONFIRM_TTL, data=(GROUP_ID, m.message_id))
    else:
        await msg.reply_text("🧹 Messages supprimés (ceux de moins de 48 h).")


async def cmd_pin(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/pin — dans le groupe : en réponse à un message. En MP : /pin ID_du_message."""
    if not await admin_only(update, ctx):
        return
    msg = update.effective_message
    mid = target_msg_id(update, ctx)
    if mid is None:
        await msg.reply_text("Utilisation : répondez au message avec /pin (dans le groupe), "
                             "ou /pin ID_du_message (en privé).")
        return
    try:
        await ctx.bot.pin_chat_message(GROUP_ID, mid, disable_notification=True)
    except Exception as e:
        await msg.reply_text(f"⚠️ Échec : {e}")
        return
    if update.effective_chat.id == GROUP_ID:
        await delete_msg(ctx, GROUP_ID, msg.message_id)
    else:
        await msg.reply_text("📌 Message épinglé.")


async def cmd_unpin(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/unpin — réponse ou ID ; sans cible : désépingle le dernier message épinglé."""
    if not await admin_only(update, ctx):
        return
    msg = update.effective_message
    if ctx.args and parse_msg_ref(ctx.args[0]) is None:
        await msg.reply_text("Lien ou ID de message invalide.")
        return
    try:
        await ctx.bot.unpin_chat_message(GROUP_ID, message_id=target_msg_id(update, ctx))
    except Exception as e:
        await msg.reply_text(f"⚠️ Échec : {e}")
        return
    if update.effective_chat.id == GROUP_ID:
        await delete_msg(ctx, GROUP_ID, msg.message_id)
    else:
        await msg.reply_text("📌 Message désépinglé.")


# ── Infos ──
async def build_pending_text(ctx) -> str:
    rows = await db(ctx).fetch("SELECT * FROM pending ORDER BY deadline LIMIT 20")
    if not rows:
        return "⏳ <b>Vérifications en attente</b>\n\nAucune. 🎉"
    now = datetime.now(timezone.utc)
    lines = []
    for p in rows:
        left = max(int((p["deadline"] - now).total_seconds() // 60), 0)
        state = "📬 dossier envoyé" if p["submitted"] else f"⏳ {left} min restantes"
        lines.append(f"• {esc(p['name'])} (<code>{p['uid']}</code>) — risque {risk_label(p['score'])} — {state}")
    return "⏳ <b>Vérifications en attente</b>\n\n" + "\n".join(lines)


async def build_stats_text(ctx) -> str:
    d = db(ctx)
    try:
        total = await ctx.bot.get_chat_member_count(GROUP_ID)
    except Exception:
        total = "?"
    known = await d.fetchval("SELECT count(*) FROM members")
    pend = await d.fetchval("SELECT count(*) FROM pending")
    reps = await d.fetchval("SELECT count(*) FROM reports")
    warns = await d.fetchval("SELECT count(*) FROM warns")
    return (
        "📊 <b>Statistiques Valkyrion</b>\n\n"
        f"👥 Membres du groupe : <b>{total}</b>\n"
        f"🧠 Membres mémorisés : {known}\n"
        f"⏳ Vérifications en cours : {pend}\n"
        f"🚨 Arnaques signalées : {reps}\n"
        f"⚠️ Avertissements actifs : {warns}")


async def cmd_info(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/info [@pseudo|ID] — fiche d'un membre."""
    if not await admin_only(update, ctx):
        return
    t = await resolve_target(update, ctx, "/info [@pseudo|ID]", protect=False)
    if not t:
        return
    tid, tname, tuser, _ = t
    d = db(ctx)
    try:
        status = (await ctx.bot.get_chat_member(GROUP_ID, tid)).status
    except Exception:
        status = "inconnu"
    warns = await d.fetchval("SELECT count(*) FROM warns WHERE uid=$1", tid)
    reps = await d.fetchval("SELECT count(*) FROM reports WHERE target_id=$1", tid)
    pend = await d.fetchval("SELECT 1 FROM pending WHERE uid=$1", tid)
    uname = f"@{esc(tuser)}" if tuser else "pas de @username"
    await update.effective_message.reply_text(
        "🔎 <b>Fiche membre</b>\n\n"
        f"👤 {who(tid, tname)}\n🏷 {uname}\n🆔 <code>{tid}</code>\n"
        f"📌 Statut : {esc(status)}\n"
        f"⚠️ Avertissements : {warns}/{WARN_LIMIT}\n"
        f"🚨 Signalements : {reps}\n"
        f"⏳ En vérification : {'oui' if pend else 'non'}",
        parse_mode=ParseMode.HTML)


async def cmd_verifs(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if not await admin_only(update, ctx):
        return
    await update.effective_message.reply_text(await build_pending_text(ctx),
                                              parse_mode=ParseMode.HTML)


async def cmd_rapports(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/rapports — 10 derniers rapports d'arnaque."""
    if not await admin_only(update, ctx):
        return
    rows = await db(ctx).fetch("SELECT * FROM reports ORDER BY id DESC LIMIT 10")
    if not rows:
        await update.effective_message.reply_text("Aucun rapport d'arnaque.")
        return
    lines = [
        f"#{r['id']} — {esc(r['target_name'])} (<code>{r['target_id']}</code>) — "
        f"{esc((r['reason'] or '')[:60])} — {r['created_at']:%d/%m}" for r in rows]
    await update.effective_message.reply_text(
        "🚨 <b>10 derniers rapports</b>\n\n" + "\n".join(lines), parse_mode=ParseMode.HTML)


async def cmd_stats(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if not await admin_only(update, ctx):
        return
    await update.effective_message.reply_text(await build_stats_text(ctx),
                                              parse_mode=ParseMode.HTML)


# ── Groupe ──
async def set_group_lock(ctx, locked: bool):
    """Sauvegarde en base les permissions exactes du groupe, puis les restaure telles quelles."""
    current = (await ctx.bot.get_chat(GROUP_ID)).permissions
    if locked:
        if current and current.can_send_messages:
            await db(ctx).execute(
                "INSERT INTO settings (key, value) VALUES ('perms',$1) "
                "ON CONFLICT (key) DO UPDATE SET value=$1", json.dumps(current.to_dict()))
        perms = ChatPermissions(**{**no_perms().to_dict(), "can_react_to_messages": True})
    else:
        saved = await db(ctx).fetchval("SELECT value FROM settings WHERE key='perms'")
        if saved:
            perms = ChatPermissions(**json.loads(saved))
        elif current and current.can_send_messages:  # pas verrouillé : on ne retire rien
            perms = ChatPermissions(**{**current.to_dict(), "can_react_to_messages": True})
        else:
            perms = default_perms()
    await ctx.bot.set_chat_permissions(GROUP_ID, perms, use_independent_chat_permissions=True)


async def cmd_lock(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if not await admin_only(update, ctx):
        return
    try:
        await set_group_lock(ctx, True)
    except Exception as e:
        await update.effective_message.reply_text(f"⚠️ Échec : {e}")
        return
    await done(update, ctx, "🔒 Groupe verrouillé : seuls les admins peuvent écrire.")


async def cmd_unlock(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if not await admin_only(update, ctx):
        return
    try:
        await set_group_lock(ctx, False)
    except Exception as e:
        await update.effective_message.reply_text(f"⚠️ Échec : {e}")
        return
    await done(update, ctx, "🔓 Groupe déverrouillé.")


# ── Gestion des admins ──
async def is_creator(ctx, uid: int) -> bool:
    if OWNER_ID and uid == OWNER_ID:
        return True
    try:
        return (await ctx.bot.get_chat_member(GROUP_ID, uid)).status == ChatMember.OWNER
    except Exception:
        return False


async def admin_targets(update: Update, ctx):
    """Plusieurs cibles : réponse à un message, ou liste de @pseudos / ID."""
    msg = update.effective_message
    found, unknown = {}, []
    for e in (msg.entities or []):
        if e.type == "text_mention" and e.user:
            found[e.user.id] = e.user.full_name
    r = msg.reply_to_message
    if r and update.effective_chat.id == GROUP_ID and r.from_user and not r.sender_chat:
        found[r.from_user.id] = r.from_user.full_name
    for key in (ctx.args or []):
        key = key.strip(",;")
        if key.isdigit():
            uid = int(key)
            found[uid] = await db(ctx).fetchval("SELECT name FROM members WHERE uid=$1", uid) or key
        elif key.startswith("@"):
            row = await db(ctx).fetchrow(
                "SELECT uid, name FROM members WHERE lower(username)=lower($1)", key[1:])
            if row:
                found[row["uid"]] = row["name"]
            else:
                unknown.append(key)
    found.pop(ctx.bot.id, None)
    return found, unknown


async def change_admins(update: Update, ctx, promote: bool):
    if not await admin_only(update, ctx):
        return
    msg, issuer = update.effective_message, update.effective_user
    if not await is_creator(ctx, issuer.id):
        await msg.reply_text("⛔ Réservé au créateur du groupe (désactivez le mode anonyme).")
        return
    found, unknown = await admin_targets(update, ctx)
    cmd = "/addadmin" if promote else "/deladmin"
    if not found and not unknown:
        await msg.reply_text(f"Utilisation : {cmd} @pseudo1 @pseudo2 ID… ou en réponse à un message.")
        return

    lines = [f"❓ {esc(k)} : inconnu, utilisez son ID" for k in unknown]
    for uid, name in found.items():
        if await is_creator(ctx, uid):
            lines.append(f"➖ {who(uid, name)} : créateur / propriétaire, inchangé")
            continue
        try:
            # promote=False retire tous les droits ; can_promote_members n'est jamais accordé
            await ctx.bot.promote_chat_member(
                GROUP_ID, uid,
                can_manage_chat=promote, can_delete_messages=promote,
                can_restrict_members=promote, can_invite_users=promote,
                can_pin_messages=promote)
        except Exception as e:
            lines.append(f"⚠️ {who(uid, name)} : échec ({esc(e)})")
            continue
        if promote:
            await db(ctx).execute("DELETE FROM pending WHERE uid=$1", uid)
            await set_private_menu(ctx.bot, uid)
            lines.append(f"✅ {who(uid, name)} est maintenant admin")
            if ADMIN_CHAT_ID < 0:
                lines.append(await invite_to_admin_chat(ctx, uid, name, issuer.id))
        else:
            try:
                await ctx.bot.delete_my_commands(scope=BotCommandScopeChat(uid))
            except Exception:
                pass
            lines.append(f"✅ {who(uid, name)} n'est plus admin")
            if ADMIN_CHAT_ID < 0:
                try:  # il ne doit plus voir les validations
                    await ctx.bot.ban_chat_member(ADMIN_CHAT_ID, uid)
                    await ctx.bot.unban_chat_member(ADMIN_CHAT_ID, uid, only_if_banned=True)
                except Exception:
                    lines.append("⚠️ Retirez-le manuellement du chat admin.")
    await done(update, ctx, "\n".join(lines))


async def invite_to_admin_chat(ctx, uid: int, name, issuer_id: int) -> str:
    """Lien à usage unique, envoyé en privé uniquement (jamais dans le groupe)."""
    try:
        link = (await ctx.bot.create_chat_invite_link(ADMIN_CHAT_ID, member_limit=1)).invite_link
    except Exception:
        return "⚠️ Ajoutez-le manuellement au chat admin."
    for dest, text in ((uid, f"Rejoignez le chat admin : {link}"),
                       (issuer_id, f"Lien du chat admin à transmettre à {name} : {link}")):
        try:
            await ctx.bot.send_message(dest, text)
            return ("📩 Lien du chat admin envoyé " + ("à ce membre." if dest == uid else "à vous en privé."))
        except Exception:
            pass
    return "⚠️ Lien non envoyé : démarrez le bot en privé ou ajoutez-le manuellement."


async def cmd_addadmin(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await change_admins(update, ctx, True)


async def cmd_deladmin(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await change_admins(update, ctx, False)


async def cmd_admins(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if not await admin_only(update, ctx):
        return
    admins = await ctx.bot.get_chat_administrators(GROUP_ID)
    lines = [f"• {esc(a.user.full_name)} (<code>{a.user.id}</code>)"
             + (" 👑" if a.status == ChatMember.OWNER else "")
             for a in admins if not a.user.is_bot]
    await update.effective_message.reply_text(
        "👮 <b>Admins du groupe</b>\n\n" + "\n".join(lines), parse_mode=ParseMode.HTML)


# ── Diagnostic ──
async def cmd_diag(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/diag — vérifie les droits du bot dans le groupe et si vous êtes reconnu comme admin."""
    chat, user, msg = update.effective_chat, update.effective_user, update.effective_message
    if chat.id not in (GROUP_ID, ADMIN_CHAT_ID) and chat.type != "private":
        return
    ok = lambda v: "✅" if v else "❌"
    lines = ["🩺 <b>Diagnostic Valkyrion</b>\n"]
    try:
        me = await ctx.bot.get_chat_member(GROUP_ID, ctx.bot.id)
        if me.status == ChatMember.ADMINISTRATOR:
            lines += [
                "🤖 Bot administrateur du groupe : ✅",
                f"{ok(me.can_restrict_members)} Restreindre / bannir (/ban /kick /mute /lock)",
                f"{ok(me.can_delete_messages)} Supprimer des messages (/del /purge)",
                f"{ok(me.can_pin_messages)} Épingler (/pin /unpin)",
                f"{ok(me.can_promote_members)} Ajouter des admins (/addadmin /deladmin)",
            ]
        else:
            lines.append(f"🤖 Bot administrateur du groupe : ❌ (statut : {esc(me.status)}) "
                         "→ ajoutez-le comme administrateur")
    except Exception as e:
        lines.append(f"🤖 Impossible de lire le groupe GROUP_ID : {esc(e)}")
    anonymous = bool(msg.sender_chat and msg.sender_chat.id == GROUP_ID)
    recognized = anonymous or await is_group_admin(ctx, user.id)
    lines.append(f"👤 Vous êtes reconnu comme admin : {ok(recognized)}"
                 + (" (admin anonyme)" if anonymous else ""))
    lines.append(f"💬 Ce chat : <code>{chat.id}</code>\n"
                 f"GROUP_ID = <code>{GROUP_ID}</code>\nADMIN_CHAT_ID = <code>{ADMIN_CHAT_ID}</code>")
    await msg.reply_text("\n".join(lines), parse_mode=ParseMode.HTML)


async def on_error(update, ctx: ContextTypes.DEFAULT_TYPE):
    """Toute erreur non gérée est journalisée et signalée dans le chat admin."""
    log.error("Erreur non gérée", exc_info=ctx.error)
    try:
        await ctx.bot.send_message(
            ADMIN_CHAT_ID, f"⚠️ <b>Erreur bot</b> : <code>{esc(repr(ctx.error))[:300]}</code>",
            parse_mode=ParseMode.HTML)
    except Exception:
        pass


# ── Menu /aide à boutons ──
def _btn(label: str, data: str) -> InlineKeyboardButton:
    return InlineKeyboardButton(label, callback_data=data)


HELP_MAIN = (
    "🛡 <b>Valkyrion — Menu admin</b>\n\n"
    "Choisissez une catégorie ci-dessous.\n\n"
    "💡 Pour viser un membre : <b>répondez à son message</b> avec la commande, "
    "ou ajoutez son <code>@pseudo</code> / son <code>ID</code>.\n"
    "📩 En message privé, ces commandes agissent sur le groupe : utilisez @pseudo / ID "
    "(ou répondez à un message transféré)."
)

HELP_PAGES = {
    "mod": (
        "🔨 <b>Modération</b>\n\n"
        "/ban <i>[cible] [raison]</i> — bannit\n"
        "/deban <i>ID</i> — lève le bannissement\n"
        "/kick <i>[cible] [raison]</i> — expulse (peut revenir)\n"
        f"/mute <i>[cible] [durée] [raison]</i> — réduit au silence (ex : 30m, 2h, 1j ; défaut {fmt_duration(DEFAULT_MUTE)})\n"
        "/unmute <i>[cible]</i> — rend la parole\n"
        f"/warn <i>[cible] [raison]</i> — avertissement ({WARN_LIMIT} = mute {fmt_duration(WARN_MUTE)})\n"
        "/unwarn <i>[cible]</i> — retire le dernier avertissement\n"
        "/arnaque <i>[cible] [raison]</i> — ban + messages effacés + rapport Telegram"
    ),
    "msg": (
        "🧹 <b>Messages</b> (en réponse à un message ; en privé : donnez le lien ou l'ID du message)\n\n"
        "/del <i>[ID]</i> — supprime le message ciblé\n"
        "/purge <i>[lien_début lien_fin]</i> — supprime une série (max 100)\n"
        "/pin <i>[ID]</i> — épingle le message ciblé\n"
        "/unpin <i>[ID]</i> — désépingle (sans cible : le dernier épinglé)"
    ),
    "info": (
        "🔎 <b>Infos</b>\n\n"
        "/info <i>[cible]</i> — fiche d'un membre\n"
        "/warns <i>[cible]</i> — ses avertissements\n"
        "/verifs — vérifications en attente\n"
        "/rapports — 10 derniers rapports d'arnaque\n"
        "/stats — statistiques du groupe"
    ),
    "grp": (
        "⚙️ <b>Groupe</b>\n\n"
        "/lock — verrouille le groupe (admins seuls)\n"
        "/unlock — le déverrouille\n"
        "/addadmin <i>@a @b ID</i> — ajoute des admins (créateur)\n"
        "/deladmin <i>@a @b ID</i> — retire des admins (créateur)\n"
        "/admins — liste des admins\n"
        "/diag — vérifie les droits du bot et votre statut d'admin\n\n"
        "Ou utilisez les boutons ci-dessous."
    ),
}


def help_main_kb() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([
        [_btn("🔨 Modération", "help:mod"), _btn("🧹 Messages", "help:msg")],
        [_btn("🔎 Infos", "help:info"), _btn("⚙️ Groupe", "help:grp")],
        [_btn("⏳ En attente", "help:act:pending"), _btn("📊 Stats", "help:act:stats")],
        [_btn("❌ Fermer", "help:close")],
    ])


def help_back_kb(extra=None) -> InlineKeyboardMarkup:
    rows = [extra] if extra else []
    rows.append([_btn("⬅️ Menu", "help:main"), _btn("❌ Fermer", "help:close")])
    return InlineKeyboardMarkup(rows)


GROUP_LOCK_ROW = [_btn("🔒 Verrouiller", "help:act:lock"), _btn("🔓 Déverrouiller", "help:act:unlock")]


async def cmd_aide(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """/aide (ou /help, /admin) — menu à boutons réservé aux admins."""
    if not await admin_only(update, ctx):
        return
    chat_id = update.effective_chat.id
    if chat_id == GROUP_ID:
        await delete_msg(ctx, GROUP_ID, update.effective_message.message_id)
    m = await ctx.bot.send_message(chat_id, HELP_MAIN, parse_mode=ParseMode.HTML,
                                   reply_markup=help_main_kb())
    if chat_id == GROUP_ID:
        ctx.job_queue.run_once(_autodelete, HELP_TTL, data=(chat_id, m.message_id))


async def on_help_cb(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    if not await is_group_admin(ctx, q.from_user.id):
        await q.answer("Réservé aux admins.", show_alert=True)
        return
    parts = q.data.split(":")
    page = parts[1]

    if page == "close":
        await q.answer()
        await delete_msg(ctx, q.message.chat_id, q.message.message_id)
        return

    toast = None
    if page == "main":
        text, kb = HELP_MAIN, help_main_kb()
    elif page in HELP_PAGES:
        text = HELP_PAGES[page]
        kb = help_back_kb(GROUP_LOCK_ROW if page == "grp" else None)
    elif page == "act":
        action = parts[2] if len(parts) > 2 else ""
        try:
            if action == "pending":
                text, kb = await build_pending_text(ctx), help_back_kb()
            elif action == "stats":
                text, kb = await build_stats_text(ctx), help_back_kb()
            elif action in ("lock", "unlock"):
                await set_group_lock(ctx, action == "lock")
                toast = "🔒 Groupe verrouillé" if action == "lock" else "🔓 Groupe déverrouillé"
                text, kb = HELP_PAGES["grp"], help_back_kb(GROUP_LOCK_ROW)
                try:
                    await ctx.bot.send_message(
                        ADMIN_CHAT_ID, f"{toast} par {esc(q.from_user.full_name)}",
                        parse_mode=ParseMode.HTML)
                except Exception:
                    pass
            else:
                await q.answer()
                return
        except Exception as e:
            await q.answer(f"Échec : {e}"[:190], show_alert=True)
            return
    else:
        await q.answer()
        return

    await q.answer(toast)
    try:
        await q.edit_message_text(text, parse_mode=ParseMode.HTML, reply_markup=kb)
    except BadRequest:
        pass  # message identique : rien à modifier


# ───────────────────── SURVEILLANCE DU GROUPE ─────────────────────
async def on_group_message(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    msg = update.effective_message
    if not msg or not msg.from_user:
        return
    if msg.new_chat_members or msg.left_chat_member:
        await delete_msg(ctx, GROUP_ID, msg.message_id)
        return
    uid = msg.from_user.id
    await remember(ctx, msg.from_user)
    if await is_group_admin(ctx, uid):
        return
    # Un membre non vérifié qui parviendrait à écrire : message supprimé
    if await db(ctx).fetchval("SELECT 1 FROM pending WHERE uid=$1", uid):
        await delete_msg(ctx, GROUP_ID, msg.message_id)
    elif PROBATION_HOURS > 0 and has_link_or_forward(msg) and await db(ctx).fetchval(
            "SELECT 1 FROM probation WHERE uid=$1 AND until > now()", uid):
        await delete_msg(ctx, GROUP_ID, msg.message_id)
    # Anciens membres : AUCUNE restriction (liens, transferts, discussions).


async def on_foreign_chat(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    """Le bot ne travaille que pour UN groupe : il quitte tous les autres."""
    chat = update.effective_chat
    mcm = update.my_chat_member
    if mcm and mcm.new_chat_member.status in (ChatMember.LEFT, ChatMember.BANNED):
        return  # le bot n'y est déjà plus
    if chat and chat.type in ("group", "supergroup", "channel") \
            and chat.id not in (GROUP_ID, ADMIN_CHAT_ID):
        await ctx.bot.leave_chat(chat.id)


# ───────────────────────── MAIN ─────────────────────────
async def post_init(app: Application):
    pool = await asyncpg.create_pool(
        DATABASE_URL, min_size=1, max_size=3,
        statement_cache_size=0,               # requis avec le pooler Neon (pgbouncer)
        server_settings={"search_path": DB_SCHEMA} if DB_SCHEMA else None,
        max_inactive_connection_lifetime=30)  # évite les connexions mortes après la veille Neon
    app.bot_data["db"] = pool
    if DB_SCHEMA:
        await pool.execute(f"CREATE SCHEMA IF NOT EXISTS {DB_SCHEMA}")
    await pool.execute(SCHEMA)
    app.bot_data["procs"] = {}
    app.bot_data["clones"] = {} if IS_CLONE else {
        r["owner_id"]: dict(r) for r in await pool.fetch("SELECT * FROM clones")}
    app.bot_data["next_deadline"] = await pool.fetchval(
        "SELECT min(deadline) FROM pending WHERE NOT submitted")
    log.info("Base Neon prête.")
    try:  # les commandes admin apparaissent dans le menu « / » des admins du groupe uniquement
        await app.bot.set_my_commands(
            ADMIN_COMMANDS, scope=BotCommandScopeChatAdministrators(GROUP_ID))
    except Exception as e:
        log.warning("set_my_commands: %s", e)
    admin_ids = {OWNER_ID} if OWNER_ID else set()
    try:
        admin_ids |= {m.user.id for m in await app.bot.get_chat_administrators(GROUP_ID)
                      if not m.user.is_bot}
    except Exception as e:
        log.error("Groupe illisible, vérifiez GROUP_ID et les droits du bot : %s", e)
    for uid in admin_ids:
        await set_private_menu(app.bot, uid)


async def post_shutdown(app: Application):
    for owner in list(app.bot_data.get("procs", {})):
        await stop_clone(app, owner)
    pool = app.bot_data.get("db")
    if pool:
        await pool.close()


def main():
    app = (Application.builder().token(BOT_TOKEN)
           .post_init(post_init).post_shutdown(post_shutdown).build())

    app.add_handler(ChatMemberHandler(on_foreign_chat, ChatMemberHandler.MY_CHAT_MEMBER))
    app.add_handler(ChatMemberHandler(on_member_update, ChatMemberHandler.CHAT_MEMBER))
    app.add_handler(ChatJoinRequestHandler(on_join_request, chat_id=GROUP_ID))
    app.add_handler(CommandHandler("start", start_private, filters.ChatType.PRIVATE & filters.UpdateType.MESSAGE))
    app.add_handler(CommandHandler("arnaque", cmd_arnaque))
    app.add_handler(CommandHandler("cloner", cmd_cloner, filters.ChatType.PRIVATE & filters.UpdateType.MESSAGE))
    app.add_handler(CommandHandler("stopclone", cmd_stopclone, filters.ChatType.PRIVATE & filters.UpdateType.MESSAGE))
    app.add_handler(CallbackQueryHandler(on_clone_cb, pattern=r"^clone:"))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND & filters.ChatType.PRIVATE & filters.UpdateType.MESSAGE, on_private_text))
    app.add_handler(CommandHandler("deban", cmd_deban))
    app.add_handler(CommandHandler(["aide", "help", "admin"], cmd_aide))
    app.add_handler(CommandHandler("diag", cmd_diag))
    app.add_error_handler(on_error)
    for _name, _fn in (
        ("ban", cmd_ban), ("kick", cmd_kick), ("mute", cmd_mute), ("unmute", cmd_unmute),
        ("warn", cmd_warn), ("unwarn", cmd_unwarn), ("warns", cmd_warns),
        ("del", cmd_del), ("purge", cmd_purge), ("pin", cmd_pin), ("unpin", cmd_unpin),
        ("info", cmd_info), ("verifs", cmd_verifs), ("rapports", cmd_rapports),
        ("stats", cmd_stats), ("addadmin", cmd_addadmin), ("deladmin", cmd_deladmin),
        ("admins", cmd_admins), ("lock", cmd_lock), ("unlock", cmd_unlock),
    ):
        app.add_handler(CommandHandler(_name, _fn))
    app.add_handler(CallbackQueryHandler(on_help_cb, pattern=r"^help:"))
    app.add_handler(MessageHandler(filters.PHOTO & filters.ChatType.PRIVATE & filters.UpdateType.MESSAGE, on_private_photo))
    app.add_handler(CallbackQueryHandler(on_submit, pattern=r"^submit:"))
    app.add_handler(CallbackQueryHandler(on_decision, pattern=r"^(ok|ban):"))
    app.add_handler(MessageHandler(filters.Chat(GROUP_ID), on_group_message), group=1)
    app.add_handler(MessageHandler(
        filters.ChatType.GROUPS & ~filters.Chat(GROUP_ID) & ~filters.Chat(ADMIN_CHAT_ID),
        on_foreign_chat), group=2)

    app.job_queue.run_repeating(check_expired, interval=30, first=10)

    app.job_queue.run_repeating(watch_clones, interval=60, first=5)
    asyncio.set_event_loop(asyncio.new_event_loop())

    if WEBHOOK_URL:  # Web Service Render
        app.run_webhook(
            listen="0.0.0.0", port=PORT, url_path=BOT_TOKEN,
            webhook_url=f"{WEBHOOK_URL.rstrip('/')}/{BOT_TOKEN}",
            allowed_updates=Update.ALL_TYPES, drop_pending_updates=False)
    else:            # Background Worker Render / local
        app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
