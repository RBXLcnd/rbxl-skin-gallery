const express = require('express');
const cors = require('cors');
const path = require('path');
const https = require('https');
const http = require('http');
const mongoose = require('mongoose');
const { v4: uuidv4 } = require('uuid');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = process.env.PORT || 3000;
const MONGO_URI = process.env.MONGO_URI;

// bufferCommands: true (padrão) — deixa o Mongoose guardar pedidos em fila
// enquanto o MongoDB reconecta, em vez de falhar imediatamente.
// bufferTimeoutMS limita quanto tempo um pedido pode estar em fila antes de falhar.
mongoose.set('bufferTimeoutMS', 10000);

// Express 4 does NOT catch errors thrown inside async route handlers —
// an uncaught error/rejection just makes the request hang forever with
// no response, until the client eventually times out. Wrap every
// app.get/post/put/patch/delete handler so errors are forwarded to the
// error-handling middleware below instead of hanging silently.
['get', 'post', 'put', 'patch', 'delete'].forEach(method => {
  const original = app[method].bind(app);
  app[method] = (routePath, ...handlers) => {
    const wrapped = handlers.map(h => {
      if (typeof h !== 'function' || h.length === 4) return h; // leave error middleware alone
      return (req, res, next) => {
        Promise.resolve(h(req, res, next)).catch(next);
      };
    });
    return original(routePath, ...wrapped);
  };
});

// Needed so req.ip / x-forwarded-for reflect the real client IP when the
// app runs behind a reverse proxy / hosting platform load balancer.
app.set('trust proxy', true);

app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());

// Headers de segurança básicos — protegem contra XSS, clickjacking e fugas de informação
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  next();
});

app.use(express.static(path.join(__dirname, 'public')));

// Returns the best-effort real client IP (first hop in X-Forwarded-For).
function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (fwd) return fwd.split(',')[0].trim();
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

// ─── Schemas ──────────────────────────────────────────────────
const skinSchema = new mongoose.Schema({
  id:          { type: String, required: true, unique: true },
  username:    { type: String, required: true },
  gender:      { type: String, enum: ['male','female','other'], default: 'other' },
  description: { type: String, default: '.' },
  submittedBy: { type: String, default: null }, // session ID
  submittedIp: { type: String, default: null }, // IP real do cliente — usado para limitar submissões por IP
  likes:       { type: [String], default: [] },  // session IDs
  dislikes:    { type: [String], default: [] },
  createdAt:   { type: String, default: () => new Date().toISOString() },
  featured:    { type: Boolean, default: false },
  copies:      { type: Number, default: 0 },
  tags:        { type: [String], default: [] }, // tag ids
  // Cache do avatar Roblox: evita ir perguntar ao Roblox de cada vez que alguém
  // vê esta skin. Só se atualiza quando passam mais de 24h desde a última vez.
  cachedAvatarUrl: { type: String, default: '' },
  cachedAvatarAt:  { type: Date, default: null },
  // Marcada como true quando o Roblox confirma que este username não existe.
  // Skins inválidas são apagadas automaticamente à meia-noite UTC.
  robloxInvalid:   { type: Boolean, default: false }
});
const Skin = mongoose.model('Skin', skinSchema);

// ─── Tag Schema (admin-managed catalogue) ─────────────────────
const tagSchema = new mongoose.Schema({
  id:        { type: String, required: true, unique: true },
  name:      { type: String, required: true, unique: true },
  createdAt: { type: String, default: () => new Date().toISOString() }
});
const Tag = mongoose.model('Tag', tagSchema);

// ─── Discord Partner Schema (admin-managed) ───────────────────
const discordPartnerSchema = new mongoose.Schema({
  id:          { type: String, required: true, unique: true },
  name:        { type: String, required: true },
  inviteUrl:   { type: String, required: true },
  iconUrl:     { type: String, default: '' },
  description: { type: String, default: '' },
  createdAt:   { type: String, default: () => new Date().toISOString() }
});
const DiscordPartner = mongoose.model('DiscordPartner', discordPartnerSchema);

// ─── Comment Schema ────────────────────────────────────────────
const commentSchema = new mongoose.Schema({
  id:          { type: String, required: true, unique: true },
  skinId:      { type: String, required: true },
  sessionId:   { type: String, required: true },
  authorName:  { type: String, default: 'Anonymous' },
  text:        { type: String, required: true },
  createdAt:   { type: String, default: () => new Date().toISOString() }
});
const Comment = mongoose.model('Comment', commentSchema);

// ─── Activity Schema (timestamped events, used for Skin of the Day/Week/Month) ──
const activitySchema = new mongoose.Schema({
  skinId:    { type: String, required: true },
  type:      { type: String, enum: ['like','dislike','copy','favourite'], required: true },
  createdAt: { type: Date, default: Date.now }
});
activitySchema.index({ skinId: 1, type: 1, createdAt: 1 });
const Activity = mongoose.model('Activity', activitySchema);
async function logActivity(skinId, type) {
  try { await Activity.create({ skinId, type }); } catch (e) { console.error('Activity log error:', e.message); }
}

const userSchema = new mongoose.Schema({
  sessionId:    { type: String, required: true, unique: true },
  favourites:   { type: [String], default: [] },
  inviteCode:   { type: String, unique: true, sparse: true }, // this user's own invite code
  invitedBy:    { type: String, default: null }, // sessionId of whoever invited them
  unlocked:     { type: Boolean, default: false }, // has full access to Files & Videos
  invitedCount: { type: Number, default: 0 }, // how many people this user invited
}, { strict: true });
const User = mongoose.model('User', userSchema);

// ─── Invite Redemption Log (anti-abuse for Files & Videos invites) ────
// One row per successful redemption. Used to (a) block the same invite
// code from being redeemed more than once from the same IP, and (b) cap
// how many credited invites a single referrer can rack up per day.
const inviteRedemptionSchema = new mongoose.Schema({
  code:             { type: String, required: true },  // invite code that was redeemed
  ip:               { type: String, required: true },  // redeemer's IP
  sid:              { type: String, required: true },  // redeemer's session id
  inviterSessionId: { type: String, required: true },
  createdAt:        { type: Date, default: Date.now }
});
inviteRedemptionSchema.index({ code: 1, ip: 1 });
inviteRedemptionSchema.index({ inviterSessionId: 1, createdAt: 1 });
const InviteRedemption = mongoose.model('InviteRedemption', inviteRedemptionSchema);

const MAX_CREDITED_INVITES_PER_DAY = 5; // per referrer

// Discord snowflake IDs encode a creation timestamp (ms since the Discord
// epoch). Used to reject brand-new throwaway accounts on invite credit.
const DISCORD_EPOCH = 1420070400000;
function discordIdToTimestamp(discordId) {
  try {
    const id = BigInt(discordId);
    return Number(id >> 22n) + DISCORD_EPOCH;
  } catch {
    return null;
  }
}
const DISCORD_MIN_ACCOUNT_AGE_MS = 3 * 24 * 60 * 60 * 1000; // 3 days

// ─── Media Schema (videos & files) ────────────────────────────
const mediaSchema = new mongoose.Schema({
  id:          { type: String, required: true, unique: true },
  title:       { type: String, required: true },
  type:        { type: String, enum: ['video','file'], required: true },
  mimeType:    { type: String, default: '' },
  fileData:    { type: String, default: '' }, // base64 for small files
  externalUrl: { type: String, default: '' }, // for large videos hosted elsewhere
  isPreview:   { type: Boolean, default: false }, // visible to non-unlocked users
  size:        { type: Number, default: 0 },
  downloadCount: { type: Number, default: 0 }, // times downloaded/played (explicit user action only)
  createdAt:   { type: String, default: () => new Date().toISOString() }
});
const Media = mongoose.model('Media', mediaSchema);

// Logs every explicit download/play action — lets us count distinct people, not just raw hits
const downloadLogSchema = new mongoose.Schema({
  sessionId:  { type: String, required: true },
  mediaId:    { type: String, required: true },
  mediaTitle: { type: String, default: '' },
  mediaType:  { type: String, default: '' },
  at:         { type: String, default: () => new Date().toISOString() }
});
const DownloadLog = mongoose.model('DownloadLog', downloadLogSchema);

// ─── Partner Match Schemas ─────────────────────────────────────
const partnerUserSchema = new mongoose.Schema({
  id:             { type: String, required: true, unique: true },
  discordId:      { type: String, required: true, unique: true },
  discordTag:     { type: String, default: '' },   // username#1234
  displayName:    { type: String, default: '' },
  avatar:         { type: String, default: '' },   // Discord CDN URL
  robloxUsername: { type: String, default: '' },
  robloxAvatar:   { type: String, default: '' },   // cached Roblox headshot URL
  avatarChoice:   { type: String, enum: ['discord','roblox'], default: 'discord' },
  bio:            { type: String, default: '' },
  age:            { type: Number, default: null },
  gender:         { type: String, default: '' },
  platform:       { type: String, enum: ['', 'mobile', 'pc', 'both'], default: '' },
  requestCredits: { type: Number, default: 4 },
  requestsToday:  { type: Number, default: 0 },
  requestsReset:  { type: String, default: '' },
  inviteCode:     { type: String, unique: true, sparse: true },
  invitedCount:   { type: Number, default: 0 },
  createdAt:      { type: Date, default: Date.now },
  lastSeen:       { type: Date, default: Date.now },
  isPremium:      { type: Boolean, default: false },
  premiumUntil:   { type: Date, default: null },
  // Filtros de descoberta — só têm efeito para utilizadores premium
  // (ver isPremiumActive), mas ficam gravados mesmo que a subscrição
  // expire entretanto, para reaparecerem se a pessoa renovar.
  filterGender:   { type: String, default: '' },
  filterMinAge:   { type: Number, default: null },
  filterMaxAge:   { type: Number, default: null },
  filterPlatform: { type: String, enum: ['', 'mobile', 'pc', 'both'], default: '' },
  // Token de sessão aleatório — separado do id público para que saber o id
  // de um utilizador não dê acesso à sua conta. Gerado no login via Discord OAuth.
  sessionToken:   { type: String, default: '', index: true }
});
const PartnerUser = mongoose.model('PartnerUser', partnerUserSchema);

// Log of credited Discord Partner Match invites — same anti-abuse purpose
// as InviteRedemption above (IP dedup + daily cap per referrer).
const partnerInviteRedemptionSchema = new mongoose.Schema({
  refCode:          { type: String, required: true },
  ip:               { type: String, required: true },
  discordId:        { type: String, required: true },
  inviterId:        { type: String, required: true },
  createdAt:        { type: Date, default: Date.now }
});
partnerInviteRedemptionSchema.index({ refCode: 1, ip: 1 });
partnerInviteRedemptionSchema.index({ inviterId: 1, createdAt: 1 });
const PartnerInviteRedemption = mongoose.model('PartnerInviteRedemption', partnerInviteRedemptionSchema);

const partnerRequestSchema = new mongoose.Schema({
  id:        { type: String, required: true, unique: true },
  fromId:    { type: String, required: true },
  toId:      { type: String, required: true },
  status:    { type: String, enum: ['pending','accepted','rejected'], default: 'pending' },
  createdAt: { type: Date, default: Date.now }
});
partnerRequestSchema.index({ fromId: 1, toId: 1 });
const PartnerRequest = mongoose.model('PartnerRequest', partnerRequestSchema);

const partnerMessageSchema = new mongoose.Schema({
  id:        { type: String, required: true, unique: true },
  chatId:    { type: String, required: true },  // sorted "idA_idB"
  fromId:    { type: String, required: true },
  text:      { type: String, required: true },
  createdAt: { type: Date, default: Date.now }
});
partnerMessageSchema.index({ chatId: 1, createdAt: 1 });
const PartnerMessage = mongoose.model('PartnerMessage', partnerMessageSchema);

// Tracks, per user and per chat, the last time that user viewed the chat —
// used to work out how many messages they still haven't seen.
const partnerChatReadSchema = new mongoose.Schema({
  userId:     { type: String, required: true },
  chatId:     { type: String, required: true },
  lastReadAt: { type: Date, default: Date.now },
});
partnerChatReadSchema.index({ userId: 1, chatId: 1 }, { unique: true });
const PartnerChatRead = mongoose.model('PartnerChatRead', partnerChatReadSchema);

// ─── Premium Notification Queue ───────────────────────────────
// Server.js writes here; bot.js polls and sends the DMs.
const premiumNotifSchema = new mongoose.Schema({
  discordId: { type: String, required: true },
  type:      { type: String, required: true }, // 'request_received' | 'request_accepted' | 'ticket_reply' | 'new_message' | 'admin_broadcast'
  text:      { type: String, required: true },
  sent:      { type: Boolean, default: false }, // true once bot.js has attempted this notif (doesn't mean it succeeded — see 'delivered')
  broadcastId: { type: String, default: null }, // groups all notifs from one admin broadcast, for progress tracking
  delivered: { type: Boolean, default: null },  // set by bot.js after attempting: true = DM sent, false = failed (e.g. no shared server, DMs closed), null = not attempted yet
  createdAt: { type: Date, default: Date.now }
});
const PremiumNotif = mongoose.model('PremiumNotif', premiumNotifSchema);

// ─── Gated Link (link bloqueado por Linkvertise) ───────────────
// Cada link tem um número de passos configurável pelo admin; cada passo
// aponta para um Linkvertise já criado na conta do admin (cujo destino
// deve apontar de volta para /api/gate/:code/confirm/:stepIndex neste site).
const gatedLinkSchema = new mongoose.Schema({
  code:      { type: String, required: true, unique: true }, // usado no URL público /l/:code
  label:     { type: String, default: '' },                  // nota interna do admin
  targetUrl: { type: String, required: true },                // o link valioso, só revelado no fim
  steps: [{
    linkvertiseUrl: { type: String, required: true }
  }],
  clicks:    { type: Number, default: 0 }, // quantas vezes o link final foi revelado
  name:      { type: String, default: '' },    // nome público do link (mostrado no painel do bot)
  hasImage:  { type: Boolean, default: false },
  imageVersion: { type: Number, default: 0 },  // muda sempre que a foto muda (cache-bust)
  createdAt: { type: Date, default: Date.now }
});
const GatedLink = mongoose.model('GatedLink', gatedLinkSchema);

// Foto de cada link bloqueado (guardada à parte para não pesar nas listas)
const gatedImageSchema = new mongoose.Schema({
  code:        { type: String, required: true, unique: true },
  data:        { type: Buffer, required: true },
  contentType: { type: String, required: true }
});
const GatedImage = mongoose.model('GatedImage', gatedImageSchema);

// Progresso de cada visitante (por sessão) num gated link
const gatedProgressSchema = new mongoose.Schema({
  code:          { type: String, required: true },
  sessionId:     { type: String, required: true },
  completedSteps:{ type: Number, default: 0 },
  pendingStep:   { type: Number, default: null },
  pendingAt:     { type: Date, default: null },
  pendingIp:     { type: String, default: null }, // IP of whoever clicked "Continue" — used as a safety net if the cookie gets lost on the round trip to Linkvertise
  discordId:     { type: String, default: null }, // Discord account (GateAccount) this progress is linked to, so it shows up on the profile page
  revealedAt:    { type: Date, default: null },
  updatedAt:     { type: Date, default: Date.now }
});
gatedProgressSchema.index({ code: 1, sessionId: 1 }, { unique: true });
gatedProgressSchema.index({ code: 1, pendingStep: 1, pendingIp: 1 });
gatedProgressSchema.index({ discordId: 1, updatedAt: -1 });
const GatedProgress = mongoose.model('GatedProgress', gatedProgressSchema);

// Likes dos links bloqueados (1 por conta Discord por link). Só quem completou
// o link (revealedAt) pode dar like — ver /api/bot/gated-links/:code/like
const gatedVoteSchema = new mongoose.Schema({
  code:      { type: String, required: true },
  discordId: { type: String, required: true },
  createdAt: { type: Date, default: Date.now }
});
gatedVoteSchema.index({ code: 1, discordId: 1 }, { unique: true });
const GatedVote = mongoose.model('GatedVote', gatedVoteSchema);

// ─── Gate Pass (pago em Robux) ─────────────────────────────────
// Quem paga ganha "slots": cada slot desbloqueia 1 link SEM ver ads (a pessoa
// escolhe qual). O escalão mais alto dá acesso a TODOS os links. Os passes são
// atribuídos por um admin (comando /grant-pass do bot) depois do pagamento.
// gamePassId = ID do gamepass na Roblox (compra-se uma vez por conta Roblox).
const GATE_PASS_TIERS = [
  { robux: 275,  slots: 1,  gamePassId: 2070248250 },
  { robux: 500,  slots: 2,  gamePassId: 2071416798 },
  { robux: 1000, slots: 5,  gamePassId: 2067320508 },
  { robux: 2500, slots: 15, gamePassId: 2071990455 },
  { robux: 5000, unlimited: true, gamePassId: 2071862492 }
];
const gatePassSchema = new mongoose.Schema({
  discordId: { type: String, required: true, unique: true },
  slots:     { type: Number, default: 0 },        // total de links sem ads comprados
  unlimited: { type: Boolean, default: false },   // true = todos os links
  usedCodes: [String],                            // links onde já gastou um slot
  grants: [{
    robux: Number, slots: Number, unlimited: Boolean, by: String,
    at: { type: Date, default: Date.now }
  }]
});
const GatePass = mongoose.model('GatePass', gatePassSchema);

function gatePassView(p) {
  const used = p ? p.usedCodes.length : 0;
  const unlimited = !!(p && p.unlimited);
  const slots = p ? p.slots : 0;
  return {
    unlimited,
    slots,
    used,
    remaining: unlimited ? null : Math.max(0, slots - used),
    usedCodes: p ? p.usedCodes : []
  };
}

// ── Ligação Discord ↔ Roblox (para validar a compra dos gamepasses) ──
// A pessoa prova que é dona da conta Roblox pondo um código na descrição do perfil.
const robloxLinkSchema = new mongoose.Schema({
  discordId:     { type: String, required: true, unique: true },
  robloxId:      { type: Number, required: true, unique: true }, // 1 conta Roblox = 1 Discord
  robloxName:    { type: String, default: '' },
  claimedPasses: [Number],                                       // gamepasses já creditados
  linkedAt:      { type: Date, default: Date.now }
});
const RobloxLink = mongoose.model('RobloxLink', robloxLinkSchema);

const robloxPendingSchema = new mongoose.Schema({
  discordId:  { type: String, required: true, unique: true },
  robloxId:   { type: Number, required: true },
  robloxName: { type: String, default: '' },
  code:       { type: String, required: true },
  expiresAt:  { type: Date, required: true, index: { expireAfterSeconds: 0 } }
});
const RobloxPending = mongoose.model('RobloxPending', robloxPendingSchema);

async function robloxFetch(url, opts = {}) {
  if (typeof fetch !== 'function') throw new Error('Node 18+ é necessário para falar com a Roblox');
  return fetch(url, { ...opts, signal: AbortSignal.timeout(8000) });
}

// true / false / 'private' (inventário escondido) / 'error'
async function robloxOwnsGamePass(robloxId, gamePassId) {
  try {
    const r = await robloxFetch(`https://inventory.roblox.com/v1/users/${robloxId}/items/GamePass/${gamePassId}`);
    if (r.status === 403) return 'private';
    if (!r.ok) return 'error';
    const j = await r.json();
    return Array.isArray(j.data) && j.data.length > 0;
  } catch (e) {
    return 'error';
  }
}

// Dá os slots (ou o acesso a tudo) de um escalão a um discord
async function creditGateTier(discordId, tier, by) {
  const update = {
    $setOnInsert: { discordId },
    $push: { grants: { robux: tier.robux, slots: tier.slots || 0, unlimited: !!tier.unlimited, by: String(by || ''), at: new Date() } }
  };
  if (tier.unlimited) update.$set = { unlimited: true };
  else update.$inc = { slots: tier.slots };
  return GatePass.findOneAndUpdate({ discordId }, update, { upsert: true, new: true });
}

// Vê que gamepasses a conta Roblox ligada tem e credita os que ainda não foram creditados.
// Cada gamepass só conta uma vez por conta Roblox.
async function syncRobloxPasses(discordId) {
  const link = await RobloxLink.findOne({ discordId });
  if (!link) return { linked: false, credited: [], private: false, error: false };
  const credited = [];
  let isPrivate = false, hadError = false;
  for (const t of GATE_PASS_TIERS) {
    if (!t.gamePassId || link.claimedPasses.includes(t.gamePassId)) continue;
    const owns = await robloxOwnsGamePass(link.robloxId, t.gamePassId);
    if (owns === 'private') { isPrivate = true; break; }
    if (owns === 'error') { hadError = true; continue; }
    if (owns === true) {
      // reclama de forma atómica: se dois pedidos correrem juntos, só um credita
      const won = await RobloxLink.findOneAndUpdate(
        { _id: link._id, claimedPasses: { $ne: t.gamePassId } },
        { $addToSet: { claimedPasses: t.gamePassId } }
      );
      if (won) { await creditGateTier(discordId, t, 'roblox'); credited.push(t.robux); }
    }
  }
  return { linked: true, robloxName: link.robloxName, credited, private: isPrivate, error: hadError };
}

// Este discord tem acesso sem ads a este link? (passe ilimitado, ou slot já gasto nele)
async function gatePassCovers(discordId, code) {
  if (!discordId) return false;
  const p = await GatePass.findOne({ discordId }).lean();
  return !!(p && (p.unlimited || (p.usedCodes || []).includes(code)));
}

// ─── Gate Account (Discord login just for the link-progress profile page) ──
// Kept separate from PartnerUser on purpose: no profile fields to fill in
// here, it's just "log in with Discord" to see your link progress,
// regardless of which browser/device you're on.
const gateAccountSchema = new mongoose.Schema({
  discordId:    { type: String, required: true, unique: true },
  discordTag:   { type: String, default: '' },
  avatar:       { type: String, default: '' },
  sessionToken: { type: String, unique: true, sparse: true },
  createdAt:    { type: Date, default: Date.now },
  lastSeen:     { type: Date, default: Date.now }
});
const GateAccount = mongoose.model('GateAccount', gateAccountSchema);
const GATE_TOKEN_COOKIE = 'gate_token';

// ─── Linkvertise Gen (histórico do gerador rápido em /linkvertise) ──
// Cada link gerado no /linkvertise fica associado à conta Discord (GateAccount)
// de quem o gerou, para o admin poder ver quem gerou o quê e quantos.
const linkvertiseGenSchema = new mongoose.Schema({
  discordId:    { type: String, required: true },
  discordTag:   { type: String, default: '' },
  originalUrl:  { type: String, required: true },
  generatedUrl: { type: String, required: true },
  createdAt:    { type: Date, default: Date.now }
});
linkvertiseGenSchema.index({ discordId: 1, createdAt: -1 });
const LinkvertiseGen = mongoose.model('LinkvertiseGen', linkvertiseGenSchema);
const LINKVERTISE_ID = 3040044; // ID Linkvertise fixo do dono do site

// Reads the login cookie, returns the account (or null). Doesn't end the
// response — the caller decides what to do if it comes back null.
async function getGateAccount(req) {
  const token = req.cookies && req.cookies[GATE_TOKEN_COOKIE];
  if (!token) return null;
  const account = await GateAccount.findOne({ sessionToken: token });
  return account;
}

// Same as above but requires a session — replies 401 and returns null if there isn't one.
async function requireGateAccount(req, res) {
  const account = await getGateAccount(req);
  if (!account) { res.status(401).json({ error: 'Session not found. Log in with Discord.' }); return null; }
  account.lastSeen = new Date();
  await account.save();
  return account;
}

// ─── Session middleware ────────────────────────────────────────
// Gives every browser a unique session ID via cookie
const SESSION_COOKIE = 'rbxl_sid';

function getSession(req, res) {
  // The httpOnly cookie is the source of truth once it exists — it can't be
  // cleared via localStorage.clear() and survives across tabs/reloads, so it
  // closes the "wipe localStorage to look like a new person" loophole.
  const cookieSid = req.cookies && req.cookies[SESSION_COOKIE];
  if (cookieSid) return cookieSid;

  // No cookie yet: fall back to the legacy client-supplied header so
  // existing users (who already had localStorage state) keep their
  // unlocked/invite status, then immediately pin it to a cookie.
  let sid = req.headers['x-session-id'];
  if (!sid || sid === 'undefined' || sid === 'null') {
    sid = uuidv4();
  }
  if (res && typeof res.cookie === 'function') {
    res.cookie(SESSION_COOKIE, sid, {
      httpOnly: true,
      secure: true,
      sameSite: 'lax',
      maxAge: 10 * 365 * 24 * 60 * 60 * 1000 // 10 years
    });
  }
  return sid;
}

// ─── Seed ─────────────────────────────────────────────────────
function generateId() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
}

const SEED = [
  { username: "MapMapwappy",          gender: "female", description: "Best avatar for any scenario", createdAt: "2026-05-02T21:43:12.106Z" },
  { username: "Danidearcher",         gender: "male",   description: "Man in suit",                  createdAt: "2026-05-03T07:18:58.811Z" },
  { username: "dimpIezxblvckcat",    gender: "female", description: "Super hot",                    createdAt: "2026-05-03T08:03:01.223Z" },
  { username: "ibig102",              gender: "female", description: ".",                            createdAt: "2026-05-03T11:27:01.173Z" },
  { username: "PutThePhonesDown",    gender: "female", description: ".",                            createdAt: "2026-05-03T11:32:28.794Z" },
  { username: "WithergjkAB",         gender: "female", description: ".",                            createdAt: "2026-05-03T11:34:20.694Z" },
  { username: "insenity32",           gender: "male",   description: ".",                            createdAt: "2026-05-03T11:36:06.791Z" },
  { username: "Kenshin80820",         gender: "female", description: ".",                            createdAt: "2026-05-03T11:37:35.620Z" },
  { username: "Blooswraith",         gender: "other",  description: "Furry Male",                   createdAt: "2026-05-03T11:38:16.791Z" },
  { username: "North_cats5",         gender: "female", description: "Idk what to say",              createdAt: "2026-05-03T17:51:38.897Z" },
  { username: "Astro45523",          gender: "female", description: "Idk",                          createdAt: "2026-05-07T00:47:27.065Z" },
  { username: "lovevrid",             gender: "female", description: "." },
  { username: "pretzelzwitdip",       gender: "female", description: "." },
  { username: "derGamerboy0815",     gender: "female", description: "." },
  { username: "FranzDB1",            gender: "female", description: "." },
  { username: "Ben_Ten1268",          gender: "female", description: "." },
  { username: "Bibii_EmoGirl",       gender: "female", description: "." },
  { username: "Larigamer50007",      gender: "female", description: "." },
  { username: "IlikeCats1a",          gender: "female", description: "." },
  { username: "ertherthhvcvc",        gender: "female", description: "." },
  { username: "TrickyTheGOD_mad",    gender: "female", description: "." },
  { username: "qwa6",                 gender: "female", description: "." },
  { username: "Daresky_19",           gender: "female", description: "." },
  { username: "wellumaga",            gender: "female", description: "." },
  { username: "YukiKitty06",          gender: "female", description: "." },
  { username: "buttsec",              gender: "female", description: "." },
  { username: "kittyd0llsized",       gender: "female", description: "." },
  { username: "MrMertCHYELLOW",     gender: "male",   description: "." },
  { username: "limonhusik",           gender: "male",   description: "." },
  { username: "micnald",              gender: "male",   description: "." },
  { username: "FriendlySpiderman761", gender: "male",  description: "." },
];

async function fixIndexes() {
  try {
    // Drop old ip_1 index if it exists (leftover from previous version)
    await mongoose.connection.collection('users').dropIndex('ip_1');
    console.log('Dropped old ip_1 index');
  } catch (e) {
    // Index doesn't exist, that's fine
  }
}

async function seedIfEmpty() {
  const count = await Skin.countDocuments();
  if (count === 0) {
    const docs = SEED.map(s => ({ ...s, id: generateId(), likes: [], dislikes: [] }));
    await Skin.insertMany(docs);
    console.log(`Seeded ${docs.length} skins.`);
  } else {
    const existing = await Skin.find({}, 'username').lean();
    const existingNames = new Set(existing.map(s => s.username.toLowerCase()));
    const missing = SEED.filter(s => !existingNames.has(s.username.toLowerCase()));
    if (missing.length > 0) {
      const docs = missing.map(s => ({ ...s, id: generateId(), likes: [], dislikes: [] }));
      await Skin.insertMany(docs);
      console.log(`Added ${docs.length} missing skins.`);
    }
  }
}

// ─── Roblox helpers ───────────────────────────────────────────
// Timeout curto: sem isto, se a Roblox ficar lenta/limitar taxa de
// requisições, o pedido fica pendurado indefinidamente e a foto da
// skin nunca chega a carregar nem a mostrar erro (fica com o ícone
// de imagem quebrada em vez de esconder/mostrar um placeholder).
function fetchJSON(url, method = 'GET', body = null, timeoutMs = 6000) {
  return new Promise((resolve) => {
    const lib = url.startsWith('https') ? https : http;
    const bodyStr = body ? JSON.stringify(body) : null;
    const options = { method, headers: { 'User-Agent': 'Mozilla/5.0', 'Content-Type': 'application/json', ...(bodyStr ? { 'Content-Length': Buffer.byteLength(bodyStr) } : {}) } };
    let settled = false;
    const done = (val) => { if (!settled) { settled = true; resolve(val); } };
    const req = lib.request(url, options, (res) => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => { try { done(JSON.parse(data)); } catch { done(null); } });
    });
    req.setTimeout(timeoutMs, () => { req.destroy(); done(null); });
    req.on('error', () => done(null));
    if (bodyStr) req.write(bodyStr);
    req.end();
  });
}

async function getRobloxUserId(username) {
  const data = await fetchJSON('https://users.roblox.com/v1/usernames/users', 'POST', { usernames: [username], excludeBannedUsers: false });
  return data?.data?.[0]?.id || null;
}

async function getRobloxAvatarUrl(userId) {
  const data = await fetchJSON(`https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=${userId}&size=420x420&format=Png&isCircular=false`);
  return data?.data?.[0]?.imageUrl || null;
}

// ─── Avatar cache/redirect ─────────────────────────────────────
// Em vez de ir sempre perguntar ao Roblox e reenviar a imagem através do
// Render (o que consome bandwidth e é lento), guardamos o link direto da
// imagem do Roblox durante 24h e mandamos o browser buscá-la lá diretamente.
const AVATAR_CACHE_MS = 24 * 60 * 60 * 1000; // 24 horas

function escapeRegexUsername(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

app.get('/api/avatar/:username', async (req, res) => {
  try {
    const username = req.params.username;
    const skin = await Skin.findOne({ username: new RegExp(`^${escapeRegexUsername(username)}$`, 'i') });

    const cacheEhFresca = skin?.cachedAvatarUrl && skin.cachedAvatarAt &&
      (Date.now() - new Date(skin.cachedAvatarAt).getTime() < AVATAR_CACHE_MS);

    if (cacheEhFresca) {
      return res.redirect(302, skin.cachedAvatarUrl);
    }

    const userId = await getRobloxUserId(username);

    if (!userId) {
      // O Roblox confirmou que este username não existe (resposta válida, lista vazia).
      // Marcamos a skin como inválida para ser apagada à meia-noite.
      // Nota: só marcamos se tivermos uma resposta definitiva do Roblox (userId === null
      // mas sem exceção) — se houve um erro de rede, getRobloxUserId lança uma exceção
      // que cai no catch abaixo, e não marcamos nada para não apagar skins legítimas
      // por causa de uma falha temporária de rede.
      if (skin && !skin.cachedAvatarUrl) {
        await Skin.updateOne({ _id: skin._id }, { robloxInvalid: true });
      }
      if (skin?.cachedAvatarUrl) return res.redirect(302, skin.cachedAvatarUrl);
      return res.status(404).send('Avatar not found');
    }

    const avatarUrl = await getRobloxAvatarUrl(userId);

    if (!avatarUrl) {
      // O avatar existe mas não conseguimos obter a imagem — pode ser falha temporária.
      // Não marcamos como inválido; tentamos de novo na próxima visita.
      if (skin?.cachedAvatarUrl) return res.redirect(302, skin.cachedAvatarUrl);
      return res.status(404).send('Avatar not found');
    }

    if (skin) {
      skin.cachedAvatarUrl = avatarUrl;
      skin.cachedAvatarAt = new Date();
      skin.robloxInvalid = false; // conta existe — garantir que não está marcada
      await skin.save();
    }

    res.redirect(302, avatarUrl);
  } catch (e) {
    console.error('Avatar resolve error:', e.message);
    res.status(500).send('Error');
  }
});

// ─── Helpers ──────────────────────────────────────────────────
function normalizeGender(raw) {
  const g = (raw || '').toLowerCase().trim();
  if (g.includes('female') || g === 'f' || g.includes('girl') || g.includes('woman')) return 'female';
  if (g === 'male' || g === 'm' || g.includes('boy') || g === 'man') return 'male';
  return 'other';
}

function publicSkin(skin, sid, favourites = []) {
  const likes = skin.likes || [];
  const dislikes = skin.dislikes || [];
  return {
    id: skin.id,
    username: skin.username,
    gender: skin.gender,
    description: skin.description,
    avatarUrl: `/api/avatar/${encodeURIComponent(skin.username)}`,
    createdAt: skin.createdAt,
    likes: likes.length,
    dislikes: dislikes.length,
    score: likes.length - dislikes.length,
    voted: skin.submittedBy === sid ? 'own' : likes.includes(sid) ? 'like' : dislikes.includes(sid) ? 'dislike' : null,
    favourited: favourites.includes(skin.id),
    featured: skin.featured || false,
    copies: skin.copies || 0,
    tags: skin.tags || []
  };
}

async function getUserFavourites(sid) {
  const user = await User.findOne({ sessionId: sid }).lean();
  return user?.favourites || [];
}

// ─── API: new session ─────────────────────────────────────────
// Frontend calls this on first load to get a session ID
app.post('/api/session', (req, res) => {
  const sid = uuidv4();
  res.json({ sessionId: sid });
});

// ─── API: Stats ───────────────────────────────────────────────
app.get('/api/skins/stats', async (req, res) => {
  const [total, female, male, other] = await Promise.all([
    Skin.countDocuments(),
    Skin.countDocuments({ gender: 'female' }),
    Skin.countDocuments({ gender: 'male' }),
    Skin.countDocuments({ gender: 'other' }),
  ]);
  res.json({ total, female, male, other });
});

// ─── API: My submitted skins ──────────────────────────────────
app.get('/api/skins/mine', async (req, res) => {
  const sid = getSession(req, res);
  const [skins, favs] = await Promise.all([
    Skin.find({ submittedBy: sid }).lean(),
    getUserFavourites(sid)
  ]);
  res.json(skins.map(s => publicSkin(s, sid, favs)));
});

// ─── API: Top 10 ─────────────────────────────────────────────
app.get('/api/skins/top', async (req, res) => {
  const sid = getSession(req, res);
  const gender = req.query.gender || 'any';
  const filter = gender !== 'any' ? { gender } : {};
  const [skins, favs] = await Promise.all([Skin.find(filter).lean(), getUserFavourites(sid)]);
  skins.sort((a, b) => (b.likes.length - b.dislikes.length) - (a.likes.length - a.dislikes.length));
  res.json(skins.slice(0, 10).map(s => publicSkin(s, sid, favs)));
});

// ─── API: Skin of the Day / Week / Month ──────────────────────
async function computeHighlight(sinceDate, sid, favs) {
  const events = await Activity.aggregate([
    { $match: { createdAt: { $gte: sinceDate } } },
    { $group: {
        _id: '$skinId',
        likes: { $sum: { $cond: [{ $eq: ['$type', 'like'] }, 1, 0] } },
        dislikes: { $sum: { $cond: [{ $eq: ['$type', 'dislike'] }, 1, 0] } },
        copies: { $sum: { $cond: [{ $eq: ['$type', 'copy'] }, 1, 0] } },
        favourites: { $sum: { $cond: [{ $eq: ['$type', 'favourite'] }, 1, 0] } }
    } },
  ]);
  if (!events.length) return null;
  events.forEach(e => {
    // Average of: (likes - dislikes), copies, favourites — dislikes count as -1
    e.score = (e.likes - e.dislikes + e.copies + e.favourites) / 3;
  });
  events.sort((a, b) => b.score - a.score);
  const top = events[0];
  if (top.score <= 0) return null;
  const skin = await Skin.findOne({ id: top._id }).lean();
  if (!skin) return null;
  return Object.assign(publicSkin(skin, sid, favs), { highlightScore: Math.round(top.score * 100) / 100 });
}

app.get('/api/skins/highlights', async (req, res) => {
  const sid = getSession(req, res);
  const favs = await getUserFavourites(sid);
  const now = Date.now();
  const dayAgo = new Date(now - 24 * 3600 * 1000);
  const weekAgo = new Date(now - 7 * 24 * 3600 * 1000);
  const monthAgo = new Date(now - 30 * 24 * 3600 * 1000);
  const [day, week, month] = await Promise.all([
    computeHighlight(dayAgo, sid, favs),
    computeHighlight(weekAgo, sid, favs),
    computeHighlight(monthAgo, sid, favs)
  ]);
  res.json({ day, week, month });
});

// ─── API: Favourites ─────────────────────────────────────────
app.get('/api/skins/favourites', async (req, res) => {
  const sid = getSession(req, res);
  const favs = await getUserFavourites(sid);
  if (!favs.length) return res.json([]);
  const skins = await Skin.find({ id: { $in: favs } }).lean();
  res.json(skins.map(s => publicSkin(s, sid, favs)));
});

// ─── API: Search ─────────────────────────────────────────────
function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
app.get('/api/skins/search', async (req, res) => {
  const sid = getSession(req, res);
  const q = (req.query.q || '').trim();
  if (!q) return res.json([]);
  try {
    const skins = await Skin.find({ username: { $regex: escapeRegex(q), $options: 'i' } }).lean();
    const favs = await getUserFavourites(sid);
    res.json(skins.map(s => publicSkin(s, sid, favs)));
  } catch (err) {
    console.error('Search error:', err);
    res.status(500).json({ error: 'Search failed' });
  }
});

// ─── API: Browse ─────────────────────────────────────────────
app.get('/api/skins', async (req, res) => {
  const sid    = getSession(req, res);
  const gender = req.query.gender || 'any';
  const sort   = req.query.sort   || 'newest';
  const tag    = req.query.tag    || 'any';
  const skip   = Math.max(0, parseInt(req.query.skip) || 0);
  const BATCH  = 3; // return 3 skins per request

  const filter = {};
  if (gender !== 'any') filter.gender = gender;
  if (tag    !== 'any') filter.tags   = tag;

  const total = await Skin.countDocuments(filter);

  let skins;
  if (sort === 'random') {
    skins = await Skin.aggregate([{ $match: filter }, { $sample: { size: BATCH } }]);
  } else if (sort === 'top') {
    skins = await Skin.aggregate([
      { $match: filter },
      { $addFields: { score: { $subtract: [{ $size: '$likes' }, { $size: '$dislikes' }] } } },
      { $sort: { featured: -1, score: -1 } },
      { $skip: skip }, { $limit: BATCH }
    ]);
  } else {
    const dbSort = sort === 'oldest' ? { featured: -1, createdAt: 1 } : { featured: -1, createdAt: -1 };
    skins = await Skin.find(filter).sort(dbSort).skip(skip).limit(BATCH).lean();
  }

  const favs = await getUserFavourites(sid);
  res.json({
    skins: skins.map(s => publicSkin(s, sid, favs)),
    total,
    skip,
    hasMore: skip + BATCH < total
  });
});

// ─── API: Submit ─────────────────────────────────────────────
const MAX_SKINS_PER_IP_PER_DAY = 5;   // máximo por IP por dia
const MAX_SKINS_GLOBAL_PER_DAY = 100; // máximo total do site por dia

app.post('/api/skins', async (req, res) => {
  const { username, gender: genderRaw, description, tags } = req.body;
  if (!username?.trim()) return res.status(400).json({ error: 'Username is required' });
  if (!description?.trim()) return res.status(400).json({ error: 'Description is required' });

  const ip = getClientIp(req);
  const inicioDoDia = new Date();
  inicioDoDia.setUTCHours(0, 0, 0, 0);
  const isoInicio = inicioDoDia.toISOString();

  // Verificar limite global diário primeiro — se já atingiu, bloqueia tudo
  const totalHoje = await Skin.countDocuments({ createdAt: { $gte: isoInicio } });
  if (totalHoje >= MAX_SKINS_GLOBAL_PER_DAY) {
    return res.status(429).json({ error: 'The daily skin limit has been reached. Try again tomorrow.' });
  }

  // Verificar limite por IP
  const submissoesHoje = await Skin.countDocuments({ submittedIp: ip, createdAt: { $gte: isoInicio } });
  if (submissoesHoje >= MAX_SKINS_PER_IP_PER_DAY) {
    return res.status(429).json({ error: `You can only submit ${MAX_SKINS_PER_IP_PER_DAY} skins per day.` });
  }

  const exists = await Skin.findOne({ username: { $regex: new RegExp(`^${username.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'i') } });
  if (exists) return res.status(409).json({ error: 'A skin with this username already exists' });
  let skinTags = [];
  if (tags !== undefined) {
    if (!Array.isArray(tags)) return res.status(400).json({ error: 'Tags must be an array' });
    const validTags = await Tag.find({ id: { $in: tags } }, 'id').lean();
    skinTags = validTags.map(t => t.id);
  }
  const sid = getSession(req, res);
  const skin = new Skin({ id: generateId(), username: username.trim(), gender: normalizeGender(genderRaw), description: description.trim().slice(0, 500), submittedBy: sid, submittedIp: ip, likes: [], dislikes: [], tags: skinTags });
  await skin.save();
  res.status(201).json(publicSkin(skin.toObject(), sid));

  // Pré-aquece o cache do avatar em segundo plano (não bloqueia a resposta),
  // para que quando alguém abrir a galeria a foto já esteja pronta em vez
  // de depender de uma chamada lenta/instável à Roblox na hora.
  (async () => {
    try {
      const userId = await getRobloxUserId(skin.username);
      const avatarUrl = userId ? await getRobloxAvatarUrl(userId) : null;
      if (avatarUrl) {
        skin.cachedAvatarUrl = avatarUrl;
        skin.cachedAvatarAt = new Date();
        await skin.save();
      }
    } catch (e) { console.error('Avatar pre-cache error:', e.message); }
  })();
});

// ─── API: Vote ────────────────────────────────────────────────
app.post('/api/skins/:id/vote', async (req, res) => {
  const { type } = req.body;
  if (!['like', 'dislike'].includes(type)) return res.status(400).json({ error: 'Invalid type' });
  const sid = getSession(req, res);

  // Check ownership first
  const check = await Skin.findOne({ id: req.params.id }, 'submittedBy').lean();
  if (!check) return res.status(404).json({ error: 'Skin not found' });
  if (check.submittedBy === sid) return res.status(403).json({ error: "You can't vote on your own skin" });

  const alreadyLiked = await Skin.findOne({ id: req.params.id, likes: sid }).lean();
  const alreadyDisliked = await Skin.findOne({ id: req.params.id, dislikes: sid }).lean();

  let update;
  let logType = null;
  if (type === 'like') {
    if (alreadyLiked) {
      update = { $pull: { likes: sid } };
    } else {
      update = { $addToSet: { likes: sid }, $pull: { dislikes: sid } };
      logType = 'like';
    }
  } else {
    if (alreadyDisliked) {
      update = { $pull: { dislikes: sid } };
    } else {
      update = { $addToSet: { dislikes: sid }, $pull: { likes: sid } };
      logType = 'dislike';
    }
  }

  const skin = await Skin.findOneAndUpdate(
    { id: req.params.id },
    update,
    { new: true }
  );
  if (!skin) return res.status(404).json({ error: 'Skin not found' });
  if (logType) await logActivity(req.params.id, logType);
  const favs = await getUserFavourites(sid);
  res.json(publicSkin(skin.toObject(), sid, favs));
});

// ─── API: Toggle favourite ────────────────────────────────────
app.post('/api/skins/:id/favourite', async (req, res) => {
  try {
    const sid = getSession(req, res);
    const skinId = req.params.id;

    // Check if skin exists
    const skinExists = await Skin.findOne({ id: skinId }, '_id').lean();
    if (!skinExists) return res.status(404).json({ error: 'Skin not found' });

    // Check if already favourited
    const userDoc = await User.findOne({ sessionId: sid }, 'favourites').lean();
    const alreadyFaved = userDoc && userDoc.favourites && userDoc.favourites.includes(skinId);

    if (alreadyFaved) {
      await User.updateOne(
        { sessionId: sid },
        { $pull: { favourites: skinId } }
      );
      return res.json({ favourited: false });
    } else {
      await User.updateOne(
        { sessionId: sid },
        { $addToSet: { favourites: skinId } },
        { upsert: true }
      );
      await logActivity(skinId, 'favourite');
      return res.json({ favourited: true });
    }
  } catch (err) {
    console.error('Favourite error:', err.message);
    return res.status(500).json({ error: 'Failed to update favourite' });
  }
});

// ─── API: Delete ─────────────────────────────────────────────
app.delete('/api/skins/:id', async (req, res) => {
  const sid = getSession(req, res);
  const result = await Skin.deleteOne({ id: req.params.id, submittedBy: sid });
  if (result.deletedCount === 0) return res.status(404).json({ error: 'Skin not found or not yours' });
  res.json({ success: true });
});

// ─── Track copy ──────────────────────────────────────────────
app.post('/api/skins/:id/copy', async (req, res) => {
  await Skin.updateOne({ id: req.params.id }, { $inc: { copies: 1 } });
  await logActivity(req.params.id, 'copy');
  res.json({ success: true });
});

// ─── Share link ───────────────────────────────────────────────
// GET /skin/:username → redirect to homepage with ?skin=username
// handled client-side; server just serves index.html for all routes

// ─── Edit description ─────────────────────────────────────────
app.patch('/api/skins/:id', async (req, res) => {
  const sid = getSession(req, res);
  const { description } = req.body;
  if (!description?.trim()) return res.status(400).json({ error: 'Description required' });
  const skin = await Skin.findOne({ id: req.params.id, submittedBy: sid });
  if (!skin) return res.status(404).json({ error: 'Skin not found or not yours' });
  skin.description = description.trim().slice(0, 500);
  await skin.save();
  res.json({ success: true, description: skin.description });
});

// ─── API: Comments ─────────────────────────────────────────────
function publicComment(c, sid) {
  return {
    id: c.id,
    skinId: c.skinId,
    text: c.text,
    authorName: c.authorName,
    createdAt: c.createdAt,
    own: c.sessionId === sid
  };
}

app.get('/api/skins/:id/comments', async (req, res) => {
  const sid = getSession(req, res);
  const comments = await Comment.find({ skinId: req.params.id }).sort({ createdAt: 1 }).lean();
  res.json(comments.map(c => publicComment(c, sid)));
});

app.post('/api/skins/:id/comments', async (req, res) => {
  const sid = getSession(req, res);
  const { text } = req.body;
  if (!text?.trim()) return res.status(400).json({ error: 'Comment cannot be empty' });
  const skin = await Skin.findOne({ id: req.params.id }, 'id').lean();
  if (!skin) return res.status(404).json({ error: 'Skin not found' });
  const comment = new Comment({
    id: generateId(),
    skinId: req.params.id,
    sessionId: sid,
    authorName: 'Visitor #' + sid.slice(0, 4).toUpperCase(),
    text: text.trim().slice(0, 500)
  });
  await comment.save();
  res.status(201).json(publicComment(comment.toObject(), sid));
});

app.delete('/api/skins/:skinId/comments/:id', async (req, res) => {
  const sid = getSession(req, res);
  const result = await Comment.deleteOne({ id: req.params.id, skinId: req.params.skinId, sessionId: sid });
  if (result.deletedCount === 0) return res.status(404).json({ error: 'Comment not found or not yours' });
  res.json({ success: true });
});

// ─── Admin: Delete any comment ─────────────────────────────────
app.delete('/api/admin/comments/:id', adminAuth, async (req, res) => {
  const result = await Comment.deleteOne({ id: req.params.id });
  if (result.deletedCount === 0) return res.status(404).json({ error: 'Comment not found' });
  res.json({ success: true });
});

// ─── Photo Schema ────────────────────────────────────────────
const photoSchema = new mongoose.Schema({
  id:         { type: String, required: true, unique: true },
  skinId:     { type: String, required: true },
  sessionId:  { type: String, required: true },
  imageData:  { type: String, required: true }, // base64
  mimeType:   { type: String, default: 'image/jpeg' },
  approved:   { type: Boolean, default: false },
  pending:    { type: Boolean, default: true },
  createdAt:  { type: String, default: () => new Date().toISOString() }
});
const Photo = mongoose.model('Photo', photoSchema);

// ─── Ticket Schema ───────────────────────────────────────────
const ticketMessageSchema = new mongoose.Schema({
  from:      { type: String, enum: ['user','admin'], required: true },
  text:      { type: String, required: true },
  createdAt: { type: String, default: () => new Date().toISOString() }
}, { _id: false });

const ticketSchema = new mongoose.Schema({
  id:         { type: String, required: true, unique: true },
  sessionId:  { type: String, required: true },
  discordId:  { type: String, default: null }, // set if user is logged in to Partner Match
  subject:    { type: String, required: true },
  message:    { type: String, required: true }, // original first message (kept for compat)
  status:     { type: String, enum: ['open','answered','closed'], default: 'open' },
  reply:      { type: String, default: '' }, // last admin reply (kept for compat)
  messages:   { type: [ticketMessageSchema], default: [] },
  createdAt:  { type: String, default: () => new Date().toISOString() },
  updatedAt:  { type: String, default: () => new Date().toISOString() }
});
const Ticket = mongoose.model('Ticket', ticketSchema);

// ─── Ticket API ──────────────────────────────────────────────
// POST /api/tickets — create a new support ticket
app.post('/api/tickets', async (req, res) => {
  const sid = getSession(req, res);
  const { subject, message } = req.body;
  if (!subject?.trim() || !message?.trim()) return res.status(400).json({ error: 'Subject and message required' });
  const msgText = message.trim().slice(0, 2000);
  // If the user is also logged into Partner Match, store their discordId
  // so we can DM them when an admin replies (premium feature).
  const pmToken = req.cookies && req.cookies['pm_token'];
  const pmUser  = pmToken ? await PartnerUser.findOne({ id: pmToken }).lean() : null;
  const ticket = new Ticket({
    id: generateId(),
    sessionId: sid,
    discordId: pmUser ? pmUser.discordId : null,
    subject: subject.trim().slice(0, 150),
    message: msgText,
    messages: [{ from: 'user', text: msgText }]
  });
  await ticket.save();
  res.status(201).json({ success: true, id: ticket.id });
});

// ─── User: add a follow-up message to own ticket ─────────────
app.post('/api/tickets/:id/message', async (req, res) => {
  const sid = getSession(req, res);
  const { text } = req.body;
  if (!text?.trim()) return res.status(400).json({ error: 'Message required' });
  const ticket = await Ticket.findOne({ id: req.params.id, sessionId: sid });
  if (!ticket) return res.status(404).json({ error: 'Ticket not found' });
  if (ticket.status === 'closed') return res.status(400).json({ error: 'Ticket is closed' });
  ticket.messages.push({ from: 'user', text: text.trim().slice(0, 2000) });
  ticket.status = 'open'; // reopen if user replies
  ticket.updatedAt = new Date().toISOString();
  await ticket.save();
  res.json({ success: true });
});

// GET /api/tickets/mine — get own tickets
app.get('/api/tickets/mine', async (req, res) => {
  const sid = getSession(req, res);
  const tickets = await Ticket.find({ sessionId: sid }).sort({ createdAt: -1 }).lean();
  res.json(tickets);
});

// ─── Photo API ────────────────────────────────────────────────
// GET /api/skins/:id/photos — get approved photos for a skin
app.get('/api/skins/:id/photos', async (req, res) => {
  const photos = await Photo.find({ skinId: req.params.id, approved: true }, '-imageData').lean();
  res.json(photos.map(p => ({ id: p.id, skinId: p.skinId, createdAt: p.createdAt })));
});

// GET /api/photos/:id/image — serve the actual image
app.get('/api/photos/:id/image', async (req, res) => {
  try {
    const photo = await Photo.findOne({ id: req.params.id, approved: true }).lean();
    if (!photo) return res.status(404).send('Not found');
    if (!photo.imageData || !photo.mimeType) return res.status(422).send('Photo data missing or corrupt');
    const buf = Buffer.from(photo.imageData, 'base64');
    res.setHeader('Content-Type', photo.mimeType);
    res.setHeader('Cache-Control', 'public, max-age=86400');
    res.send(buf);
  } catch (e) {
    console.error('Photo image error:', e.message);
    res.status(500).send('Failed to load image');
  }
});

// POST /api/skins/:id/photos — upload a photo (max 2 per person per skin)
// Esta rota tem um limite de corpo maior do que o padrão porque as fotos
// vão em base64 — uma imagem de 2MB em base64 ocupa ~2.8MB de texto.
app.post('/api/skins/:id/photos', express.json({ limit: '4mb' }), async (req, res) => {
  const sid = getSession(req, res);
  const { imageData, mimeType } = req.body;
  if (!imageData) return res.status(400).json({ error: 'No image data' });
  if (!['image/jpeg','image/png','image/webp'].includes(mimeType)) {
    return res.status(400).json({ error: 'Only JPEG, PNG or WebP allowed' });
  }
  // Check size (~2MB base64 limit)
  if (imageData.length > 2.8 * 1024 * 1024) {
    return res.status(400).json({ error: 'Image too large (max 2MB)' });
  }
  // Check skin exists
  const skin = await Skin.findOne({ id: req.params.id });
  if (!skin) return res.status(404).json({ error: 'Skin not found' });
  // Max 2 photos per person per skin
  const existing = await Photo.countDocuments({ skinId: req.params.id, sessionId: sid });
  if (existing >= 2) return res.status(400).json({ error: 'You can only submit 2 photos per skin' });
  const photo = new Photo({
    id: generateId(),
    skinId: req.params.id,
    sessionId: sid,
    imageData,
    mimeType,
    approved: false,
    pending: true,
  });
  await photo.save();
  res.status(201).json({ success: true, message: 'Photo submitted for approval!' });
});

// ─── Invite System ──────────────────────────────────────────
function generateInviteCode() {
  return Math.random().toString(36).slice(2, 8).toUpperCase();
}

// GET /api/invite/status — get own invite code, unlock status, and invited count
app.get('/api/invite/status', async (req, res) => {
  const sid = getSession(req, res);
  let user = await User.findOne({ sessionId: sid });
  if (!user) {
    user = new User({ sessionId: sid, inviteCode: generateInviteCode() });
    await user.save();
  } else if (!user.inviteCode) {
    user.inviteCode = generateInviteCode();
    await user.save();
  }
  res.json({
    inviteCode: user.inviteCode,
    unlocked: user.unlocked,
    invitedCount: user.invitedCount,
    invitedBy: user.invitedBy
  });
});

// POST /api/invite/redeem — redeem someone else's invite code
app.post('/api/invite/redeem', async (req, res) => {
  const sid = getSession(req, res);
  const { code } = req.body;
  if (!code?.trim()) return res.status(400).json({ error: 'Invite code required' });
  const normalizedCode = code.trim().toUpperCase();

  const inviter = await User.findOne({ inviteCode: normalizedCode });
  if (!inviter) return res.status(404).json({ error: 'Invalid invite code' });
  if (inviter.sessionId === sid) return res.status(400).json({ error: "You can't use your own invite code" });

  let user = await User.findOne({ sessionId: sid });
  if (!user) {
    user = new User({ sessionId: sid, inviteCode: generateInviteCode() });
  }
  if (user.invitedBy) return res.status(400).json({ error: 'You already redeemed an invite code' });

  const ip = getClientIp(req);

  // Block the same invite code being redeemed twice from the same network —
  // this is what stopped a single person from farming credits by clearing
  // their browser storage and "inviting themselves" over and over.
  const alreadyFromIp = await InviteRedemption.findOne({ code: normalizedCode, ip });
  if (alreadyFromIp) {
    return res.status(400).json({ error: 'This invite link was already used from this device/network' });
  }

  // Cap how many credited invites any single referrer can earn per day,
  // so even a distributed attempt (VPN, multiple devices) has a ceiling.
  const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const recentForInviter = await InviteRedemption.countDocuments({
    inviterSessionId: inviter.sessionId,
    createdAt: { $gte: since }
  });
  if (recentForInviter >= MAX_CREDITED_INVITES_PER_DAY) {
    return res.status(429).json({ error: 'This invite code has reached its daily limit. Try again tomorrow.' });
  }

  // The redeemer does NOT get unlocked just for using a code.
  // Only the inviter gets unlocked (and their count incremented).
  user.invitedBy = inviter.sessionId;
  await user.save();

  // Unlock the inviter + increment their count + grant partner credits
  inviter.unlocked = true;
  inviter.invitedCount = (inviter.invitedCount || 0) + 1;
  await inviter.save();

  // Grant +10 request credits to inviter's PartnerUser if they have an account
  await PartnerUser.updateOne({ id: inviter.sessionId }, { $inc: { requestCredits: 10 } });

  await InviteRedemption.create({ code: normalizedCode, ip, sid, inviterSessionId: inviter.sessionId });

  res.json({ success: true, unlocked: user.unlocked });
});

// ─── Media API (Files & Videos) ────────────────────────────────
// GET /api/media — list media. Unlocked users see everything, others see only previews
app.get('/api/media', async (req, res) => {
  const sid = getSession(req, res);
  const user = await User.findOne({ sessionId: sid }).lean();
  const unlocked = user ? user.unlocked : false;

  const filter = unlocked ? {} : { isPreview: true };
  const items = await Media.find(filter, '-fileData').sort({ createdAt: -1 }).lean();
  res.json({ unlocked, items });
});

// GET /api/media/:id/content — stream file/video content
app.get('/api/media/:id/content', async (req, res) => {
  const sid = getSession(req, res);
  const user = await User.findOne({ sessionId: sid }).lean();
  const unlocked = user ? user.unlocked : false;

  const item = await Media.findOne({ id: req.params.id }).lean();
  if (!item) return res.status(404).send('Not found');
  if (!unlocked && !item.isPreview) return res.status(403).send('Locked');

  if (item.externalUrl) return res.redirect(item.externalUrl);
  if (!item.fileData) return res.status(404).send('No content');

  const buf = Buffer.from(item.fileData, 'base64');
  res.setHeader('Content-Type', item.mimeType || 'application/octet-stream');
  if (item.type === 'file') {
    res.setHeader('Content-Disposition', 'attachment; filename="' + item.title.replace(/[^a-z0-9.\-_]/gi, '_') + '"');
  }
  res.send(buf);
});

// POST /api/media/:id/track — log an explicit download/play action (called by the client,
// NOT fired automatically by <video preload> so counts reflect real user actions)
app.post('/api/media/:id/track', async (req, res) => {
  const sid = getSession(req, res);
  const item = await Media.findOne({ id: req.params.id });
  if (!item) return res.status(404).json({ error: 'Not found' });
  item.downloadCount = (item.downloadCount || 0) + 1;
  await item.save();
  await DownloadLog.create({ sessionId: sid, mediaId: item.id, mediaTitle: item.title, mediaType: item.type });
  res.json({ success: true, downloadCount: item.downloadCount });
});

// ─── Admin middleware ────────────────────────────────────────
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'rbxladmin2024';
const ADMIN_JWT_SECRET = process.env.ADMIN_JWT_SECRET || 'muda-esta-chave-no-env-admin';
const ADMIN_COOKIE = 'rbxl_admin_token';
const ADMIN_COOKIE_OPTS = {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'lax',
  maxAge: 8 * 60 * 60 * 1000, // 8 horas
};

// Gera um token JWT de sessão de admin (sem a password dentro)
function gerarTokenAdmin() {
  return jwt.sign({ admin: true, iat: Date.now() }, ADMIN_JWT_SECRET, { expiresIn: '8h' });
}

// Middleware: verifica o cookie de sessão de admin em vez de ler a password do header
function adminAuth(req, res, next) {
  // Suporte de retrocompatibilidade: aceita ainda x-admin-pw durante a transição,
  // mas via comparação em tempo constante para evitar timing attacks
  const pwHeader = req.headers['x-admin-pw'];
  if (pwHeader) {
    const expectedBuf = Buffer.from(ADMIN_PASSWORD);
    const actualBuf   = Buffer.from(pwHeader.length === ADMIN_PASSWORD.length ? pwHeader : '\0'.repeat(ADMIN_PASSWORD.length));
    if (expectedBuf.length === actualBuf.length && require('crypto').timingSafeEqual(expectedBuf, actualBuf)) {
      return next();
    }
    return res.status(401).json({ error: 'Unauthorized' });
  }

  // Caminho principal: cookie de sessão JWT
  const token = req.cookies?.[ADMIN_COOKIE];
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    jwt.verify(token, ADMIN_JWT_SECRET);
    next();
  } catch {
    res.clearCookie(ADMIN_COOKIE);
    res.status(401).json({ error: 'Session expired. Please log in again.' });
  }
}

// ─── Admin: Login ────────────────────────────────────────────
// Proteção de força bruta: máximo 10 tentativas falhadas por IP por hora.
// Guardado em memória — reinicia quando o servidor reinicia, o que é aceitável
// (não precisamos de persistência para isto, e evita uma dependência extra).
const loginFailed = new Map(); // ip -> { count, resetAt }
const MAX_LOGIN_ATTEMPTS = 10;
const LOGIN_WINDOW_MS = 60 * 60 * 1000; // 1 hora

app.post('/api/admin/login', (req, res) => {
  const ip = getClientIp(req);
  const agora = Date.now();
  const registo = loginFailed.get(ip);

  if (registo) {
    if (agora < registo.resetAt && registo.count >= MAX_LOGIN_ATTEMPTS) {
      const minutosRestantes = Math.ceil((registo.resetAt - agora) / 60000);
      return res.status(429).json({ error: `Too many failed attempts. Try again in ${minutosRestantes} minute(s).` });
    }
    if (agora >= registo.resetAt) loginFailed.delete(ip);
  }

  const { password } = req.body;
  const expectedBuf = Buffer.from(ADMIN_PASSWORD);
  const actualBuf   = Buffer.from((password || '').length === ADMIN_PASSWORD.length ? (password || '') : '\0'.repeat(ADMIN_PASSWORD.length));
  const correta = expectedBuf.length === actualBuf.length && require('crypto').timingSafeEqual(expectedBuf, actualBuf);

  if (!correta) {
    const entrada = loginFailed.get(ip) || { count: 0, resetAt: agora + LOGIN_WINDOW_MS };
    entrada.count++;
    loginFailed.set(ip, entrada);
    return res.status(401).json({ error: 'Wrong password' });
  }

  // Login bem-sucedido — limpar tentativas falhadas deste IP
  loginFailed.delete(ip);
  const token = gerarTokenAdmin();
  res.cookie(ADMIN_COOKIE, token, ADMIN_COOKIE_OPTS);
  res.json({ success: true });
});

// ─── Admin: Logout ───────────────────────────────────────────
app.post('/api/admin/logout', (req, res) => {
  res.clearCookie(ADMIN_COOKIE, ADMIN_COOKIE_OPTS);
  res.json({ success: true });
});

// ─── Admin: Verificar sessão ─────────────────────────────────
app.get('/api/admin/me', adminAuth, (req, res) => {
  res.json({ admin: true });
});

// ─── Admin: Stats ────────────────────────────────────────────
// NOTE: this used to load every single skin document into memory
// (Skin.find({}).lean()) just to sum up likes/dislikes/copies. With tens
// of thousands of skins that made the admin panel extremely slow / prone
// to hanging. We now compute the sums with an aggregation pipeline
// (done in the database, doesn't pull all docs over the wire) and get the
// last-7-days histogram with a $group instead of filtering in JS.
app.get('/api/admin/stats', adminAuth, async (req, res) => {
  const [total, female, male, other, featured, totals, dayBuckets, totalPhotos, pendingPhotos, openTickets] = await Promise.all([
    Skin.countDocuments(),
    Skin.countDocuments({ gender: 'female' }),
    Skin.countDocuments({ gender: 'male' }),
    Skin.countDocuments({ gender: 'other' }),
    Skin.countDocuments({ featured: true }),
    Skin.aggregate([
      { $group: {
          _id: null,
          totalLikes: { $sum: { $size: { $ifNull: ['$likes', []] } } },
          totalDislikes: { $sum: { $size: { $ifNull: ['$dislikes', []] } } },
          totalCopies: { $sum: { $ifNull: ['$copies', 0] } }
      } }
    ]),
    Skin.aggregate([
      { $addFields: { _day: { $substrCP: ['$createdAt', 0, 10] } } }, // YYYY-MM-DD prefix
      { $group: { _id: '$_day', count: { $sum: 1 } } }
    ]),
    Photo.countDocuments({ approved: true }),
    Photo.countDocuments({ pending: true }),
    Ticket.countDocuments({ status: { $ne: 'closed' } }),
  ]);
  const { totalLikes = 0, totalDislikes = 0, totalCopies = 0 } = totals[0] || {};
  const dayCountByKey = {};
  dayBuckets.forEach(d => { dayCountByKey[d._id] = d.count; });
  const now = Date.now();
  const days = [];
  for (let i = 6; i >= 0; i--) {
    const d = new Date(now - i * 86400000);
    const key = d.toISOString().slice(0, 10);
    const label = d.toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric' });
    days.push({ label, count: dayCountByKey[key] || 0 });
  }
  res.json({ total, female, male, other, featured, totalLikes, totalDislikes, totalCopies, totalPhotos, pendingPhotos, openTickets, days });
});

// ─── Admin: Analytics (invites + downloads) ──────────────────
app.get('/api/admin/analytics', adminAuth, async (req, res) => {
  const [filesVideosInviters, partnerInviters, totalDownloadEvents, distinctDownloaderIds, topDownloadedRaw] = await Promise.all([
    User.countDocuments({ invitedCount: { $gt: 0 } }),
    PartnerUser.countDocuments({ invitedCount: { $gt: 0 } }),
    DownloadLog.countDocuments(),
    DownloadLog.distinct('sessionId'),
    Media.find({}, 'id title type downloadCount isPreview').sort({ downloadCount: -1 }).limit(20).lean()
  ]);
  res.json({
    filesVideosInviters,
    partnerInviters,
    totalDownloadEvents,
    distinctDownloaders: distinctDownloaderIds.length,
    topDownloaded: topDownloadedRaw.map(m => ({ id: m.id, title: m.title, type: m.type, downloadCount: m.downloadCount || 0, isPreview: !!m.isPreview }))
  });
});

// ─── Admin: Get skins (paginated) ─────────────────────────────
// This used to load *every* skin at once (Skin.find().lean()). With tens
// of thousands of skins, that meant sending a multi-megabyte JSON payload
// and building tens of thousands of DOM nodes on every single admin panel
// load/refresh — which is what was freezing/crashing the admin tab.
// Now it's paginated server-side, with an optional username search.
app.get('/api/admin/skins', adminAuth, async (req, res) => {
  const sid = getSession(req, res);
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(200, Math.max(1, parseInt(req.query.limit, 10) || 60));
  const search = (req.query.search || '').toString().trim();

  const filter = {};
  if (search) {
    const escaped = search.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    filter.username = { $regex: escaped, $options: 'i' };
  }

  const total = await Skin.countDocuments(filter);
  const skins = await Skin.find(filter)
    .sort({ featured: -1, createdAt: -1 })
    .skip((page - 1) * limit)
    .limit(limit)
    .lean();

  res.json({
    skins: skins.map(s => publicSkin(s, sid, [])),
    total,
    page,
    pages: Math.max(1, Math.ceil(total / limit))
  });
});

// ─── Admin: Toggle featured ──────────────────────────────────
app.post('/api/admin/skins/:id/feature', adminAuth, async (req, res) => {
  const skin = await Skin.findOne({ id: req.params.id });
  if (!skin) return res.status(404).json({ error: 'Skin not found' });
  skin.featured = !skin.featured;
  await skin.save();
  res.json({ featured: skin.featured });
});

// ─── Admin: Edit any skin (username, gender, description) ───
app.patch('/api/admin/skins/:id', adminAuth, async (req, res) => {
  const skin = await Skin.findOne({ id: req.params.id });
  if (!skin) return res.status(404).json({ error: 'Skin not found' });
  const { username, gender, description, tags } = req.body;
  if (username !== undefined) {
    if (!username.trim()) return res.status(400).json({ error: 'Username cannot be empty' });
    skin.username = username.trim().slice(0, 20);
  }
  if (gender !== undefined) {
    skin.gender = normalizeGender(gender);
  }
  if (description !== undefined) {
    skin.description = description.trim().slice(0, 500) || '.';
  }
  if (tags !== undefined) {
    if (!Array.isArray(tags)) return res.status(400).json({ error: 'Tags must be an array' });
    const validTags = await Tag.find({ id: { $in: tags } }, 'id').lean();
    skin.tags = validTags.map(t => t.id);
  }
  await skin.save();
  res.json({ success: true, username: skin.username, gender: skin.gender, description: skin.description, tags: skin.tags });
});

// ─── Admin: Tag catalogue (create/list/delete) ────────────────
app.get('/api/tags', async (req, res) => {
  const tags = await Tag.find().sort({ name: 1 }).lean();
  res.json(tags.map(t => ({ id: t.id, name: t.name })));
});

app.post('/api/admin/tags', adminAuth, async (req, res) => {
  const { name } = req.body;
  if (!name?.trim()) return res.status(400).json({ error: 'Tag name is required' });
  const cleanName = name.trim().slice(0, 30);
  const exists = await Tag.findOne({ name: { $regex: `^${cleanName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, $options: 'i' } });
  if (exists) return res.status(409).json({ error: 'This tag already exists' });
  const tag = new Tag({ id: generateId(), name: cleanName });
  await tag.save();
  res.status(201).json({ id: tag.id, name: tag.name });
});

app.delete('/api/admin/tags/:id', adminAuth, async (req, res) => {
  const result = await Tag.deleteOne({ id: req.params.id });
  if (result.deletedCount === 0) return res.status(404).json({ error: 'Tag not found' });
  await Skin.updateMany({ tags: req.params.id }, { $pull: { tags: req.params.id } });
  res.json({ success: true });
});

// ─── Discord Partners (public list / admin manage) ────────────
app.get('/api/discord-partners', async (req, res) => {
  const partners = await DiscordPartner.find().sort({ createdAt: -1 }).lean();
  res.json(partners.map(p => ({ id: p.id, name: p.name, inviteUrl: p.inviteUrl, iconUrl: p.iconUrl, description: p.description })));
});

app.post('/api/admin/discord-partners', adminAuth, async (req, res) => {
  const { name, inviteUrl, iconUrl, description } = req.body;
  if (!name?.trim()) return res.status(400).json({ error: 'Server name is required' });
  if (!inviteUrl?.trim()) return res.status(400).json({ error: 'Invite link is required' });
  if (!/^https?:\/\/(www\.)?(discord\.gg|discord\.com\/invite)\//i.test(inviteUrl.trim())) {
    return res.status(400).json({ error: 'Invite link must be a valid discord.gg or discord.com/invite URL' });
  }
  const partner = new DiscordPartner({
    id: generateId(),
    name: name.trim().slice(0, 60),
    inviteUrl: inviteUrl.trim(),
    iconUrl: iconUrl?.trim().slice(0, 500) || '',
    description: description?.trim().slice(0, 200) || ''
  });
  await partner.save();
  res.status(201).json({ id: partner.id, name: partner.name, inviteUrl: partner.inviteUrl, iconUrl: partner.iconUrl, description: partner.description });
});

app.delete('/api/admin/discord-partners/:id', adminAuth, async (req, res) => {
  const result = await DiscordPartner.deleteOne({ id: req.params.id });
  if (result.deletedCount === 0) return res.status(404).json({ error: 'Partner not found' });
  res.json({ success: true });
});

// ─── Admin: Delete any skin ──────────────────────────────────
// Bulk delete all skins submitted by a session (for cleaning up spammers)
app.delete('/api/admin/skins/by-session/:sessionId', adminAuth, async (req, res) => {
  const result = await Skin.deleteMany({ submittedBy: req.params.sessionId });
  res.json({ ok: true, deleted: result.deletedCount });
});

// Apaga todas as skins submetidas num dia específico (formato YYYY-MM-DD, UTC).
// Útil para limpar um ataque de spam em massa.
app.delete('/api/admin/skins/by-date/:date', adminAuth, async (req, res) => {
  const data = req.params.date;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(data)) {
    return res.status(400).json({ error: 'Invalid format — use YYYY-MM-DD (e.g. 2026-08-01)' });
  }
  const inicio = new Date(`${data}T00:00:00.000Z`);
  const fim    = new Date(`${data}T23:59:59.999Z`);
  if (isNaN(inicio.getTime())) return res.status(400).json({ error: 'Invalid date.' });
  const result = await Skin.deleteMany({
    createdAt: { $gte: inicio.toISOString(), $lte: fim.toISOString() }
  });
  res.json({ ok: true, deleted: result.deletedCount, date: data });
});

app.delete('/api/admin/skins/:id', adminAuth, async (req, res) => {
  const result = await Skin.deleteOne({ id: req.params.id });
  if (result.deletedCount === 0) return res.status(404).json({ error: 'Skin not found' });
  res.json({ success: true });
});

// ─── Admin: Get pending photos ───────────────────────────────
app.get('/api/admin/photos', adminAuth, async (req, res) => {
  const photos = await Photo.find({ pending: true }, '-imageData').lean();
  res.json(photos);
});

// ─── Admin: Get all approved photos (for management) ─────────
app.get('/api/admin/photos/approved', adminAuth, async (req, res) => {
  const photos = await Photo.find({ approved: true }, '-imageData').lean();
  // Look up just the usernames we need instead of the frontend having to
  // fetch every single skin to match names against photos.
  const skinIds = [...new Set(photos.map(p => p.skinId))];
  const skins = await Skin.find({ id: { $in: skinIds } }, 'id username').lean();
  const nameById = {};
  skins.forEach(s => { nameById[s.id] = s.username; });
  res.json(photos.map(p => ({ ...p, skinUsername: nameById[p.skinId] || 'Unknown' })));
});

// ─── Admin: Delete any photo (approved or pending) ───────────
app.delete('/api/admin/photos/:id', adminAuth, async (req, res) => {
  const result = await Photo.deleteOne({ id: req.params.id });
  if (result.deletedCount === 0) return res.status(404).json({ error: 'Photo not found' });
  res.json({ success: true });
});

// ─── Admin: Get all tickets ───────────────────────────────────

// ─── Admin: Manage Premium ────────────────────────────────────
// GET /api/admin/premium/search?q=... — search partner users by name/tag/id
app.get('/api/admin/premium/search', adminAuth, async (req, res) => {
  const q = (req.query.q || '').trim();
  if (!q) return res.json([]);
  const users = await PartnerUser.find({
    $or: [
      { discordId: q },
      { discordTag: { $regex: q, $options: 'i' } },
      { displayName: { $regex: q, $options: 'i' } }
    ]
  }).limit(10).lean();
  res.json(users.map(u => ({ id: u.id, discordId: u.discordId, discordTag: u.discordTag, displayName: u.displayName, avatar: u.avatar, isPremium: u.isPremium, premiumUntil: u.premiumUntil })));
});

// POST /api/admin/premium/:discordId  { months: 1 }  — grant premium
// DELETE /api/admin/premium/:discordId               — revoke premium
app.post('/api/admin/premium/:discordId', adminAuth, async (req, res) => {
  const months = Math.max(1, parseInt(req.body.months) || 1);
  const query = req.params.discordId;
  // Try discordId first, then discordTag (username#1234 or username), then displayName
  const user = await PartnerUser.findOne({ discordId: query })
    || await PartnerUser.findOne({ discordTag: { $regex: new RegExp('^' + query, 'i') } })
    || await PartnerUser.findOne({ displayName: { $regex: new RegExp('^' + query + '$', 'i') } });
  if (!user) return res.status(404).json({ error: 'User not found. Try their Discord ID (numbers only), Discord tag, or display name.' });
  const base = (user.premiumUntil && new Date(user.premiumUntil) > new Date())
    ? new Date(user.premiumUntil) : new Date();
  base.setMonth(base.getMonth() + months);
  user.isPremium    = true;
  user.premiumUntil = base;
  await user.save();
  res.json({ ok: true, premiumUntil: user.premiumUntil });
});
app.delete('/api/admin/premium/:discordId', adminAuth, async (req, res) => {
  const user = await PartnerUser.findOne({ discordId: req.params.discordId });
  if (!user) return res.status(404).json({ error: 'PartnerUser not found' });
  user.isPremium = false; user.premiumUntil = null;
  await user.save();
  res.json({ ok: true });
});
app.get('/api/admin/tickets', adminAuth, async (req, res) => {
  const tickets = await Ticket.find().sort({ createdAt: -1 }).lean();
  res.json(tickets);
});

// ─── Admin: Reply to ticket ────────────────────────────────────
app.post('/api/admin/tickets/:id/reply', adminAuth, async (req, res) => {
  const { reply } = req.body;
  if (!reply?.trim()) return res.status(400).json({ error: 'Reply required' });
  const ticket = await Ticket.findOne({ id: req.params.id });
  if (!ticket) return res.status(404).json({ error: 'Ticket not found' });
  const replyText = reply.trim();
  ticket.messages.push({ from: 'admin', text: replyText });
  ticket.reply = replyText;
  ticket.status = 'answered';
  ticket.updatedAt = new Date().toISOString();
  await ticket.save();
  // Notify the user via Discord DM if they are premium
  if (ticket.discordId) {
    const pmUser = await PartnerUser.findOne({ discordId: ticket.discordId }).lean();
    if (pmUser) {
      queuePremiumNotif(pmUser, 'ticket_reply',
        `📬 Your ticket **"${ticket.subject}"** got a reply!\n` +
        `Go to the site to see the reply:\nhttps://rbxl-skin-gallery.onrender.com`
      ).catch(() => {});
    }
  }
  res.json({ success: true });
});

// ─── Admin: Close ticket ───────────────────────────────────────
app.post('/api/admin/tickets/:id/close', adminAuth, async (req, res) => {
  const ticket = await Ticket.findOne({ id: req.params.id });
  if (!ticket) return res.status(404).json({ error: 'Ticket not found' });
  ticket.status = 'closed';
  ticket.updatedAt = new Date().toISOString();
  await ticket.save();
  res.json({ success: true });
});

// ─── Admin: Delete ALL tickets ─────────────────────────────────
app.delete('/api/admin/tickets', adminAuth, async (req, res) => {
  const result = await Ticket.deleteMany({});
  res.json({ success: true, deleted: result.deletedCount || 0 });
});

// ─── Admin: Delete tickets before a given date ─────────────────
// Body: { before: "2024-06-01" }  (ISO date string, inclusive of that day)
app.delete('/api/admin/tickets/by-date', adminAuth, async (req, res) => {
  const { before } = req.body;
  if (!before) return res.status(400).json({ error: 'Missing "before" date' });
  const cutoff = new Date(before);
  if (isNaN(cutoff.getTime())) return res.status(400).json({ error: 'Invalid date' });
  // include the full day: set to end of day UTC
  cutoff.setUTCHours(23, 59, 59, 999);
  const result = await Ticket.deleteMany({ createdAt: { $lte: cutoff } });
  res.json({ success: true, deleted: result.deletedCount || 0 });
});

// ─── Admin: Preview pending photo ────────────────────────────
app.get('/api/admin/photos/:id/preview', adminAuth, async (req, res) => {
  try {
    const photo = await Photo.findOne({ id: req.params.id }).lean();
    if (!photo) return res.status(404).send('Not found');
    if (!photo.imageData || !photo.mimeType) return res.status(422).send('Photo data missing or corrupt');
    const buf = Buffer.from(photo.imageData, 'base64');
    res.setHeader('Content-Type', photo.mimeType);
    res.setHeader('Cache-Control', 'no-store');
    res.send(buf);
  } catch (e) {
    console.error('Photo preview error:', e.message);
    res.status(500).send('Failed to load preview');
  }
});

// ─── Admin: Approve photo ─────────────────────────────────────
app.post('/api/admin/photos/:id/approve', adminAuth, async (req, res) => {
  const photo = await Photo.findOne({ id: req.params.id });
  if (!photo) return res.status(404).json({ error: 'Photo not found' });
  photo.approved = true;
  photo.pending = false;
  await photo.save();
  res.json({ success: true });
});

// ─── Admin: Reject photo ──────────────────────────────────────
app.post('/api/admin/photos/:id/reject', adminAuth, async (req, res) => {
  const result = await Photo.deleteOne({ id: req.params.id });
  if (result.deletedCount === 0) return res.status(404).json({ error: 'Photo not found' });
  res.json({ success: true });
});

// ─── Admin: Upload media (video or file) ─────────────────────
app.post('/api/admin/media', adminAuth, async (req, res) => {
  const { title, type, mimeType, fileData, externalUrl } = req.body;
  if (!title?.trim()) return res.status(400).json({ error: 'Title required' });
  if (!['video','file'].includes(type)) return res.status(400).json({ error: 'Invalid type' });
  if (!fileData && !externalUrl) return res.status(400).json({ error: 'Provide fileData or externalUrl' });

  const item = new Media({
    id: generateId(),
    title: title.trim().slice(0, 150),
    type,
    mimeType: mimeType || '',
    fileData: fileData || '',
    externalUrl: externalUrl || '',
    size: fileData ? Buffer.byteLength(fileData, 'base64') : 0,
  });
  await item.save();
  res.status(201).json({ success: true, id: item.id });
});

// ─── Admin: List all media ────────────────────────────────────
app.get('/api/admin/media', adminAuth, async (req, res) => {
  const items = await Media.find({}, '-fileData').sort({ createdAt: -1 }).lean();
  res.json(items);
});

// ─── Admin: Toggle preview flag (only one can be preview at a time per type, but allow multiple) ──
app.post('/api/admin/media/:id/preview', adminAuth, async (req, res) => {
  const item = await Media.findOne({ id: req.params.id });
  if (!item) return res.status(404).json({ error: 'Not found' });
  item.isPreview = !item.isPreview;
  await item.save();
  res.json({ isPreview: item.isPreview });
});

// ─── Admin: Delete media ──────────────────────────────────────
app.delete('/api/admin/media/:id', adminAuth, async (req, res) => {
  const result = await Media.deleteOne({ id: req.params.id });
  if (result.deletedCount === 0) return res.status(404).json({ error: 'Not found' });
  res.json({ success: true });
});

// ─── Admin: Gated Links (links bloqueados por Linkvertise) ─────
app.get('/api/admin/gated-links', adminAuth, async (req, res) => {
  const items = await GatedLink.find().sort({ createdAt: -1 }).lean();
  res.json(items);
});

// Cria um link dinâmico do Linkvertise cujo destino final é `destUrl`.
// Mesmo formato usado no gerador /linkvertise.
function buildLinkvertiseUrl(destUrl) {
  const random = Math.random() * 1000;
  const encoded = Buffer.from(encodeURI(destUrl), 'utf8').toString('base64');
  return `https://link-to.net/${LINKVERTISE_ID}/${random}/dynamic?r=${encoded}`;
}

// Cria um GatedLink com N passos de Linkvertise gerados automaticamente.
async function createGatedLinkDoc({ targetUrl, label, name, stepCount }) {
  let code;
  for (let tries = 0; tries < 5; tries++) {
    const candidate = require('crypto').randomBytes(4).toString('hex');
    if (!(await GatedLink.exists({ code: candidate }))) { code = candidate; break; }
  }
  if (!code) throw new Error('Não foi possível gerar código único, tenta novamente');

  const steps = [];
  for (let n = 1; n <= stepCount; n++) {
    steps.push({ linkvertiseUrl: buildLinkvertiseUrl(`${SITE_URL}/api/gate/${code}/step/${n}/confirm`) });
  }
  return GatedLink.create({
    code,
    label: (label || '').trim(),
    name: (name || '').trim(),
    targetUrl: targetUrl.trim(),
    steps
  });
}

function validStepCount(v) {
  const n = parseInt(v, 10);
  return Number.isInteger(n) && n >= 1 && n <= 20 ? n : null;
}

app.post('/api/admin/gated-links', adminAuth, async (req, res) => {
  const { targetUrl, label, name } = req.body || {};
  if (!targetUrl || typeof targetUrl !== 'string' || !targetUrl.trim()) {
    return res.status(400).json({ error: 'targetUrl em falta' });
  }
  const stepCount = validStepCount(req.body.stepCount);
  if (!stepCount) return res.status(400).json({ error: 'O número de passos tem de ser entre 1 e 20' });
  try {
    const doc = await createGatedLinkDoc({ targetUrl, label, name: String(name || '').slice(0, 100), stepCount });
    if (req.body.imageData) {
      try { await storeGatedImageFromDataUrl(doc.code, req.body.imageData); }
      catch (e) { await GatedLink.deleteOne({ code: doc.code }); return res.status(400).json({ error: e.message }); }
    }
    res.json(await GatedLink.findOne({ code: doc.code }).lean());
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// Editar nome / foto de um link já criado (painel de admin do site)
app.patch('/api/admin/gated-links/:code', adminAuth, async (req, res) => {
  const link = await GatedLink.findOne({ code: req.params.code });
  if (!link) return res.status(404).json({ error: 'Link não encontrado' });
  const { name, imageData, removeImage } = req.body || {};
  try {
    if (typeof name === 'string') { link.name = name.trim().slice(0, 100); await link.save(); }
    if (removeImage) {
      await GatedImage.deleteOne({ code: link.code });
      await GatedLink.updateOne({ code: link.code }, { $set: { hasImage: false }, $inc: { imageVersion: 1 } });
    }
    if (imageData) await storeGatedImageFromDataUrl(link.code, imageData);
    res.json(await GatedLink.findOne({ code: link.code }).lean());
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

// ─── API para o bot do Discord (protegida por BOT_API_KEY) ─────
function botAuth(req, res, next) {
  const key = process.env.BOT_API_KEY || '';
  const sent = String(req.headers['x-bot-key'] || '');
  if (!key || sent.length !== key.length ||
      !require('crypto').timingSafeEqual(Buffer.from(sent), Buffer.from(key))) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  next();
}

// Guarda a foto (data URL base64 enviada pelo painel de admin do site).
async function storeGatedImageFromDataUrl(code, dataUrl) {
  const m = /^data:(image\/(?:png|jpeg|webp|gif));base64,([A-Za-z0-9+/=]+)$/.exec(String(dataUrl || ''));
  if (!m) throw new Error('A foto tem de ser PNG, JPG, WEBP ou GIF');
  const buf = Buffer.from(m[2], 'base64');
  if (buf.length > 1.5 * 1024 * 1024) throw new Error('A foto é demasiado grande');
  await GatedImage.findOneAndUpdate({ code }, { code, data: buf, contentType: m[1] }, { upsert: true });
  await GatedLink.updateOne({ code }, { $set: { hasImage: true }, $inc: { imageVersion: 1 } });
}

// ─── Eventos: menos passos durante X horas ─────────────────────
// Um único evento ativo de cada vez. Enquanto durar, cada link pede só uma fração
// dos passos (percentagem à escolha; arredonda ao mais próximo, mínimo 1).
const gateEventSchema = new mongoose.Schema({
  key:      { type: String, required: true, unique: true, default: 'main' },
  name:     { type: String, default: 'Event' },
  factor:   { type: Number, default: 0.5 },
  startsAt: { type: Date, default: Date.now },
  endsAt:   { type: Date, required: true }
});
const GateEvent = mongoose.model('GateEvent', gateEventSchema);

async function getActiveGateEvent() {
  const ev = await GateEvent.findOne({ key: 'main' }).lean();
  return ev && ev.endsAt > new Date() ? ev : null;
}

// Passos que este link pede agora (com evento ativo → fração dos passos)
// d = { ev, feat } (evento ativo e link em destaque). Descontos não se somam:
// vale o mais forte (menor fração).
function gateRequiredSteps(link, d) {
  const total = link.steps.length;
  let f = 1;
  if (d && d.ev) f = Math.min(f, d.ev.factor);
  if (d && d.feat && d.feat.code === link.code) f = Math.min(f, d.feat.factor);
  if (f >= 1) return total;
  return Math.min(total, Math.max(1, Math.round(total * f))); // arredonda ao mais próximo, mínimo 1
}

// ─── Link em destaque: 1 link com menos passos, muda de X em X dias ──
const GATE_FEATURED_MODES = ['random', 'best_rated', 'least_unlocked'];
const gateFeaturedSchema = new mongoose.Schema({
  key:       { type: String, required: true, unique: true, default: 'main' },
  enabled:   { type: Boolean, default: false },
  days:      { type: Number, default: 1 },            // de quantos em quantos dias muda
  mode:      { type: String, default: 'random' },     // como escolhe o próximo
  factor:    { type: Number, default: 0.5 },          // fração dos passos no link em destaque
  code:      { type: String, default: null },         // link em destaque agora
  startedAt: { type: Date, default: null },
  endsAt:    { type: Date, default: null }
});
const GateFeatured = mongoose.model('GateFeatured', gateFeaturedSchema);

// Escolhe o próximo link (nunca repete o atual, se houver mais do que um)
async function pickFeaturedCode(mode, currentCode) {
  const links = await GatedLink.find().select('code clicks').lean();
  if (!links.length) return null;
  let pool = links.length > 1 ? links.filter(l => l.code !== currentCode) : links;
  if (mode === 'best_rated') {
    const agg = await GatedVote.aggregate([{ $group: { _id: '$code', n: { $sum: 1 } } }]);
    const likes = Object.fromEntries(agg.map(x => [x._id, x.n]));
    const top = Math.max(...pool.map(l => likes[l.code] || 0));
    pool = pool.filter(l => (likes[l.code] || 0) === top);
  } else if (mode === 'least_unlocked') {
    const low = Math.min(...pool.map(l => l.clicks || 0));
    pool = pool.filter(l => (l.clicks || 0) === low);
  }
  return pool[Math.floor(Math.random() * pool.length)].code;
}

// Roda para um link novo (ou força a rotação). Devolve o doc atualizado.
async function rotateFeatured(force = false) {
  const cfg = await GateFeatured.findOne({ key: 'main' });
  if (!cfg || !cfg.enabled) return null;
  const now = new Date();
  const linkGone = cfg.code && !(await GatedLink.exists({ code: cfg.code }));
  const expired = !cfg.code || !cfg.endsAt || cfg.endsAt <= now || linkGone;
  if (!expired && !force) return cfg;
  const code = await pickFeaturedCode(cfg.mode, cfg.code);
  if (!code) return cfg;
  // atómico: só roda se ninguém rodou entretanto (compara o estado que lemos)
  const filter = force ? { key: 'main' } : { key: 'main', code: cfg.code, endsAt: cfg.endsAt };
  const upd = await GateFeatured.findOneAndUpdate(
    filter,
    { code, startedAt: now, endsAt: new Date(now.getTime() + cfg.days * 24 * 3600 * 1000) },
    { new: true }
  );
  return upd || (await GateFeatured.findOne({ key: 'main' }));
}

// Link em destaque ativo agora (roda sozinho quando o prazo acaba)
async function getFeatured() {
  const f = await rotateFeatured(false);
  return f && f.enabled && f.code ? f : null;
}

async function getGateDiscounts() {
  const [ev, feat] = await Promise.all([getActiveGateEvent(), getFeatured()]);
  return { ev, feat };
}

function featuredView(f) {
  return f ? { enabled: true, code: f.code, days: f.days, mode: f.mode, factor: f.factor, endsAt: f.endsAt } : { enabled: false };
}

app.get('/api/bot/gate-featured', botAuth, async (req, res) => {
  res.json(featuredView(await getFeatured()));
});

// Liga/configura: days = de quantos em quantos dias muda, mode = como escolhe. Roda logo.
app.post('/api/bot/gate-featured', botAuth, async (req, res) => {
  const days = Number(req.body && req.body.days);
  const mode = String((req.body && req.body.mode) || 'random');
  if (!(days >= 1 && days <= 90) || !Number.isInteger(days)) return res.status(400).json({ error: 'Days must be a whole number between 1 and 90.' });
  if (!GATE_FEATURED_MODES.includes(mode)) return res.status(400).json({ error: 'Invalid mode.' });
  if (!(await GatedLink.exists({}))) return res.status(400).json({ error: 'There are no links yet.' });
  await GateFeatured.findOneAndUpdate(
    { key: 'main' },
    { key: 'main', enabled: true, days, mode },
    { upsert: true }
  );
  const f = await rotateFeatured(true);
  res.json(featuredView(f && f.enabled ? f : null));
});

// Escolhe já outro link (sem esperar pelo prazo)
app.post('/api/bot/gate-featured/rotate', botAuth, async (req, res) => {
  const cfg = await GateFeatured.findOne({ key: 'main' });
  if (!cfg || !cfg.enabled) return res.status(400).json({ error: 'not_enabled' });
  const f = await rotateFeatured(true);
  res.json(featuredView(f && f.enabled ? f : null));
});

app.delete('/api/bot/gate-featured', botAuth, async (req, res) => {
  const r = await GateFeatured.updateOne({ key: 'main' }, { $set: { enabled: false, code: null, endsAt: null } });
  res.json({ disabled: r.matchedCount > 0 });
});

function gateEventView(ev) {
  return ev ? { active: true, name: ev.name, factor: ev.factor, startsAt: ev.startsAt, endsAt: ev.endsAt } : { active: false };
}

app.get('/api/bot/gate-event', botAuth, async (req, res) => {
  res.json(gateEventView(await getActiveGateEvent()));
});

// Começa (ou substitui) um evento: hours = duração, factor = fração dos passos (0.5 = metade)
app.post('/api/bot/gate-event', botAuth, async (req, res) => {
  const hours = Number(req.body && req.body.hours);
  const factor = req.body && req.body.factor != null ? Number(req.body.factor) : 0.5;
  const name = String((req.body && req.body.name) || 'Event').trim().slice(0, 60) || 'Event';
  if (!(hours > 0 && hours <= 24 * 30)) return res.status(400).json({ error: 'Hours must be between 0 and 720.' });
  if (!(factor > 0 && factor < 1)) return res.status(400).json({ error: 'Invalid factor.' });
  const now = new Date();
  const ev = await GateEvent.findOneAndUpdate(
    { key: 'main' },
    { key: 'main', name, factor, startsAt: now, endsAt: new Date(now.getTime() + hours * 3600 * 1000) },
    { upsert: true, new: true }
  ).lean();
  res.json(gateEventView(ev));
});

app.delete('/api/bot/gate-event', botAuth, async (req, res) => {
  const r = await GateEvent.deleteOne({ key: 'main' });
  res.json({ ended: r.deletedCount > 0 });
});

function botView(l, d) {
  const featured = !!(d && d.feat && d.feat.code === l.code);
  return {
    code: l.code, name: l.name || l.label || '', steps: gateRequiredSteps(l, d), fullSteps: l.steps.length, clicks: l.clicks || 0,
    featured, featuredEndsAt: featured ? d.feat.endsAt : null,
    hasImage: !!l.hasImage, imageVersion: l.imageVersion || 0, url: `${SITE_URL}/l/${l.code}`,
    createdAt: l.createdAt
  };
}

app.get('/api/bot/gated-links', botAuth, async (req, res) => {
  const items = await GatedLink.find().sort({ createdAt: -1 }).lean();
  const agg = await GatedVote.aggregate([{ $group: { _id: '$code', n: { $sum: 1 } } }]);
  const likes = Object.fromEntries(agg.map(x => [x._id, x.n]));
  const d = await getGateDiscounts();
  res.json(items.map(l => ({ ...botView(l, d), likes: likes[l.code] || 0 })));
});

// Ranking de quem mais links desbloqueou. period: all | week (7 dias) | month (30 dias).
// Só conta desbloqueios feitos com login Discord (é o que liga o progresso a uma pessoa),
// 1 por link (vários dispositivos / sessões no mesmo link contam uma vez).
app.get('/api/bot/gate-top', botAuth, async (req, res) => {
  const period = ['week', 'month'].includes(req.query.period) ? req.query.period : 'all';
  const me = String(req.query.discordId || '');
  const liveCodes = (await GatedLink.find().select('code').lean()).map(l => l.code);
  const match = { code: { $in: liveCodes }, discordId: { $nin: [null, ''] }, revealedAt: { $ne: null } };
  if (period !== 'all') {
    match.revealedAt = { $gte: new Date(Date.now() - (period === 'week' ? 7 : 30) * 24 * 3600 * 1000) };
  }
  const rows = await GatedProgress.aggregate([
    { $match: match },
    { $group: { _id: { discordId: '$discordId', code: '$code' }, at: { $min: '$revealedAt' } } },
    { $group: { _id: '$_id.discordId', count: { $sum: 1 }, first: { $min: '$at' } } },
    { $sort: { count: -1, first: 1 } }
  ]);
  const top = rows.slice(0, 10).map((r, i) => ({ rank: i + 1, discordId: r._id, count: r.count }));
  let mine = null;
  if (DISCORD_ID_RE.test(me)) {
    const idx = rows.findIndex(r => r._id === me);
    mine = idx >= 0 ? { rank: idx + 1, count: rows[idx].count } : { rank: null, count: 0 };
  }
  res.json({ period, top, mine, totalPeople: rows.length });
});

// Esta conta Discord já completou (e viu o link final) este gated link?
// Usa o mesmo critério que conta nos "unlocked" (revealedAt).
async function hasUnlockedGate(code, discordId) {
  return !!(await GatedProgress.exists({ code, discordId, revealedAt: { $ne: null } }));
}

const DISCORD_ID_RE = /^\d{15,25}$/;

// Estado de uma pessoa num link: já desbloqueou? já deu like? quantos likes tem?
app.get('/api/bot/gated-links/:code/me', botAuth, async (req, res) => {
  const discordId = String(req.query.discordId || '');
  if (!DISCORD_ID_RE.test(discordId)) return res.status(400).json({ error: 'discordId inválido' });
  const code = req.params.code;
  if (!(await GatedLink.exists({ code }))) return res.status(404).json({ error: 'Link não encontrado' });
  const [unlocked, liked, likes] = await Promise.all([
    hasUnlockedGate(code, discordId),
    GatedVote.exists({ code, discordId }),
    GatedVote.countDocuments({ code })
  ]);
  res.json({ unlocked, liked: !!liked, likes });
});

// Like / retirar like (toggle). Só quem completou o link pode dar like.
app.post('/api/bot/gated-links/:code/like', botAuth, async (req, res) => {
  const discordId = String((req.body && req.body.discordId) || '');
  if (!DISCORD_ID_RE.test(discordId)) return res.status(400).json({ error: 'discordId inválido' });
  const code = req.params.code;
  if (!(await GatedLink.exists({ code }))) return res.status(404).json({ error: 'Link não encontrado' });

  const existing = await GatedVote.findOne({ code, discordId });
  if (existing) {
    await GatedVote.deleteOne({ _id: existing._id });
  } else {
    if (!(await hasUnlockedGate(code, discordId))) {
      return res.status(403).json({ error: 'not_unlocked' });
    }
    try { await GatedVote.create({ code, discordId }); } catch (e) { /* clique duplo: já existe */ }
  }
  const likes = await GatedVote.countDocuments({ code });
  res.json({ liked: !existing, likes });
});

// ── Gate Pass: endpoints do bot ─────────────────────────────────
// Estado do passe de uma pessoa (+ tabela de preços)
app.get('/api/bot/gate-pass/:discordId', botAuth, async (req, res) => {
  const discordId = String(req.params.discordId);
  if (!DISCORD_ID_RE.test(discordId)) return res.status(400).json({ error: 'discordId inválido' });
  const [p, link] = await Promise.all([GatePass.findOne({ discordId }).lean(), RobloxLink.findOne({ discordId }).lean()]);
  res.json({ ...gatePassView(p), tiers: GATE_PASS_TIERS, robloxName: link ? link.robloxName : null });
});

// Verifica as compras na Roblox e credita o que for novo
app.post('/api/bot/gate-pass/sync', botAuth, async (req, res) => {
  const discordId = String((req.body && req.body.discordId) || '');
  if (!DISCORD_ID_RE.test(discordId)) return res.status(400).json({ error: 'discordId inválido' });
  const sync = await syncRobloxPasses(discordId);
  const p = await GatePass.findOne({ discordId }).lean();
  res.json({ ...gatePassView(p), tiers: GATE_PASS_TIERS, sync });
});

// 1.º passo: a pessoa diz o nome Roblox → devolvemos um código para pôr na descrição do perfil
app.post('/api/bot/roblox/start', botAuth, async (req, res) => {
  const discordId = String((req.body && req.body.discordId) || '');
  const username = String((req.body && req.body.username) || '').trim();
  if (!DISCORD_ID_RE.test(discordId)) return res.status(400).json({ error: 'discordId inválido' });
  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) return res.status(400).json({ error: 'Invalid Roblox username.' });
  if (await RobloxLink.exists({ discordId })) return res.status(409).json({ error: 'already_linked' });
  try {
    const r = await robloxFetch('https://users.roblox.com/v1/usernames/users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ usernames: [username], excludeBannedUsers: true })
    });
    if (!r.ok) return res.status(502).json({ error: 'Roblox is not answering right now. Try again in a minute.' });
    const u = ((await r.json()).data || [])[0];
    if (!u) return res.status(404).json({ error: 'Roblox user not found.' });
    if (await RobloxLink.exists({ robloxId: u.id })) return res.status(409).json({ error: 'roblox_taken' });
    const code = 'LINK-' + require('crypto').randomBytes(4).toString('hex').toUpperCase();
    await RobloxPending.findOneAndUpdate(
      { discordId },
      { discordId, robloxId: u.id, robloxName: u.name, code, expiresAt: new Date(Date.now() + 15 * 60 * 1000) },
      { upsert: true }
    );
    res.json({ robloxName: u.name, code, expiresInMinutes: 15 });
  } catch (e) {
    res.status(502).json({ error: 'Roblox is not answering right now. Try again in a minute.' });
  }
});

// 2.º passo: confirma que o código está na descrição e liga as contas
app.post('/api/bot/roblox/verify', botAuth, async (req, res) => {
  const discordId = String((req.body && req.body.discordId) || '');
  if (!DISCORD_ID_RE.test(discordId)) return res.status(400).json({ error: 'discordId inválido' });
  const pending = await RobloxPending.findOne({ discordId });
  if (!pending) return res.status(404).json({ error: 'no_pending' });
  try {
    const r = await robloxFetch(`https://users.roblox.com/v1/users/${pending.robloxId}`);
    if (!r.ok) return res.status(502).json({ error: 'Roblox is not answering right now. Try again in a minute.' });
    const desc = String((await r.json()).description || '');
    if (!desc.includes(pending.code)) return res.status(400).json({ error: 'code_not_found', code: pending.code, robloxName: pending.robloxName });
    try {
      await RobloxLink.create({ discordId, robloxId: pending.robloxId, robloxName: pending.robloxName });
    } catch (e) {
      return res.status(409).json({ error: 'roblox_taken' }); // alguém ligou esta conta entretanto
    }
    await RobloxPending.deleteOne({ _id: pending._id });
    const sync = await syncRobloxPasses(discordId);
    const p = await GatePass.findOne({ discordId }).lean();
    res.json({ robloxName: pending.robloxName, ...gatePassView(p), tiers: GATE_PASS_TIERS, sync });
  } catch (e) {
    res.status(502).json({ error: 'Roblox is not answering right now. Try again in a minute.' });
  }
});

// Admin atribui um passe depois de receber o pagamento. robux tem de ser um escalão exato.
// Compras somam-se (2 × 275 = 2 slots); o escalão de 5000 dá acesso a tudo.
app.post('/api/bot/gate-pass/grant', botAuth, async (req, res) => {
  const { discordId, robux, by } = req.body || {};
  if (!DISCORD_ID_RE.test(String(discordId || ''))) return res.status(400).json({ error: 'discordId inválido' });
  const tier = GATE_PASS_TIERS.find(t => t.robux === Number(robux));
  if (!tier) return res.status(400).json({ error: 'Escalão inválido', tiers: GATE_PASS_TIERS });
  const p = await creditGateTier(String(discordId), tier, by);
  res.json({ ...gatePassView(p), tiers: GATE_PASS_TIERS });
});

// Remove o passe todo (engano / reembolso)
app.delete('/api/bot/gate-pass/:discordId', botAuth, async (req, res) => {
  const discordId = String(req.params.discordId);
  if (!DISCORD_ID_RE.test(discordId)) return res.status(400).json({ error: 'discordId inválido' });
  const r = await GatePass.deleteOne({ discordId });
  res.json({ removed: r.deletedCount > 0 });
});

// Marca o link como desbloqueado para esta conta (conta nos "unlocked" e permite likes)
async function revealForPass(link, discordId) {
  const sessionId = 'pass:' + discordId;
  let prog = await GatedProgress.findOne({ code: link.code, sessionId });
  if (!prog) {
    try {
      prog = await GatedProgress.create({ code: link.code, sessionId, discordId, completedSteps: link.steps.length });
    } catch (e) {
      prog = await GatedProgress.findOne({ code: link.code, sessionId });
    }
  }
  if (prog && !prog.revealedAt) {
    prog.revealedAt = new Date();
    prog.completedSteps = link.steps.length;
    prog.discordId = discordId;
    await prog.save();
    await GatedLink.updateOne({ code: link.code }, { $inc: { clicks: 1 } });
  }
}

// Desbloquear sem ads com o passe. Gasta 1 slot (não gasta se já estava desbloqueado
// ou se o passe é ilimitado). Devolve o link final.
app.post('/api/bot/gated-links/:code/premium-unlock', botAuth, async (req, res) => {
  const discordId = String((req.body && req.body.discordId) || '');
  if (!DISCORD_ID_RE.test(discordId)) return res.status(400).json({ error: 'discordId inválido' });
  const code = req.params.code;
  const link = await GatedLink.findOne({ code });
  if (!link) return res.status(404).json({ error: 'Link não encontrado' });

  // Já completou este link (com ads ou com passe): devolve de graça
  if (await hasUnlockedGate(code, discordId)) {
    const p = await GatePass.findOne({ discordId }).lean();
    return res.json({ targetUrl: link.targetUrl, spent: false, ...gatePassView(p) });
  }

  let pass = await GatePass.findOne({ discordId });
  let spent = false;
  if (!(pass && (pass.unlimited || pass.usedCodes.includes(code)))) {
    // gasta 1 slot de forma atómica (sem passar do limite com cliques em paralelo)
    const spendSlot = () => GatePass.findOneAndUpdate(
      { discordId, usedCodes: { $ne: code }, $expr: { $lt: [{ $size: '$usedCodes' }, '$slots'] } },
      { $addToSet: { usedCodes: code } },
      { new: true }
    );
    pass = await spendSlot();
    if (!pass) {
      // Sem slots: talvez tenha acabado de comprar um gamepass → verifica na Roblox e tenta outra vez
      await syncRobloxPasses(discordId);
      const cur2 = await GatePass.findOne({ discordId });
      pass = (cur2 && cur2.unlimited) ? cur2 : await spendSlot();
    }
    if (!pass) {
      const cur = await GatePass.findOne({ discordId }).lean();
      return res.status(403).json({ error: 'no_slots', ...gatePassView(cur), tiers: GATE_PASS_TIERS });
    }
    spent = !pass.unlimited;
  }

  await revealForPass(link, discordId);
  res.json({ targetUrl: link.targetUrl, spent, ...gatePassView(pass) });
});

// Foto pública do link (usada pelo painel do Discord)
app.get('/api/gate/:code/image', async (req, res) => {
  const img = await GatedImage.findOne({ code: req.params.code }).lean();
  if (!img) return res.status(404).send('Not found');
  res.setHeader('Content-Type', img.contentType);
  res.setHeader('Cache-Control', 'public, max-age=86400');
  res.send(img.data.buffer ? Buffer.from(img.data.buffer) : img.data);
});

app.delete('/api/admin/gated-links/:code', adminAuth, async (req, res) => {
  const result = await GatedLink.deleteOne({ code: req.params.code });
  if (result.deletedCount === 0) return res.status(404).json({ error: 'Not found' });
  await GatedImage.deleteOne({ code: req.params.code });
  await GatedVote.deleteMany({ code: req.params.code });
  await GatePass.updateMany({}, { $pull: { usedCodes: req.params.code } }); // devolve o slot
  res.json({ success: true });
});

// ─── Gated Link — página pública e progressão anti-bypass ──────
// Janela de tempo em que um "pending" (cliquei em avançar) ainda é válido
// para ser confirmado quando o Linkvertise redireciona de volta.
const GATE_PENDING_WINDOW_MS = 6 * 60 * 60 * 1000; // 6 horas

async function getOrCreateProgress(code, sessionId, req) {
  let prog = await GatedProgress.findOne({ code, sessionId });
  if (!prog) {
    try {
      prog = await GatedProgress.create({ code, sessionId });
    } catch (e) {
      // corrida rara: outro pedido criou entretanto
      prog = await GatedProgress.findOne({ code, sessionId });
    }
  }
  // If the person has a Discord profile session and this progress isn't
  // linked to an account yet, link it now — this way it shows up on the
  // profile page even if they started the link before logging in.
  if (req && !prog.discordId) {
    const account = await getGateAccount(req);
    if (account) {
      prog.discordId = account.discordId;
      await prog.save();
    }
  }
  return prog;
}

app.get('/api/gate/:code/status', async (req, res) => {
  const link = await GatedLink.findOne({ code: req.params.code }).lean();
  if (!link) return res.status(404).json({ error: 'Link não encontrado' });
  const sessionId = getSession(req, res);
  const prog = await getOrCreateProgress(req.params.code, sessionId, req);
  // Conta com passe (ilimitado, ou slot já gasto neste link) não precisa de passos
  const covered = await gatePassCovers(prog.discordId, req.params.code);
  const d = await getGateDiscounts();
  const ev = d.ev;
  const required = gateRequiredSteps(link, d); // evento / link em destaque pedem menos passos
  res.json({
    label: link.name || link.label,
    totalSteps: required,
    completedSteps: covered ? required : Math.min(prog.completedSteps, required),
    done: covered || prog.completedSteps >= required,
    revealed: !!prog.revealedAt,
    event: ev ? { name: ev.name, endsAt: ev.endsAt, fullSteps: link.steps.length } : null,
    featured: !!(d.feat && d.feat.code === link.code)
  });
});

// O utilizador navega (não fetch) para aqui para avançar para o próximo passo.
// Só deixa avançar para o passo que realmente falta — não dá para saltar.
app.get('/api/gate/:code/step/:n/go', async (req, res) => {
  const link = await GatedLink.findOne({ code: req.params.code }).lean();
  if (!link) return res.status(404).send('Link não encontrado.');
  const n = parseInt(req.params.n, 10);
  const sessionId = getSession(req, res);
  const prog = await getOrCreateProgress(req.params.code, sessionId, req);

  const required = gateRequiredSteps(link, await getGateDiscounts());
  if (!Number.isInteger(n) || n !== prog.completedSteps + 1 || n > required) {
    return res.redirect('/l/' + req.params.code);
  }

  prog.pendingStep = n;
  prog.pendingAt = new Date();
  prog.pendingIp = getClientIp(req);
  prog.updatedAt = new Date();
  await prog.save();

  const step = link.steps[n - 1];
  res.redirect(step.linkvertiseUrl);
});

// Usado pelo gate.html com a Full Script API do Linkvertise: o script do
// Linkvertise é que leva a pessoa para o Linkvertise (sem passar pelo /go),
// por isso o gate.html avisa o servidor com sendBeacon no momento do clique
// para ficar registado o passo pendente (igual ao que o /go faz).
app.post('/api/gate/:code/step/:n/start', async (req, res) => {
  const link = await GatedLink.findOne({ code: req.params.code }).lean();
  if (!link) return res.status(404).end();
  const n = parseInt(req.params.n, 10);
  const sessionId = getSession(req, res);
  const prog = await getOrCreateProgress(req.params.code, sessionId, req);

  const required = gateRequiredSteps(link, await getGateDiscounts());
  if (!Number.isInteger(n) || n !== prog.completedSteps + 1 || n > required) {
    return res.status(409).end();
  }

  prog.pendingStep = n;
  prog.pendingAt = new Date();
  prog.pendingIp = getClientIp(req);
  prog.updatedAt = new Date();
  await prog.save();
  res.status(204).end();
});

// ─── Anti-bypass do Linkvertise ────────────────────────────────
// Quando a pessoa completa os anúncios, o Linkvertise acrescenta ?hash=... ao destino
// (o nosso /confirm). O hash vive 10 s e só pode ser verificado UMA vez, por isso
// ninguém o consegue inventar nem reutilizar: confirma que passou mesmo pelos anúncios.
//   LINKVERTISE_ANTI_BYPASS_TOKEN  (no .env)  → token anti-bypass do painel de publisher
//   Modo (muda-se na página de admin, sem reiniciar):
//     "enforce" → bloqueia quem não tem hash válido (padrão quando há token)
//     "log"     → só regista o que acontece, não bloqueia (para testar)
//     "off"     → não verifica nada
//   LINKVERTISE_ANTI_BYPASS_MODE (no .env, opcional) → modo inicial, até alguém o mudar no admin
const LV_ANTI_BYPASS_TOKEN = process.env.LINKVERTISE_ANTI_BYPASS_TOKEN || '';
const LV_MODES = ['off', 'log', 'enforce'];
const _lvEnvMode = String(process.env.LINKVERTISE_ANTI_BYPASS_MODE || '').toLowerCase();

const gateSettingSchema = new mongoose.Schema({
  key:  { type: String, required: true, unique: true },
  mode: { type: String, default: 'enforce' }
});
const GateSetting = mongoose.model('GateSetting', gateSettingSchema);

// Modo atual: o que está guardado no admin > o do .env > enforce. Sem token → off.
async function getAntiBypassMode() {
  if (!LV_ANTI_BYPASS_TOKEN) return 'off';
  const st = await GateSetting.findOne({ key: 'antibypass' }).lean();
  if (st && LV_MODES.includes(st.mode)) return st.mode;
  return LV_MODES.includes(_lvEnvMode) ? _lvEnvMode : 'enforce';
}

if (LV_ANTI_BYPASS_TOKEN) console.log('[anti-bypass] token carregado; o modo vê-se e muda-se na página de admin.');
else console.warn('[anti-bypass] LINKVERTISE_ANTI_BYPASS_TOKEN não definido: os passos NÃO são verificados com o Linkvertise.');

// Últimas verificações (só em memória) para a página de admin mostrar o que está a acontecer
const lvRecent = [];
function lvRecentPush(entry) {
  lvRecent.unshift({ at: new Date(), ...entry });
  if (lvRecent.length > 50) lvRecent.pop();
}

// Devolve { verdict: true | false | 'error', detail }
async function verifyLinkvertiseHash(hash) {
  if (!/^[A-Za-z0-9_-]{64}$/.test(hash || '')) return { verdict: false, detail: hash ? 'hash com formato inválido' : 'chegou sem hash' };
  if (typeof fetch !== 'function') { console.error('[anti-bypass] Node 18+ é necessário'); return { verdict: 'error', detail: 'Node 18+ é necessário' }; }
  try {
    const url = 'https://publisher.linkvertise.com/api/v1/anti_bypassing' +
      `?token=${encodeURIComponent(LV_ANTI_BYPASS_TOKEN)}&hash=${encodeURIComponent(hash)}`;
    const r = await fetch(url, { method: 'POST', signal: AbortSignal.timeout(8000) });
    const txt = (await r.text()).trim().replace(/^"|"$/g, '');
    // O Linkvertise responde em texto simples (TRUE/FALSE) ou em JSON ({"status":true}).
    let verdict = null;
    if (txt.toUpperCase() === 'TRUE') verdict = true;
    else if (txt.toUpperCase() === 'FALSE') verdict = false;
    else {
      try {
        const j = JSON.parse(txt);
        if (typeof j.status === 'boolean') verdict = j.status;
      } catch {}
    }
    if (verdict === true) return { verdict: true, detail: 'ok' };
    if (verdict === false) return { verdict: false, detail: 'hash não encontrado (inválido, expirado ou já usado)' };
    console.error('[anti-bypass] Resposta inesperada do Linkvertise:', r.status, txt.slice(0, 80)); // ex.: "Invalid token."
    return { verdict: 'error', detail: `Linkvertise respondeu: ${txt.slice(0, 80) || r.status}` };
  } catch (e) {
    console.error('[anti-bypass] Falha a falar com o Linkvertise:', e.message);
    return { verdict: 'error', detail: `sem resposta do Linkvertise (${e.message})` };
  }
}

// Testa o token sem precisar de passar pelos anúncios: com um hash falso, um token certo
// responde FALSE e um token errado responde "Invalid token."
async function testLinkvertiseToken() {
  if (!LV_ANTI_BYPASS_TOKEN) return { ok: false, message: 'Falta LINKVERTISE_ANTI_BYPASS_TOKEN no .env do site.' };
  if (typeof fetch !== 'function') return { ok: false, message: 'O site precisa de Node 18 ou mais recente.' };
  try {
    const url = 'https://publisher.linkvertise.com/api/v1/anti_bypassing' +
      `?token=${encodeURIComponent(LV_ANTI_BYPASS_TOKEN)}&hash=${'0'.repeat(64)}`;
    const r = await fetch(url, { method: 'POST', signal: AbortSignal.timeout(8000) });
    const txt = (await r.text()).trim().replace(/^"|"$/g, '');
    if (txt.toUpperCase() === 'FALSE') return { ok: true, message: 'Token válido: o Linkvertise reconheceu-o.' };
    if (/"status"\s*:\s*false/i.test(txt)) return { ok: true, message: 'Token válido: o Linkvertise reconheceu-o.' };
    if (/invalid token/i.test(txt)) return { ok: false, message: 'Token inválido: o Linkvertise não o reconhece. Confirma o token no painel de publisher e no .env.' };
    return { ok: false, message: `Resposta inesperada do Linkvertise (${r.status}): ${txt.slice(0, 80)}` };
  } catch (e) {
    return { ok: false, message: `Não consegui falar com o Linkvertise: ${e.message}` };
  }
}

// Isto é o URL que deves configurar como destino do Linkvertise em cada passo.
app.get('/api/gate/:code/step/:n/confirm', async (req, res) => {
  const n = parseInt(req.params.n, 10);
  const sessionId = getSession(req, res);
  let prog = await GatedProgress.findOne({ code: req.params.code, sessionId });

  // Safety net: if the cookie didn't survive the round trip to Linkvertise
  // (common on Safari/iOS tracking protection, in-app browsers like
  // Discord/Instagram, or private mode), try to recognize the person by
  // the IP that clicked "Continue" for this code+step, within the valid window.
  if (!prog || prog.pendingStep !== n) {
    const ip = getClientIp(req);
    const fallback = await GatedProgress.findOne({
      code: req.params.code,
      pendingStep: n,
      pendingIp: ip
    }).sort({ pendingAt: -1 });
    if (fallback && fallback.pendingAt && (Date.now() - fallback.pendingAt.getTime()) <= GATE_PENDING_WINDOW_MS) {
      prog = fallback;
      // Re-sync this browser's cookie with the progress we found, so the
      // next steps work normally again.
      res.cookie(SESSION_COOKIE, prog.sessionId, {
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        maxAge: 10 * 365 * 24 * 60 * 60 * 1000
      });
    }
  }

  const fail = (msg) => res.status(403).send(
    `<!doctype html><meta charset="utf-8"><body style="background:#0d0d1a;color:#e8e8ff;font-family:sans-serif;padding:40px;text-align:center">
      <h2>${msg}</h2>
      <p><a href="/l/${req.params.code}" style="color:#7289da">Voltar e tentar novamente</a></p>
    </body>`
  );

  if (!prog) return fail('Sessão não encontrada. Volta a abrir o link.');
  if (prog.pendingStep !== n) return fail('Passo inválido ou fora de ordem.');
  if (!prog.pendingAt || (Date.now() - prog.pendingAt.getTime()) > GATE_PENDING_WINDOW_MS) {
    return fail('Este passo expirou. Volta a tentar.');
  }
  // Verificação de referrer: o Linkvertise deve ter sido a origem do redirect.
  const referer = (req.get('referer') || '').toLowerCase();
  if (referer && !referer.includes('linkvertise') && !referer.includes('link-to.net')) {
    return fail('Não passaste pelo Linkvertise. Usa o botão da página.');
  }

  // Anti-bypass: o Linkvertise tem de confirmar o hash (só funciona uma vez por hash)
  const abMode = await getAntiBypassMode();
  if (abMode !== 'off') {
    const hashParam = String(req.query.hash || '');
    const v = await verifyLinkvertiseHash(hashParam);
    lvRecentPush({ code: req.params.code, step: n, hasHash: !!hashParam, verdict: v.verdict, detail: v.detail, mode: abMode });
    console.log(`[anti-bypass] code=${req.params.code} step=${n} hash=${hashParam ? 'sim' : 'nao'} resultado=${v.verdict} (${v.detail}) modo=${abMode}`);
    if (abMode === 'enforce' && v.verdict !== true) {
      return fail(v.verdict === 'error'
        ? 'Não foi possível validar o Linkvertise agora. Volta a tentar este passo.'
        : 'Não passaste pelos anúncios do Linkvertise. Usa o botão da página e completa o passo.');
    }
  }

  prog.completedSteps = Math.max(prog.completedSteps, n);
  prog.pendingStep = null;
  prog.pendingAt = null;
  prog.updatedAt = new Date();
  await prog.save();

  res.redirect('/l/' + req.params.code);
});

app.get('/api/gate/:code/reveal', async (req, res) => {
  const link = await GatedLink.findOne({ code: req.params.code });
  if (!link) return res.status(404).json({ error: 'Link não encontrado' });
  const sessionId = getSession(req, res);
  const prog = await getOrCreateProgress(req.params.code, sessionId, req);
  const covered = await gatePassCovers(prog.discordId, req.params.code);
  const requiredNow = gateRequiredSteps(link, await getGateDiscounts());
  if (!covered && prog.completedSteps < requiredNow) {
    return res.status(403).json({ error: 'Ainda faltam passos' });
  }
  if (!prog.revealedAt) {
    prog.revealedAt = new Date();
    await prog.save();
    link.clicks += 1;
    await link.save();
  }
  res.json({ targetUrl: link.targetUrl });
});

app.get('/l/:code', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'gate.html'));
});


// ════════════════════════════════════════════════════════════════
// ─── PARTNER MATCH ────────────────────────────────────────────
// ════════════════════════════════════════════════════════════════

const DISCORD_CLIENT_ID     = process.env.DISCORD_CLIENT_ID     || '';
const DISCORD_CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET || '';
const SITE_URL              = process.env.SITE_URL || 'http://localhost:3000';
const DISCORD_REDIRECT      = `${SITE_URL}/api/partner/auth/callback`;

// ─── Gate Account — Discord login and progress profile ────
const GATE_DISCORD_REDIRECT = `${SITE_URL}/api/gateauth/callback`;

app.get('/api/gateauth/discord', (req, res) => {
  if (!DISCORD_CLIENT_ID) return res.status(500).send('Discord OAuth not configured');
  // ?from=CODE — if you came from a specific gated link, go back there after login
  const from = (req.query.from || '').toString().trim().slice(0, 32);
  const params = new URLSearchParams({
    client_id: DISCORD_CLIENT_ID,
    redirect_uri: GATE_DISCORD_REDIRECT,
    response_type: 'code',
    scope: 'identify',
    ...(from ? { state: from } : {})
  });
  res.redirect(`https://discord.com/oauth2/authorize?${params}`);
});

app.get('/api/gateauth/callback', async (req, res) => {
  const { code, error, state } = req.query;
  if (error || !code) return res.redirect('/profile?auth=error');
  try {
    const tokens = await discordTokenExchange(code, GATE_DISCORD_REDIRECT);
    if (tokens.error) return res.redirect('/profile?auth=error');
    const profile = await discordGetUser(tokens.access_token);
    if (!profile.id) return res.redirect('/profile?auth=error');
    const avatarUrl = profile.avatar
      ? `https://cdn.discordapp.com/avatars/${profile.id}/${profile.avatar}.png?size=128`
      : `https://cdn.discordapp.com/embed/avatars/${(parseInt(profile.id) >> 22) % 6}.png`;

    let account = await GateAccount.findOne({ discordId: profile.id });
    if (!account) {
      account = await GateAccount.create({
        discordId: profile.id,
        discordTag: profile.username || profile.global_name || 'User',
        avatar: avatarUrl
      });
    } else {
      account.avatar = avatarUrl;
      account.discordTag = profile.username || profile.global_name || account.discordTag;
    }
    account.sessionToken = uuidv4() + '-' + uuidv4();
    account.lastSeen = new Date();
    await account.save();

    // Link any anonymous progress already made on this browser (rbxl_sid
    // cookie) to the Discord account, so nothing you'd already started is lost.
    const anonSid = req.cookies && req.cookies[SESSION_COOKIE];
    if (anonSid) {
      await GatedProgress.updateMany(
        { sessionId: anonSid, discordId: null },
        { discordId: profile.id }
      );
    }

    res.cookie(GATE_TOKEN_COOKIE, account.sessionToken, {
      httpOnly: true, secure: true, sameSite: 'lax',
      maxAge: 365 * 24 * 60 * 60 * 1000 // 1 year
    });

    const from = (state || '').toString().trim();
    if (from === '__lv__') return res.redirect('/linkvertise');
    res.redirect(from ? `/l/${from}` : '/profile');
  } catch (e) {
    console.error('Gate Discord OAuth error:', e.message);
    res.redirect('/profile?auth=error');
  }
});

app.get('/api/gateauth/me', async (req, res) => {
  const account = await requireGateAccount(req, res); if (!account) return;
  res.json({ discordId: account.discordId, discordTag: account.discordTag, avatar: account.avatar });
});

app.post('/api/gateauth/logout', (req, res) => {
  res.clearCookie(GATE_TOKEN_COOKIE);
  res.json({ ok: true });
});

// Lists the links this person has already started and their progress on each.
app.get('/api/gateauth/progress', async (req, res) => {
  const account = await requireGateAccount(req, res); if (!account) return;
  const progresses = await GatedProgress.find({ discordId: account.discordId }).sort({ updatedAt: -1 }).lean();
  if (progresses.length === 0) return res.json([]);
  const codes = progresses.map(p => p.code);
  const links = await GatedLink.find({ code: { $in: codes } }).lean();
  const linkByCode = Object.fromEntries(links.map(l => [l.code, l]));
  const d = await getGateDiscounts();
  const out = progresses
    .filter(p => linkByCode[p.code])
    .map(p => {
      const link = linkByCode[p.code];
      const required = gateRequiredSteps(link, d);
      return {
        code: p.code,
        label: link.name || link.label || '',
        totalSteps: required,
        completedSteps: Math.min(p.completedSteps, required),
        done: p.completedSteps >= required,
        revealed: !!p.revealedAt,
        updatedAt: p.updatedAt
      };
    });
  res.json(out);
});

// ─── Linkvertise Gen — gerador rápido em /linkvertise (exige login Discord) ──
// Gera o link monetizado no servidor (para poder ficar associado a quem o pediu)
// e grava um registo para o admin conseguir ver quem gerou o quê.
app.post('/api/linkvertise/generate', async (req, res) => {
  const account = await requireGateAccount(req, res); if (!account) return;

  let url = (req.body && req.body.url || '').toString().trim();
  if (!url) return res.status(400).json({ error: 'Introduz um link válido.' });
  if (!/^https?:\/\//i.test(url)) url = 'https://' + url;
  try { new URL(url); } catch { return res.status(400).json({ error: 'Introduz um link válido.' }); }

  const random = Math.random() * 1000;
  const encoded = Buffer.from(encodeURI(url), 'utf8').toString('base64');
  const generatedUrl = `https://link-to.net/${LINKVERTISE_ID}/${random}/dynamic?r=${encoded}`;

  await LinkvertiseGen.create({
    discordId: account.discordId,
    discordTag: account.discordTag,
    originalUrl: url,
    generatedUrl
  });

  res.json({ link: generatedUrl });
});

// Histórico recente (apenas do próprio utilizador) para mostrar na página.
app.get('/api/linkvertise/history', async (req, res) => {
  const account = await requireGateAccount(req, res); if (!account) return;
  const items = await LinkvertiseGen.find({ discordId: account.discordId })
    .sort({ createdAt: -1 }).limit(10).lean();
  res.json(items.map(i => ({ original: i.originalUrl, link: i.generatedUrl, at: i.createdAt })));
});

// ─── Admin: Linkvertise Gen — quem gerou o quê e quantos ────────
app.get('/api/admin/linkvertise', adminAuth, async (req, res) => {
  const items = await LinkvertiseGen.find().sort({ createdAt: -1 }).limit(1000).lean();
  const byUser = {};
  for (const it of items) {
    if (!byUser[it.discordId]) {
      byUser[it.discordId] = { discordId: it.discordId, discordTag: it.discordTag, count: 0 };
    }
    byUser[it.discordId].discordTag = it.discordTag || byUser[it.discordId].discordTag;
    byUser[it.discordId].count++;
  }
  res.json({
    total: items.length,
    users: Object.values(byUser).sort((a, b) => b.count - a.count),
    items
  });
});

// ── Admin: anti-bypass (modo, teste do token, últimas verificações) ──
app.get('/api/admin/anti-bypass', adminAuth, async (req, res) => {
  const recent = lvRecent.slice(0, 30);
  res.json({
    tokenSet: !!LV_ANTI_BYPASS_TOKEN,
    mode: await getAntiBypassMode(),
    recent,
    counts: {
      ok: lvRecent.filter(e => e.verdict === true).length,
      blocked: lvRecent.filter(e => e.verdict === false).length,
      error: lvRecent.filter(e => e.verdict === 'error').length
    }
  });
});

app.post('/api/admin/anti-bypass', adminAuth, async (req, res) => {
  const mode = String((req.body && req.body.mode) || '');
  if (!LV_MODES.includes(mode)) return res.status(400).json({ error: 'Modo inválido.' });
  if (mode !== 'off' && !LV_ANTI_BYPASS_TOKEN) return res.status(400).json({ error: 'Falta LINKVERTISE_ANTI_BYPASS_TOKEN no .env do site.' });
  await GateSetting.findOneAndUpdate({ key: 'antibypass' }, { key: 'antibypass', mode }, { upsert: true });
  res.json({ mode });
});

app.post('/api/admin/anti-bypass/test', adminAuth, async (req, res) => {
  res.json(await testLinkvertiseToken());
});

// ── Admin: unlocks por pessoa ───────────────────────────────────
// Lista de pessoas com quantos links já desbloquearam (1 por link; só links que ainda existem).
app.get('/api/admin/gate-unlocks', adminAuth, async (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  const codes = (await GatedLink.find().select('code').lean()).map(l => l.code);
  const rows = await GatedProgress.aggregate([
    { $match: { code: { $in: codes }, discordId: { $nin: [null, ''] }, revealedAt: { $ne: null } } },
    { $group: { _id: { discordId: '$discordId', code: '$code' }, at: { $min: '$revealedAt' } } },
    { $group: { _id: '$_id.discordId', count: { $sum: 1 }, last: { $max: '$at' } } },
    { $sort: { count: -1, last: -1 } }
  ]);
  const accounts = await GateAccount.find({ discordId: { $in: rows.map(r => r._id) } }).select('discordId discordTag').lean();
  const tagById = Object.fromEntries(accounts.map(a => [a.discordId, a.discordTag || '']));
  let people = rows.map(r => ({ discordId: r._id, discordTag: tagById[r._id] || '', count: r.count, last: r.last }));
  if (q) people = people.filter(p => p.discordId.includes(q) || p.discordTag.toLowerCase().includes(q));
  res.json({ totalLinks: codes.length, totalPeople: rows.length, people: people.slice(0, 200) });
});

// Detalhe de uma pessoa: que links desbloqueou, quando e como (anúncios ou passe).
app.get('/api/admin/gate-unlocks/:discordId', adminAuth, async (req, res) => {
  const discordId = String(req.params.discordId);
  if (!DISCORD_ID_RE.test(discordId)) return res.status(400).json({ error: 'ID de Discord inválido.' });
  const [progress, links, account, pass, roblox] = await Promise.all([
    GatedProgress.find({ discordId, revealedAt: { $ne: null } }).select('code sessionId revealedAt').lean(),
    GatedLink.find().select('code name label').lean(),
    GateAccount.findOne({ discordId }).select('discordTag').lean(),
    GatePass.findOne({ discordId }).lean(),
    RobloxLink.findOne({ discordId }).select('robloxName').lean()
  ]);
  const nameByCode = Object.fromEntries(links.map(l => [l.code, l.name || l.label || l.code]));
  const byCode = {};
  for (const p of progress) {
    if (!nameByCode[p.code]) continue; // link já apagado
    const viaPass = String(p.sessionId || '').startsWith('pass:');
    const cur = byCode[p.code];
    if (!cur) byCode[p.code] = { code: p.code, name: nameByCode[p.code], at: p.revealedAt, via: viaPass ? 'pass' : 'ads' };
    else {
      if (p.revealedAt < cur.at) cur.at = p.revealedAt;
      if (!viaPass) cur.via = 'ads'; // se também completou pelos anúncios, conta como anúncios
    }
  }
  const unlocked = Object.values(byCode).sort((a, b) => b.at - a.at);
  res.json({
    discordId,
    discordTag: account ? account.discordTag : '',
    totalLinks: links.length,
    count: unlocked.length,
    unlocked,
    pass: gatePassView(pass),
    robloxName: roblox ? roblox.robloxName : null
  });
});

app.get('/profile', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'profile.html'));
});

// ── Helpers ──────────────────────────────────────────────────
function pChatId(a, b) { return [a, b].sort().join('_'); }
function todayStr()    { return new Date().toISOString().slice(0, 10); }

// Returns true if the user currently has an active premium subscription.
function isPremiumActive(u) {
  if (!u || !u.isPremium) return false;
  if (!u.premiumUntil) return false;
  return new Date(u.premiumUntil) > new Date();
}

// Send a Discord DM — silently swallows errors (DMs closed, user not found).
// Queue a DM notification to be sent by bot.js (which has the Discord client).
// Only queues if the target user is an active premium subscriber.
async function queuePremiumNotif(targetUser, type, text) {
  if (!isPremiumActive(targetUser) || !targetUser.discordId) return;
  await PremiumNotif.create({ discordId: targetUser.discordId, type, text });
}

function publicPU(u, selfId) {
  const isSelf = u.id === selfId;
  const resolvedAvatar = (u.avatarChoice === 'roblox' && u.robloxAvatar) ? u.robloxAvatar : u.avatar;
  return {
    id: u.id, displayName: u.displayName,
    avatar: resolvedAvatar, discordTag: u.discordTag,
    robloxUsername: u.robloxUsername, bio: u.bio,
    age: u.age, gender: u.gender, platform: u.platform,
    avatarChoice: u.avatarChoice, hasRobloxAvatar: !!u.robloxAvatar,
    lastSeen: u.lastSeen, isSelf,
    isPremium: isPremiumActive(u),
    ...(isSelf ? { inviteCode: u.inviteCode, invitedCount: u.invitedCount || 0, discordAvatar: u.avatar, robloxAvatarUrl: u.robloxAvatar || '' } : {})
  };
}

async function requirePU(req, res) {
  const token = req.headers['x-partner-token'] || (req.cookies && req.cookies['pm_token']) || '';
  if (!token) { res.status(401).json({ error: 'Not logged in' }); return null; }
  let user = await PartnerUser.findOne({ sessionToken: token });
  if (!user) {
    user = await PartnerUser.findOne({ id: token });
    if (user) {
      user.sessionToken = uuidv4() + '-' + uuidv4();
      await user.save();
    }
  }
  if (!user) { res.status(401).json({ error: 'Session expired' }); return null; }
  // Só atualiza lastSeen se já passou mais de 1 minuto desde a última atualização —
  // evita uma escrita no Atlas em cada pedido do utilizador (o chat faz pedidos de 4 em 4s)
  const umMinuto = 60 * 1000;
  if (!user.lastSeen || (Date.now() - new Date(user.lastSeen).getTime()) > umMinuto) {
    await PartnerUser.updateOne({ _id: user._id }, { lastSeen: new Date() });
  }
  return user;
}

// Same as requirePU but also blocks incomplete profiles from using protected features
async function requirePUComplete(req, res) {
  const user = await requirePU(req, res);
  if (!user) return null;
  if (!user.displayName || !user.age || !user.gender || !user.platform) {
    res.status(403).json({ error: 'Profile incomplete. Please complete your profile first.' });
    return null;
  }
  if (user.age < 18) {
    res.status(403).json({ error: 'You must be 18 or older to use Partner Match.' });
    return null;
  }
  return user;
}

// ── Discord HTTP helper with rate-limit-aware retry ────────────
// Discord sometimes returns a *global* rate limit block (code: 0,
// "You are being blocked from accessing our API temporarily due to
// exceeding global rate limits"). This is stricter than a normal 429 on
// a single route — it usually means the outbound IP (shared on platforms
// like Render) has sent too many requests recently. We respect
// Retry-After / retry_after and back off instead of failing immediately,
// and we log the rate-limit headers so this is easy to diagnose if it
// keeps happening.
//
// REQUEST_TIMEOUT_MS: hard cap per outbound call to Discord. Without this,
// if Discord's servers never respond, the request hangs forever and the
// user is left staring at an infinite spinner on the Discord authorize
// page — so we always bail out and reject after this many ms.
const DISCORD_REQUEST_TIMEOUT_MS = 8000;
// Cap on total time we're willing to make the *user's browser* wait during
// the interactive login redirect before giving up and showing the error
// page. Keeps retries useful for short blips without turning a login click
// into a multi-minute hang.
const DISCORD_MAX_TOTAL_WAIT_MS = 12000;

function discordRequest(options, body) {
  return new Promise((resolve, reject) => {
    const req2 = https.request(options, r => {
      let d = '';
      r.on('data', c => d += c);
      r.on('end', () => {
        let parsed;
        try { parsed = JSON.parse(d); } catch (e) { parsed = { parseError: true, raw: d }; }
        resolve({
          statusCode: r.statusCode,
          headers: r.headers,
          body: parsed
        });
      });
    });
    req2.on('error', reject);
    req2.setTimeout(DISCORD_REQUEST_TIMEOUT_MS, () => {
      req2.destroy(new Error(`discord request timed out after ${DISCORD_REQUEST_TIMEOUT_MS}ms`));
    });
    if (body) req2.write(body);
    req2.end();
  });
}

async function discordRequestWithRetry(options, body, maxAttempts) {
  maxAttempts = maxAttempts || 3;
  let lastResult;
  let elapsedWaitMs = 0;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    let result;
    try {
      result = await discordRequest(options, body);
    } catch (e) {
      console.error(`[partner-auth] discord request error (attempt ${attempt}/${maxAttempts}):`, e.message);
      if (attempt === maxAttempts) throw e;
      continue; // move straight to next attempt, no extra wait on network/timeout errors
    }
    lastResult = result;

    const isRateLimited = result.statusCode === 429 ||
      (result.body && (result.body.global === true || result.body.code === 0));

    if (!isRateLimited) return result;

    // Figure out how long Discord wants us to wait, from whichever
    // field is present. Fall back to capped exponential backoff.
    const retryAfterHeader = parseFloat(result.headers && result.headers['retry-after']);
    const retryAfterBody = result.body && typeof result.body.retry_after === 'number'
      ? result.body.retry_after
      : null;
    let waitSeconds = !isNaN(retryAfterHeader) ? retryAfterHeader
      : (retryAfterBody !== null ? retryAfterBody
      : Math.min(2 ** attempt, 30));

    console.error(
      `[partner-auth] discord rate limited (attempt ${attempt}/${maxAttempts}) — ` +
      `status: ${result.statusCode}, wants ${waitSeconds}s, ` +
      `headers: { retry-after: ${result.headers && result.headers['retry-after']}, ` +
      `x-ratelimit-remaining: ${result.headers && result.headers['x-ratelimit-remaining']}, ` +
      `x-ratelimit-reset-after: ${result.headers && result.headers['x-ratelimit-reset-after']}, ` +
      `cf-ray: ${result.headers && result.headers['cf-ray']} }, body: ${JSON.stringify(result.body)}`
    );

    // Don't let the user's browser hang forever waiting on a redirect.
    // If honoring the full wait would blow our total time budget, stop
    // retrying now and let the caller fail fast with a clear error
    // instead of leaving the Discord authorize page spinning.
    const remainingBudgetMs = DISCORD_MAX_TOTAL_WAIT_MS - elapsedWaitMs;
    if (remainingBudgetMs <= 0) {
      console.error('[partner-auth] giving up on retries — time budget exhausted, failing fast');
      return result;
    }
    const actualWaitMs = Math.min(waitSeconds * 1000, remainingBudgetMs);

    if (attempt < maxAttempts) {
      await new Promise(r => setTimeout(r, actualWaitMs));
      elapsedWaitMs += actualWaitMs;
    }
  }
  return lastResult;
}

// Exchange Discord code for access token
async function discordTokenExchange(code, redirectUri) {
  const body = new URLSearchParams({
    client_id: DISCORD_CLIENT_ID, client_secret: DISCORD_CLIENT_SECRET,
    grant_type: 'authorization_code', code, redirect_uri: redirectUri || DISCORD_REDIRECT
  }).toString();
  const result = await discordRequestWithRetry({
    hostname: 'discord.com', path: '/api/oauth2/token', method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Content-Length': Buffer.byteLength(body),
      'User-Agent': `RBXLSkinGallery/1.0 (${SITE_URL})`
    }
  }, body);
  return result.body;
}

// Fetch Discord user profile
async function discordGetUser(accessToken) {
  const result = await discordRequestWithRetry({
    hostname: 'discord.com', path: '/api/users/@me', method: 'GET',
    headers: {
      'Authorization': `Bearer ${accessToken}`,
      'User-Agent': `RBXLSkinGallery/1.0 (${SITE_URL})`
    }
  });
  return result.body;
}

// ── Auth: Discord OAuth2 ─────────────────────────────────────
// Step 1: redirect to Discord
app.get('/api/partner/auth/discord', (req, res) => {
  if (!DISCORD_CLIENT_ID) return res.status(500).send('Discord OAuth not configured');
  const ref = (req.query.ref || '').toString().trim().toUpperCase().slice(0, 12);
  const params = new URLSearchParams({
    client_id: DISCORD_CLIENT_ID,
    redirect_uri: DISCORD_REDIRECT,
    response_type: 'code',
    scope: 'identify',   // only needs basic profile, no email, no guilds
    ...(ref ? { state: ref } : {})
  });
  res.redirect(`https://discord.com/oauth2/authorize?${params}`);
});

// Step 2: Discord redirects back here with ?code=
app.get('/api/partner/auth/callback', async (req, res) => {
  const { code, error, state } = req.query;
  if (error || !code) return res.redirect('/partner?auth=error');
  try {
    const tokens  = await discordTokenExchange(code);
    if (tokens.error) return res.redirect('/partner?auth=error');
    const profile = await discordGetUser(tokens.access_token);
    if (!profile.id) return res.redirect('/partner?auth=error');
    const avatarUrl = profile.avatar
      ? `https://cdn.discordapp.com/avatars/${profile.id}/${profile.avatar}.png?size=128`
      : `https://cdn.discordapp.com/embed/avatars/${(parseInt(profile.id) >> 22) % 6}.png`;
    let user = await PartnerUser.findOne({ discordId: profile.id });
    const isNew = !user;
    if (!user) {
      let inviteCode; let attempts = 0;
      do { inviteCode = generateInviteCode(); attempts++; }
      while (attempts < 5 && await PartnerUser.exists({ inviteCode }));
      user = await PartnerUser.create({
        id: generateId(), discordId: profile.id,
        discordTag: profile.username || profile.global_name || 'User',
        displayName: profile.global_name || profile.username || '',
        avatar: avatarUrl, inviteCode
      });
      // Credit whoever referred this new user (+10 request credits), once —
      // guarded against throwaway-account farming.
      const refCode = (state || '').toString().trim().toUpperCase();
      if (refCode) {
        const referrer = await PartnerUser.findOne({ inviteCode: refCode });
        if (referrer && referrer.id !== user.id) {
          const ip = getClientIp(req);

          // Reject brand-new Discord accounts (created within DISCORD_MIN_ACCOUNT_AGE_MS) —
          // throwaway accounts made purely to farm invite credits are almost
          // always created right before use.
          const accountCreatedAt = discordIdToTimestamp(profile.id);
          const isTooNew = accountCreatedAt && (Date.now() - accountCreatedAt) < DISCORD_MIN_ACCOUNT_AGE_MS;

          // Same network already redeemed this ref code for a different account?
          const alreadyFromIp = await PartnerInviteRedemption.findOne({ refCode, ip });

          // Daily cap on credited invites per referrer.
          const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
          const recentForReferrer = await PartnerInviteRedemption.countDocuments({
            inviterId: referrer.id, createdAt: { $gte: since }
          });

          if (!isTooNew && !alreadyFromIp && recentForReferrer < MAX_CREDITED_INVITES_PER_DAY) {
            await PartnerUser.updateOne({ id: referrer.id }, { $inc: { requestCredits: 10, invitedCount: 1 } });
            await PartnerInviteRedemption.create({ refCode, ip, discordId: profile.id, inviterId: referrer.id });
          }
        }
      }
    } else {
      // Refresh avatar and tag on each login
      user.avatar = avatarUrl;
      user.discordTag = profile.username || profile.global_name || user.discordTag;
      if (!user.inviteCode) {
        let inviteCode; let attempts = 0;
        do { inviteCode = generateInviteCode(); attempts++; }
        while (attempts < 5 && await PartnerUser.exists({ inviteCode }));
        user.inviteCode = inviteCode;
      }
      await user.save();
    }
    // Persist the partner token in a long-lived cookie so the user stays
    // logged in across browser restarts without re-authorising with Discord.
    // Geramos um sessionToken aleatório novo em cada login — assim o id público
    // do utilizador nunca viaja no cookie nem no URL.
    user.sessionToken = uuidv4() + '-' + uuidv4();
    await user.save();
    res.cookie('pm_token', user.sessionToken, {
      httpOnly: true, secure: true, sameSite: 'lax',
      maxAge: 365 * 24 * 60 * 60 * 1000 // 1 year
    });
    // Redirect to partner page — token no URL é o sessionToken, não o id público
    res.redirect(`/partner?token=${user.sessionToken}&new=${isNew ? '1' : '0'}`);
  } catch (e) {
    console.error('Discord OAuth error:', e.message);
    res.redirect('/partner?auth=error');
  }
});


// ── Session restore ────────────────────────────────────────────
// Called on page load — returns the token from the cookie so the
// frontend can restore the session without a new Discord login.
app.get('/api/partner/session', async (req, res) => {
  const token = req.cookies && req.cookies['pm_token'];
  if (!token) return res.status(401).json({ error: 'No session' });
  // Procurar pelo sessionToken — ou pelo id (retrocompatibilidade para sessões antigas)
  let user = await PartnerUser.findOne({ sessionToken: token }).lean();
  if (!user) user = await PartnerUser.findOne({ id: token }).lean();
  if (!user) return res.status(401).json({ error: 'Session expired' });
  res.json({ token: user.sessionToken || user.id });
});
// ── Profile ───────────────────────────────────────────────────
app.get('/api/partner/me', async (req, res) => {
  const user = await requirePU(req, res); if (!user) return;
  res.json({
    ...publicPU(user, user.id), email: user.email, requestCredits: user.requestCredits, requestsToday: user.requestsToday, premiumUntil: user.premiumUntil || null,
    filters: { gender: user.filterGender || '', minAge: user.filterMinAge ?? null, maxAge: user.filterMaxAge ?? null, platform: user.filterPlatform || '' },
  });
});

app.patch('/api/partner/me', async (req, res) => {
  const user = await requirePU(req, res); if (!user) return;
  const { displayName, robloxUsername, bio, age, gender, platform, avatarChoice } = req.body;
  if (displayName  !== undefined) user.displayName    = displayName.trim().slice(0, 30);
  if (bio          !== undefined) user.bio            = bio.trim().slice(0, 200);
  if (age          !== undefined) user.age            = Math.min(99, Math.max(18, parseInt(age) || 18));
  if (gender       !== undefined) user.gender         = gender.trim().slice(0, 20);
  if (platform     !== undefined) {
    if (!['', 'mobile', 'pc', 'both'].includes(platform)) return res.status(400).json({ error: 'Invalid platform value' });
    user.platform = platform;
  }
  if (robloxUsername !== undefined) {
    const trimmed = robloxUsername.trim().slice(0, 20);
    if (trimmed !== user.robloxUsername) {
      user.robloxUsername = trimmed;
      user.robloxAvatar = '';
      if (trimmed) {
        try {
          const rid = await getRobloxUserId(trimmed);
          if (rid) user.robloxAvatar = await getRobloxAvatarUrl(rid) || '';
        } catch (e) { /* ignore lookup failure, keep robloxAvatar empty */ }
      }
      if (!user.robloxAvatar && user.avatarChoice === 'roblox') user.avatarChoice = 'discord';
    }
  }
  if (avatarChoice !== undefined && ['discord','roblox'].includes(avatarChoice)) {
    if (avatarChoice === 'roblox' && !user.robloxAvatar) {
      return res.status(400).json({ error: 'Set a valid Roblox username first to use its avatar' });
    }
    user.avatarChoice = avatarChoice;
  }
  await user.save();
  res.json({ ok: true, ...publicPU(user, user.id) });
});

// PATCH /api/partner/filters — set discovery filters (gender/age/platform).
// [Premium] Free users get a 403; the frontend hides the UI for them too,
// but this is enforced server-side regardless.
app.patch('/api/partner/filters', async (req, res) => {
  const user = await requirePUComplete(req, res); if (!user) return;
  if (!isPremiumActive(user)) {
    return res.status(403).json({ error: 'Discovery filters are a Premium perk.' });
  }
  const { gender, minAge, maxAge, platform } = req.body;

  if (gender !== undefined) user.filterGender = (gender || '').trim().slice(0, 20);

  if (platform !== undefined) {
    if (!['', 'mobile', 'pc', 'both'].includes(platform)) return res.status(400).json({ error: 'Invalid platform value' });
    user.filterPlatform = platform;
  }

  const clampAge = v => Math.min(99, Math.max(18, parseInt(v)));
  if (minAge !== undefined) user.filterMinAge = (minAge === null || minAge === '') ? null : clampAge(minAge);
  if (maxAge !== undefined) user.filterMaxAge = (maxAge === null || maxAge === '') ? null : clampAge(maxAge);

  if (user.filterMinAge != null && user.filterMaxAge != null && user.filterMinAge > user.filterMaxAge) {
    return res.status(400).json({ error: '"Min age" can\'t be greater than "max age".' });
  }

  await user.save();
  res.json({
    ok: true,
    filters: { gender: user.filterGender || '', minAge: user.filterMinAge ?? null, maxAge: user.filterMaxAge ?? null, platform: user.filterPlatform || '' },
  });
});

// ── Discover ─────────────────────────────────────────────────
app.get('/api/partner/discover', async (req, res) => {
  const user = await requirePUComplete(req, res); if (!user) return;
  const interactions = await PartnerRequest.find(
    { $or: [{ fromId: user.id }, { toId: user.id }] }, 'fromId toId'
  ).lean();
  const seenIds = new Set([user.id]);
  interactions.forEach(r => { seenIds.add(r.fromId); seenIds.add(r.toId); });
  // Fetch candidates — premium users are boosted to the top and appear
  // roughly 3x more often by being duplicated in the list before shuffle.
  const now = new Date();

  const query = { id: { $nin: [...seenIds] }, displayName: { $ne: '' } };

  // Discovery filters — premium perk only.
  if (isPremiumActive(user)) {
    if (user.filterGender) query.gender = user.filterGender;
    if (user.filterPlatform) {
      // Someone who plays "both" still counts as a match for a mobile-only
      // or pc-only filter; only an exact "both" filter needs an exact match.
      query.platform = user.filterPlatform === 'both' ? 'both' : { $in: [user.filterPlatform, 'both'] };
    }
    const ageFilter = {};
    if (user.filterMinAge != null) ageFilter.$gte = user.filterMinAge;
    if (user.filterMaxAge != null) ageFilter.$lte = user.filterMaxAge;
    if (Object.keys(ageFilter).length) query.age = ageFilter;
  }

  const candidates = await PartnerUser.find(query).sort({ lastSeen: -1 }).limit(200).lean();

  const premium = candidates.filter(u => u.isPremium && u.premiumUntil && new Date(u.premiumUntil) > now);
  const regular = candidates.filter(u => !u.isPremium || !u.premiumUntil || new Date(u.premiumUntil) <= now);

  // Premium users appear 3x in the pool so they surface more often,
  // then the whole list is shuffled so it doesn't feel static.
  const pool = [...premium, ...premium, ...premium, ...regular]
    .sort(() => Math.random() - 0.5)
    .slice(0, 100);

  // Always put at least one premium user at the very top if available
  if (premium.length > 0 && pool[0] && !isPremiumActive(pool[0])) {
    const idx = pool.findIndex(u => isPremiumActive(u));
    if (idx > 0) { const p = pool.splice(idx, 1)[0]; pool.unshift(p); }
  }

  res.json(pool.map(u => publicPU(u, user.id)));
});

// ── Requests ─────────────────────────────────────────────────
app.post('/api/partner/request', async (req, res) => {
  const user = await requirePUComplete(req, res); if (!user) return;
  const { toId } = req.body;
  if (!toId || toId === user.id) return res.status(400).json({ error: 'Invalid target' });
  const target = await PartnerUser.findOne({ id: toId });
  if (!target) return res.status(404).json({ error: 'User not found' });
  const existing = await PartnerRequest.findOne({ fromId: user.id, toId, status: { $in: ['pending','accepted'] } });
  if (existing) return res.status(409).json({ error: 'Request already sent or accepted' });
  // Reset daily counter if new day
  const today = todayStr();
  if (user.requestsReset !== today) { user.requestsToday = 0; user.requestsReset = today; }
  // Premium users have unlimited credits — skip the check entirely
  if (!isPremiumActive(user)) {
    const creditsLeft = user.requestCredits - user.requestsToday;
    if (creditsLeft <= 0) return res.status(429).json({ error: 'No request credits left today', creditsLeft: 0 });
    user.requestsToday += 1;
    await user.save();
  }
  const request = await PartnerRequest.create({ id: generateId(), fromId: user.id, toId });
  // Notify the recipient via Discord DM if they are premium
  queuePremiumNotif(target, 'request_received',
    `💌 **${user.displayName}** sent you a partner request!\n` +
    `Go to the 📬 **Inbox** tab on the site to accept or decline:\nhttps://rbxl-skin-gallery.onrender.com/partner`
  ).catch(() => {});
  // creditsLeft is null for premium users to signal "unlimited" to the frontend
  const creditsLeft = isPremiumActive(user) ? null : (user.requestCredits - user.requestsToday);
  res.json({ ok: true, requestId: request.id, creditsLeft });
});

app.get('/api/partner/requests/inbox', async (req, res) => {
  const user = await requirePUComplete(req, res); if (!user) return;
  const requests = await PartnerRequest.find({ toId: user.id, status: 'pending' }).sort({ createdAt: -1 }).lean();
  const senders = await PartnerUser.find({ id: { $in: requests.map(r => r.fromId) } }).lean();
  const sMap = {}; senders.forEach(u => { sMap[u.id] = u; });
  res.json(requests.map(r => ({ id: r.id, createdAt: r.createdAt, from: sMap[r.fromId] ? publicPU(sMap[r.fromId], user.id) : null })));
});

app.post('/api/partner/request/:id/respond', async (req, res) => {
  const user = await requirePUComplete(req, res); if (!user) return;
  const { accept } = req.body;
  const request = await PartnerRequest.findOne({ id: req.params.id, toId: user.id, status: 'pending' });
  if (!request) return res.status(404).json({ error: 'Request not found or already responded' });
  request.status = accept ? 'accepted' : 'rejected';
  await request.save();
  // If accepted, notify the original sender via Discord DM if they are premium
  if (accept) {
    const sender = await PartnerUser.findOne({ id: request.fromId });
    if (sender) {
      queuePremiumNotif(sender, 'request_accepted',
        `🎉 **${user.displayName}** accepted your partner request!\n` +
        `Go to the site to start chatting:\nhttps://rbxl-skin-gallery.onrender.com/partner`
      ).catch(() => {});
    }
  }
  res.json({ ok: true, status: request.status, chatId: accept ? pChatId(request.fromId, request.toId) : null });
});

// ── Chats ─────────────────────────────────────────────────────
async function verifyChatAccess(userId, cid) {
  const [a, b] = cid.split('_');
  if (userId !== a && userId !== b) return false;
  const accepted = await PartnerRequest.findOne({
    $or: [{ fromId: a, toId: b }, { fromId: b, toId: a }],
    status: 'accepted'
  });
  return !!accepted;
}

app.get('/api/partner/chats', async (req, res) => {
  const user = await requirePUComplete(req, res); if (!user) return;
  const accepted = await PartnerRequest.find({
    $or: [{ fromId: user.id }, { toId: user.id }], status: 'accepted'
  }).lean();
  const partnerIds = accepted.map(r => r.fromId === user.id ? r.toId : r.fromId);
  const partners = await PartnerUser.find({ id: { $in: partnerIds } }).lean();
  const pMap = {}; partners.forEach(p => { pMap[p.id] = p; });
  // Get last message + unread count for each chat
  const chats = await Promise.all(accepted.map(async r => {
    const pid = r.fromId === user.id ? r.toId : r.fromId;
    const cid = pChatId(user.id, pid);
    const [last, read] = await Promise.all([
      PartnerMessage.findOne({ chatId: cid }).sort({ createdAt: -1 }).lean(),
      PartnerChatRead.findOne({ userId: user.id, chatId: cid }).lean(),
    ]);
    const lastReadAt = read ? read.lastReadAt : new Date(0);
    const unread = await PartnerMessage.countDocuments({ chatId: cid, fromId: pid, createdAt: { $gt: lastReadAt } });
    return {
      chatId: cid,
      partner: pMap[pid] ? publicPU(pMap[pid], user.id) : null,
      lastMessage: last ? { text: last.text, createdAt: last.createdAt, own: last.fromId === user.id } : null,
      unread,
    };
  }));
  res.json(chats);
});

app.get('/api/partner/chat/:chatId/messages', async (req, res) => {
  const user = await requirePUComplete(req, res); if (!user) return;
  if (!await verifyChatAccess(user.id, req.params.chatId)) return res.status(403).json({ error: 'Forbidden' });
  const msgs = await PartnerMessage.find({ chatId: req.params.chatId }).sort({ createdAt: 1 }).limit(200).lean();
  // The user is actively looking at this chat now — mark it as read so
  // unread badges/DM notifications reset.
  await PartnerChatRead.findOneAndUpdate(
    { userId: user.id, chatId: req.params.chatId },
    { lastReadAt: new Date() },
    { upsert: true }
  );
  res.json(msgs.map(m => ({ id: m.id, fromId: m.fromId, text: m.text, createdAt: m.createdAt, own: m.fromId === user.id })));
});

app.post('/api/partner/chat/:chatId/messages', async (req, res) => {
  const user = await requirePUComplete(req, res); if (!user) return;
  if (!await verifyChatAccess(user.id, req.params.chatId)) return res.status(403).json({ error: 'Forbidden' });
  const { text } = req.body;
  if (!text?.trim()) return res.status(400).json({ error: 'Empty message' });
  const msg = await PartnerMessage.create({ id: generateId(), chatId: req.params.chatId, fromId: user.id, text: text.trim().slice(0, 1000) });

  // Notify the other person that they have a message waiting for them.
  notifyUnseenMessage(req.params.chatId, user).catch(e => console.error('notifyUnseenMessage error:', e.message));

  res.status(201).json({ id: msg.id, fromId: msg.fromId, text: msg.text, createdAt: msg.createdAt, own: true });
});

// Queues a Discord DM to the *other* participant of `chatId` if the message
// that was just sent by `sender` is the first message they haven't seen yet
// (i.e. they didn't already have unread messages waiting). This avoids
// firing a DM for every single message when someone sends several in a row.
async function notifyUnseenMessage(chatId, sender) {
  const [a, b] = chatId.split('_');
  const recipientId = a === sender.id ? b : a;

  const read = await PartnerChatRead.findOne({ userId: recipientId, chatId }).lean();
  const lastReadAt = read ? read.lastReadAt : new Date(0);

  const unseenCount = await PartnerMessage.countDocuments({
    chatId, fromId: sender.id, createdAt: { $gt: lastReadAt }
  });
  if (unseenCount !== 1) return; // 0 shouldn't happen here; >1 means they were already notified

  const recipient = await PartnerUser.findOne({ id: recipientId });
  if (!recipient) return;

  await queuePremiumNotif(recipient, 'new_message',
    `💬 **${sender.displayName}** sent you a message on Partner Match!\n` +
    `Go to the site to view it and reply:\nhttps://rbxl-skin-gallery.onrender.com/partner`
  );
}

// ── Admin: Partner Users ──────────────────────────────────────
app.get('/api/admin/partner-users', adminAuth, async (req, res) => {
  const users = await PartnerUser.find().sort({ createdAt: -1 }).lean();
  res.json(users.map(u => ({
    id: u.id,
    displayName: u.displayName || '(no name)',
    discordTag: u.discordTag,
    discordId: u.discordId,
    avatar: u.avatar,
    robloxUsername: u.robloxUsername,
    age: u.age,
    gender: u.gender,
    requestCredits: u.requestCredits,
    createdAt: u.createdAt,
    lastSeen: u.lastSeen,
    isPremium: !!(u.isPremium && u.premiumUntil && new Date(u.premiumUntil) > new Date()),
    premiumUntil: u.premiumUntil || null
  })));
});

// POST /api/admin/broadcast — send a custom Discord DM to every Partner Match
// user who has a Discord ID, regardless of premium status. Reuses the same
// PremiumNotif queue that bot.js already polls, just with its own notif type
// and without the isPremiumActive() gate that queuePremiumNotif() enforces.
const BROADCAST_MAX_LENGTH = 1500; // keep well under Discord's 2000-char DM limit
app.post('/api/admin/broadcast', adminAuth, async (req, res) => {
  const { message } = req.body;
  const text = (message || '').trim();
  if (!text) return res.status(400).json({ error: 'Message is required' });
  if (text.length > BROADCAST_MAX_LENGTH) {
    return res.status(400).json({ error: `Message is too long (max ${BROADCAST_MAX_LENGTH} characters)` });
  }

  const recipients = await PartnerUser.find({ discordId: { $ne: null } }, { discordId: 1 }).lean();
  if (!recipients.length) return res.json({ ok: true, count: 0, broadcastId: null });

  const broadcastId = uuidv4();
  const dmText = `📢 **Message from the RBXL team:**\n${text}`;
  const docs = recipients.map(u => ({ discordId: u.discordId, type: 'admin_broadcast', text: dmText, broadcastId }));
  await PremiumNotif.insertMany(docs);
  res.json({ ok: true, count: docs.length, broadcastId });
});

// GET /api/admin/broadcast/:broadcastId/status — how many DMs from a given
// broadcast have actually been attempted, delivered, or failed (e.g. the
// recipient shares no server with the bot, or has DMs closed).
app.get('/api/admin/broadcast/:broadcastId/status', adminAuth, async (req, res) => {
  const [total, attempted, delivered, failed] = await Promise.all([
    PremiumNotif.countDocuments({ broadcastId: req.params.broadcastId }),
    PremiumNotif.countDocuments({ broadcastId: req.params.broadcastId, sent: true }),
    PremiumNotif.countDocuments({ broadcastId: req.params.broadcastId, delivered: true }),
    PremiumNotif.countDocuments({ broadcastId: req.params.broadcastId, delivered: false })
  ]);
  if (total === 0) return res.status(404).json({ error: 'Broadcast not found' });
  res.json({ total, attempted, delivered, failed, done: attempted === total });
});
app.patch('/api/admin/partner-users/:id/premium', adminAuth, async (req, res) => {
  const user = await PartnerUser.findOne({ id: req.params.id });
  if (!user) return res.status(404).json({ error: 'Partner user not found' });
  const { isPremium, months } = req.body;
  if (isPremium) {
    const m = Math.max(1, parseInt(months) || 1);
    const base = (user.premiumUntil && new Date(user.premiumUntil) > new Date())
      ? new Date(user.premiumUntil) : new Date();
    base.setMonth(base.getMonth() + m);
    user.isPremium    = true;
    user.premiumUntil = base;
  } else {
    user.isPremium    = false;
    user.premiumUntil = null;
  }
  await user.save();
  res.json({ ok: true, isPremium: user.isPremium, premiumUntil: user.premiumUntil || null });
});

app.delete('/api/admin/partner-users/:id', adminAuth, async (req, res) => {
  const user = await PartnerUser.findOne({ id: req.params.id });
  if (!user) return res.status(404).json({ error: 'User not found' });
  // Delete all their data: requests, messages
  await PartnerRequest.deleteMany({ $or: [{ fromId: req.params.id }, { toId: req.params.id }] });
  // Find all chats involving this user and delete messages
  const accepted = await PartnerRequest.find({ $or: [{ fromId: req.params.id }, { toId: req.params.id }] }).lean();
  for (const r of accepted) {
    const cid = pChatId(r.fromId, r.toId);
    await PartnerMessage.deleteMany({ chatId: cid });
  }
  await PartnerUser.deleteOne({ id: req.params.id });
  res.json({ success: true });
});


app.get('/api/partner/user/:id', async (req, res) => {
  const me = await requirePUComplete(req, res); if (!me) return;
  const user = await PartnerUser.findOne({ id: req.params.id }).lean();
  if (!user || !user.displayName) return res.status(404).json({ error: 'User not found' });
  res.json(publicPU(user, me.id));
});


app.get('/partner', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'partner.html'));
});

// Página de admin standalone para criar/gerir links bloqueados por Linkvertise.
// Fica à parte do painel de admin principal (skins/tickets/media/etc) de propósito.
app.get('/links', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'links.html'));
});

// Página com o gerador de links monetizados Linkvertise (ID fixo do dono do site).
app.get('/linkvertise', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'linkvertise.html'));
});

// Página de donations.
app.get('/donate', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'donate.html'));
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ─── Global error handler ───────────────────────────────────────
// Catches anything forwarded via next(err) (including the auto-wrapped
// async routes above) and always replies with JSON instead of hanging
// or sending an HTML error page that breaks frontend JSON parsing.
app.use((err, req, res, next) => {
  console.error('Unhandled route error:', err);
  if (res.headersSent) return next(err);
  res.status(500).json({ error: err && err.message ? err.message : 'Internal server error' });
});

// ─── Start ────────────────────────────────────────────────────

// Calcula quantos ms faltam para a próxima meia-noite UTC
function msParaMeiaNoiteUTC() {
  const agora = new Date();
  const proximaMeiaNoite = new Date(Date.UTC(agora.getUTCFullYear(), agora.getUTCMonth(), agora.getUTCDate() + 1));
  return proximaMeiaNoite.getTime() - agora.getTime();
}

// Apaga todas as skins marcadas como inválidas (username Roblox que não existe).
// Corre uma vez por dia, à meia-noite UTC.
async function limparSkinsInvalidas() {
  try {
    const resultado = await Skin.deleteMany({ robloxInvalid: true });
    if (resultado.deletedCount > 0) {
      console.log(`🧹 Limpeza diária: ${resultado.deletedCount} skin(s) com username Roblox inválido apagada(s).`);
    }
  } catch (e) {
    console.error('Erro na limpeza de skins inválidas:', e.message);
  }
  // Agendar a próxima execução para a meia-noite seguinte
  setTimeout(limparSkinsInvalidas, msParaMeiaNoiteUTC());
}

async function start() {
  if (!MONGO_URI) { console.error('❌ MONGO_URI not set!'); process.exit(1); }
  await mongoose.connect(MONGO_URI, {
    maxPoolSize: 5,          // M0 grátis tem limite baixo de conexões — não abrir mais do que isto
    minPoolSize: 1,          // manter 1 conexão sempre viva para reduzir latência no primeiro pedido
    serverSelectionTimeoutMS: 10000,
    socketTimeoutMS: 30000,
    connectTimeoutMS: 10000,
    heartbeatFrequencyMS: 30000, // verificar ligação de 30 em 30s (padrão é 10s, demasiado frequente para M0)
  });
  console.log('✅ Connected to MongoDB');
  mongoose.connection.on('error', (err) => console.error('❌ MongoDB connection error:', err.message));
  mongoose.connection.on('disconnected', () => console.warn('⚠️ MongoDB disconnected — will attempt to reconnect'));
  mongoose.connection.on('reconnected', () => console.log('✅ MongoDB reconnected'));
  await fixIndexes();
  await seedIfEmpty();

  // Arrancar o job de limpeza — corre à meia-noite UTC todos os dias
  setTimeout(limparSkinsInvalidas, msParaMeiaNoiteUTC());
  console.log(`🕛 Limpeza de skins inválidas agendada para a meia-noite UTC (em ${Math.round(msParaMeiaNoiteUTC() / 60000)} min).`);

  app.listen(PORT, () => console.log(`🚀 RBXL Skin Gallery on port ${PORT}`));
}
start().catch(err => { console.error(err); process.exit(1); });
