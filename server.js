const express = require('express');
const cors = require('cors');
const path = require('path');
const https = require('https');
const http = require('http');
const mongoose = require('mongoose');
const { v4: uuidv4 } = require('uuid');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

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

// ─── Segurança: configuração base ─────────────────────────────
const IS_HTTPS = (process.env.SITE_URL || '').startsWith('https://') || process.env.NODE_ENV === 'production';
app.disable('x-powered-by');

// Quantos proxies existem à frente da app (1 = só o proxy da hospedagem).
// IMPORTANTE: antes confiava-se no primeiro valor do X-Forwarded-For, que o
// próprio cliente pode forjar (contornava limites por IP e o anti brute-force).
// Se atrás tiveres Cloudflare + a hospedagem, põe TRUST_PROXY=2.
const TRUST_PROXY_HOPS = Math.max(0, parseInt(process.env.TRUST_PROXY || '1', 10) || 0);
app.set('trust proxy', TRUST_PROXY_HOPS);

// CORS: só o próprio site (e origens extra em ALLOWED_ORIGINS, separadas por vírgula).
// Antes refletia QUALQUER origem com credenciais.
const ALLOWED_ORIGINS = new Set();
try { if (process.env.SITE_URL) ALLOWED_ORIGINS.add(new URL(process.env.SITE_URL).origin); } catch {}
(process.env.ALLOWED_ORIGINS || '').split(',').map(x => x.trim()).filter(Boolean).forEach(o => ALLOWED_ORIGINS.add(o));
app.use(cors({
  origin: (origin, cb) => cb(null, !origin || ALLOWED_ORIGINS.has(origin)),
  credentials: true
}));

// Proteção CSRF: pedidos que alteram dados e vêm de um browser têm de ter
// Origin igual ao do próprio site. (O bot e o curl não enviam Origin, passam.)
app.use((req, res, next) => {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();
  const origin = req.headers.origin;
  if (!origin) return next();
  try {
    const o = new URL(origin);
    if (o.host === req.get('host') || ALLOWED_ORIGINS.has(o.origin)) return next();
  } catch {}
  return res.status(403).json({ error: 'Forbidden origin' });
});

// Headers de segurança
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-XSS-Protection', '0'); // desativado de propósito: o filtro antigo do browser é que causava falhas
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  // CSP "segura": não limita scripts/estilos (não parte as páginas), mas bloqueia
  // clickjacking, <base> injetado, plugins e formulários para sites externos.
  res.setHeader('Content-Security-Policy', "frame-ancestors 'self'; base-uri 'self'; object-src 'none'; form-action 'self'");
  if (IS_HTTPS) res.setHeader('Strict-Transport-Security', 'max-age=15552000');
  next();
});

// Limitador de pedidos em memória (sem dependências extra).
function makeLimiter({ windowMs, max, key, message }) {
  const hits = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (v.resetAt <= now) hits.delete(k);
  }, Math.min(windowMs, 60 * 1000)).unref();
  return (req, res, next) => {
    const k = key ? key(req) : getClientIp(req);
    const now = Date.now();
    let e = hits.get(k);
    if (!e || e.resetAt <= now) { e = { count: 0, resetAt: now + windowMs }; hits.set(k, e); }
    e.count++;
    if (e.count > max) {
      res.setHeader('Retry-After', Math.ceil((e.resetAt - now) / 1000));
      return res.status(429).json({ error: message || 'Too many requests. Slow down.' });
    }
    next();
  };
}
const apiReadLimiter  = makeLimiter({ windowMs: 60 * 1000, max: 600 });
const apiWriteLimiter = makeLimiter({ windowMs: 60 * 1000, max: 90, message: 'Too many requests. Try again in a minute.' });
const gateLimiter     = makeLimiter({ windowMs: 60 * 1000, max: 60 });
const oauthLimiter    = makeLimiter({ windowMs: 10 * 60 * 1000, max: 40, message: 'Too many login attempts. Try again later.' });
app.use('/api/', (req, res, next) =>
  (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS' ? apiReadLimiter : apiWriteLimiter)(req, res, next));
// A foto do painel do Discord não conta para o limite do fluxo dos passos
app.use('/api/gate/', (req, res, next) => req.path.endsWith('/image') ? next() : gateLimiter(req, res, next));
app.use('/api/gateauth/discord', oauthLimiter);
app.use('/api/partner/auth', oauthLimiter);

app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());

// Erros do body parser (JSON inválido / demasiado grande) → resposta limpa
app.use((err, req, res, next) => {
  if (err && (err.type === 'entity.parse.failed' || err.type === 'entity.too.large')) {
    return res.status(err.status || 400).json({ error: err.type === 'entity.too.large' ? 'Request too large' : 'Invalid JSON' });
  }
  next(err);
});

app.use(express.static(path.join(__dirname, 'public')));

// IP real do cliente. Usa req.ip, que respeita TRUST_PROXY (não se pode forjar
// com um header X-Forwarded-For enviado pelo cliente).
function getClientIp(req) {
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

// Valida o parâmetro :code em todas as rotas (só letras, números, _ e -)
app.param('code', (req, res, next, val) => {
  if (/^[A-Za-z0-9_-]{1,32}$/.test(String(val))) return next();
  res.status(404).json({ error: 'Not found' });
});

// Estado do OAuth do Discord com nonce (anti login-CSRF).
function oauthStateStart(res, cookieName, payload) {
  const nonce = crypto.randomBytes(16).toString('hex');
  res.cookie(cookieName, nonce, { httpOnly: true, secure: IS_HTTPS, sameSite: 'lax', maxAge: 10 * 60 * 1000 });
  return nonce + '.' + payload;
}
// Devolve o payload se o nonce bate certo, ou null se o estado é inválido.
function oauthStateCheck(req, res, cookieName, state) {
  const nonce = req.cookies && req.cookies[cookieName];
  res.clearCookie(cookieName);
  const str = String(state || '');
  const i = str.indexOf('.');
  if (!nonce || i < 0) return null;
  const got = str.slice(0, i);
  if (got.length !== nonce.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(got), Buffer.from(nonce))) return null;
  return str.slice(i + 1);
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
  likedBy:   { type: [String], default: [] },  // Discord IDs que deram 👍 (só quem desbloqueou pode)
  tags:      { type: [String], default: [] },  // ids das GateTag (catálogo criado pelo admin)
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

// Tags dos links bloqueados (catálogo criado pelo admin; as pessoas pesquisam/filtram por elas)
const gateTagSchema = new mongoose.Schema({
  id:        { type: String, required: true, unique: true },
  name:      { type: String, required: true, unique: true },
  createdAt: { type: Date, default: Date.now }
});
const GateTag = mongoose.model('GateTag', gateTagSchema);

// Só deixa passar ids de tags que existem mesmo (sem repetidos)
async function validGateTagIds(ids) {
  if (!Array.isArray(ids)) return [];
  const wanted = [...new Set(ids.map(String))].slice(0, 30);
  const found = await GateTag.find({ id: { $in: wanted } }, 'id').lean();
  const ok = new Set(found.map(t => t.id));
  return wanted.filter(id => ok.has(id));
}

// ─── Config do Gate: evento de passos reduzidos + link em destaque ─────────
const gateConfigSchema = new mongoose.Schema({
  key:          { type: String, default: 'main', unique: true },
  // Evento: durante X horas todos os links precisam de uma fração dos passos
  eventName:    { type: String, default: '' },
  eventFactor:  { type: Number, default: 1 },     // 0.25 = só 25% dos passos
  eventEndsAt:  { type: Date, default: null },
  // Destaque: 1 link com menos passos, muda de X em X dias
  featEnabled:  { type: Boolean, default: false },
  featDays:     { type: Number, default: 1 },
  featMode:     { type: String, default: 'random' }, // random | best_rated | least_unlocked
  featPercent:  { type: Number, default: 50 },        // % de passos A MENOS no link em destaque
  featCode:     { type: String, default: null },
  featEndsAt:   { type: Date, default: null },  // fim das 24h em que o link está em destaque
  featNextAt:   { type: Date, default: null },  // quando se escolhe o próximo (daqui a featDays dias)
  // Anti-bypass do Linkvertise: enforce (bloqueia) | log (só regista) | off (desligado)
  abMode:       { type: String, default: 'log' },
  abProven:     { type: Boolean, default: false }, // já se viu ≥1 hash válido: só então o modo "bloquear" passa a bloquear
  // "Link do dia": todos os dias um dos links com menos desbloqueios passa para o 1º lugar do painel
  pinCode:      { type: String, default: null },
  pinDay:       { type: String, default: '' },  // dia (AAAA-MM-DD, no fuso GATE_TIMEZONE) em que foi escolhido
  // 🔥 Streak: X dias seguidos a abrir pelo menos N links por dia dá um prémio (tudo configurável no admin)
  streakEnabled:     { type: Boolean, default: false },
  streakDays:        { type: Number, default: 7 },      // dias seguidos necessários
  streakMinLinks:    { type: Number, default: 2 },      // links a abrir por dia para o dia contar
  streakRewardType:  { type: String, default: 'slot' }, // slot (link grátis) | percent (menos passos)
  streakSlots:       { type: Number, default: 1 },      // quantos links grátis (se slot)
  streakPercent:     { type: Number, default: 20 },     // % de passos a menos (se percent)
  streakPercentDays: { type: Number, default: 1 },      // durante quantos dias dura o desconto (se percent)
  // 👥 Convites: cada amigo (que abra N links) dá X% menos passos durante Y dias; cada B amigos dão links grátis
  inviteEnabled:     { type: Boolean, default: false },
  invitePercent:     { type: Number, default: 10 },     // % de passos a menos por amigo
  inviteDays:        { type: Number, default: 2 },      // durante quantos dias
  inviteMinLinks:    { type: Number, default: 2 },      // links que o amigo tem de abrir para contar
  inviteBatch:       { type: Number, default: 5 },      // de B em B amigos...
  inviteBatchSlots:  { type: Number, default: 1 },      // ...ganha este número de links grátis (0 = desligado)
  // 🏆 Top semanal: os 3 que mais desbloquearam na semana (seg-dom) ganham desconto de passos
  weeklyEnabled:     { type: Boolean, default: false },
  weeklyP1:          { type: Number, default: 30 },     // % de passos a menos do 1º
  weeklyP2:          { type: Number, default: 20 },     // do 2º
  weeklyP3:          { type: Number, default: 10 },     // do 3º
  weeklyDays:        { type: Number, default: 1 }       // durante quantos dias dura
});
const GateConfig = mongoose.model('GateConfig', gateConfigSchema);

// ─── Recompensas por pessoa (streak, e mais tarde convites/ranking) ───────
const gateRewardSchema = new mongoose.Schema({
  discordId:   { type: String, required: true, unique: true },
  bonusSlots:  { type: Number, default: 0 },          // links grátis ganhos (somam aos do passe)
  discounts:   { type: [{ percent: Number, endsAt: Date, source: String }], default: [] }, // descontos de passos temporários
  streak:      { type: Number, default: 0 },          // dias seguidos já feitos
  streakLast:  { type: String, default: '' },         // último dia (AAAA-MM-DD) que contou para o streak
  dayKey:      { type: String, default: '' },         // dia a que se refere dayCount
  dayCount:    { type: Number, default: 0 },          // links abertos nesse dia
  streakWins:  { type: Number, default: 0 },          // quantas vezes já completou o streak
  inviteCode:  { type: String, default: undefined },  // o meu código de convite
  invitedBy:   { type: String, default: null },       // discordId de quem me convidou
  openCount:   { type: Number, default: 0 },          // links que já abri (para o convite contar)
  inviteDone:  { type: Boolean, default: false },     // já recompensei quem me convidou
  friendsQualified: { type: Number, default: 0 },     // amigos que convidei e já abriram links
  updatedAt:   { type: Date, default: Date.now }
});
gateRewardSchema.index({ inviteCode: 1 }, { unique: true, partialFilterExpression: { inviteCode: { $type: 'string' } } });
const GateReward = mongoose.model('GateReward', gateRewardSchema);

// ── Top semanal ──
const gateWeeklySchema = new mongoose.Schema({
  weekKey:  { type: String, required: true, unique: true }, // segunda-feira da semana (AAAA-MM-DD)
  winners:  { type: [{ rank: Number, discordId: String, discordTag: String, count: Number, percent: Number }], default: [] },
  paidAt:   { type: Date, default: Date.now }
});
const GateWeekly = mongoose.model('GateWeekly', gateWeeklySchema);
const weeklyRule = (cfg) => cfg && cfg.weekly && cfg.weekly.enabled ? cfg.weekly : null;

// Fuso horário: offset (ms) do GATE_TIMEZONE num instante
function tzOffsetMs(ms) {
  const f = new Intl.DateTimeFormat('en-US', { timeZone: GATE_TIMEZONE, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
  const o = {}; for (const x of f.formatToParts(new Date(ms))) o[x.type] = x.value;
  return Date.UTC(+o.year, +o.month - 1, +o.day, +o.hour, +o.minute, +o.second) - Math.floor(ms / 1000) * 1000;
}
// Instante (ms UTC) da meia-noite de AAAA-MM-DD no fuso do site
function zonedMidnight(key) {
  const [y, m, d] = key.split('-').map(Number);
  const guess = Date.UTC(y, m - 1, d);
  return guess - tzOffsetMs(guess - tzOffsetMs(guess));
}
// Semana (segunda 00:00 → segunda seguinte 00:00) que contém este instante
function weekRange(ms) {
  const wd = { Mon: 0, Tue: 1, Wed: 2, Thu: 3, Fri: 4, Sat: 5, Sun: 6 }[new Intl.DateTimeFormat('en-US', { timeZone: GATE_TIMEZONE, weekday: 'short' }).format(new Date(ms))] || 0;
  const [y, m, d] = dayKey(ms).split('-').map(Number);
  const iso = (dd) => new Date(Date.UTC(y, m - 1, dd)).toISOString().slice(0, 10);
  const key = iso(d - wd);
  return { key, start: zonedMidnight(key), end: zonedMidnight(iso(d - wd + 7)) };
}
// Quem mais desbloqueou (com anúncios) entre duas datas. Desempate: quem chegou primeiro a esse número.
async function topUnlockers(start, end, limit) {
  const rows = await GatedProgress.aggregate([
    { $match: { discordId: { $ne: null }, viaPass: { $ne: true }, revealedAt: { $gte: new Date(start), $lt: new Date(end) } } },
    { $group: { _id: '$discordId', count: { $sum: 1 }, last: { $max: '$revealedAt' } } },
    { $sort: { count: -1, last: 1, _id: 1 } },
    { $limit: limit || 10 }
  ]);
  const accs = await GateAccount.find({ discordId: { $in: rows.map(r => r._id) } }, 'discordId discordTag').lean();
  const tag = new Map(accs.map(a => [a.discordId, a.discordTag]));
  return rows.map((r, i) => ({ rank: i + 1, discordId: r._id, discordTag: tag.get(r._id) || 'Unknown', count: r.count }));
}
// Paga a semana que acabou (1 vez; seguro com vários arranques em simultâneo)
async function settleWeeklyTop() {
  try {
    const now = Date.now();
    const prev = weekRange(weekRange(now).start - 1);
    try { await GateWeekly.create({ weekKey: prev.key, winners: [] }); }
    catch (e) { if (e && e.code === 11000) return; throw e; }
    const rule = weeklyRule(await getGateConfig(true));
    if (!rule) return; // desligado: a semana fica registada sem prémios
    const top = await topUnlockers(prev.start, prev.end, 3);
    const winners = [];
    for (const t of top) {
      const percent = [rule.p1, rule.p2, rule.p3][t.rank - 1] || 0;
      if (!percent || !t.count) continue;
      await GateReward.updateOne({ discordId: t.discordId }, { $push: { discounts: { percent, endsAt: new Date(now + rule.days * 24 * 3600 * 1000), source: 'weekly' } } }, { upsert: true });
      winners.push({ rank: t.rank, discordId: t.discordId, discordTag: t.discordTag, count: t.count, percent });
    }
    await GateWeekly.updateOne({ weekKey: prev.key }, { $set: { winners } });
  } catch (e) { console.error('settleWeeklyTop:', e.message); }
}

// ── Convites ──
const inviteRule = (cfg) => cfg && cfg.invite && cfg.invite.enabled ? cfg.invite : null;
const GATE_REF_COOKIE = 'gate_ref';

// O meu código de convite (cria se ainda não tiver)
async function getInviteCode(discordId) {
  let d = await GateReward.findOne({ discordId }, 'inviteCode').lean();
  if (d && d.inviteCode) return d.inviteCode;
  for (let i = 0; i < 5; i++) {
    const code = crypto.randomBytes(4).toString('hex');
    try {
      await GateReward.updateOne({ discordId }, { $set: { inviteCode: code } }, { upsert: true });
      return code;
    } catch (e) { if (!(e && e.code === 11000)) throw e; }
  }
  return null;
}

// Liga uma conta NOVA a quem a convidou (só se a conta acabou de ser criada)
async function attachInvite(newDiscordId, refCode) {
  try {
    if (!refCode || !/^[a-f0-9]{8}$/.test(refCode)) return;
    const inviter = await GateReward.findOne({ inviteCode: refCode }, 'discordId').lean();
    if (!inviter || inviter.discordId === newDiscordId) return;
    await GateReward.updateOne({ discordId: newDiscordId, invitedBy: null }, { $set: { invitedBy: inviter.discordId } }, { upsert: true });
  } catch (e) { if (!(e && e.code === 11000)) console.error('attachInvite:', e.message); }
}

// O amigo abriu mais um link: se chegou ao mínimo, recompensa quem o convidou (1 vez por amigo)
async function creditInviter(friendDoc, rule) {
  if (!friendDoc.invitedBy || friendDoc.inviteDone || friendDoc.openCount < rule.minLinks) return null;
  // atómico: só um pedido consegue marcar este amigo como pago
  const claimed = await GateReward.updateOne({ discordId: friendDoc.discordId, inviteDone: { $ne: true } }, { $set: { inviteDone: true } });
  if (!claimed.modifiedCount) return null;
  const inv = await GateReward.findOneAndUpdate({ discordId: friendDoc.invitedBy }, { $inc: { friendsQualified: 1 } }, { upsert: true, new: true });
  const upd = { $push: { discounts: { percent: rule.percent, endsAt: new Date(Date.now() + rule.days * 24 * 3600 * 1000), source: 'invite' } } };
  let slots = 0;
  if (rule.batch > 0 && rule.batchSlots > 0 && inv.friendsQualified % rule.batch === 0) { slots = rule.batchSlots; upd.$inc = { bonusSlots: slots }; }
  await GateReward.updateOne({ discordId: friendDoc.invitedBy }, upd);
  return { inviter: friendDoc.invitedBy, percent: rule.percent, days: rule.days, slots };
}

// Regra do streak atual (a partir da config)
const streakRule = (cfg) => cfg && cfg.streak && cfg.streak.enabled ? cfg.streak : null;

// Avança o streak quando a pessoa abre um link (função pura, fácil de testar).
// state: {streak, streakLast, dayKey, dayCount}; devolve o novo estado + se ganhou o prémio.
function advanceStreak(state, today, yesterday, rule) {
  const st = { streak: state.streak || 0, streakLast: state.streakLast || '', dayKey: state.dayKey || '', dayCount: state.dayCount || 0 };
  if (st.dayKey !== today) { st.dayKey = today; st.dayCount = 0; }
  st.dayCount += 1;
  let won = false;
  // o dia só conta quando chega exatamente ao mínimo de links (e só uma vez por dia)
  if (st.dayCount >= rule.minLinks && st.streakLast !== today) {
    st.streak = st.streakLast === yesterday ? st.streak + 1 : 1;
    st.streakLast = today;
    if (st.streak >= rule.days) { won = true; st.streak = 0; }
  }
  return { state: st, won };
}

// Chamar quando alguém abre (revela) um link pela 1ª vez. Devolve info do streak (ou null se estiver desligado).
async function recordLinkOpen(discordId) {
  try {
    const cfg = await getGateConfig();
    const rule = streakRule(cfg);
    const inv = inviteRule(cfg);
    if (!discordId || (!rule && !inv)) return null;
    // conta os links abertos (para o convite) e, se for o caso, recompensa quem convidou
    const doc = await GateReward.findOneAndUpdate({ discordId }, { $inc: { openCount: 1 } }, { upsert: true, new: true });
    if (inv) { try { await creditInviter(doc, inv); } catch (e) { console.error('creditInviter:', e.message); } }
    if (!rule) return null;
    const today = dayKey(), yesterday = dayKey(Date.now() - 24 * 3600 * 1000);
    const { state, won } = advanceStreak(doc, today, yesterday, rule);
    doc.streak = state.streak; doc.streakLast = state.streakLast; doc.dayKey = state.dayKey; doc.dayCount = state.dayCount;
    doc.updatedAt = new Date();
    let reward = null;
    if (won) {
      doc.streakWins += 1;
      if (rule.type === 'percent') {
        doc.discounts.push({ percent: rule.percent, endsAt: new Date(Date.now() + rule.percentDays * 24 * 3600 * 1000), source: 'streak' });
        reward = { type: 'percent', percent: rule.percent, days: rule.percentDays };
      } else {
        doc.bonusSlots += rule.slots;
        reward = { type: 'slot', slots: rule.slots };
      }
    }
    await doc.save();
    return { streak: doc.streak, days: rule.days, todayCount: doc.dayCount, minLinks: rule.minLinks, reward };
  } catch (e) { console.error('recordLinkOpen:', e.message); return null; }
}

// Maior desconto de passos ativo desta pessoa (0-100)
async function userDiscountPercent(discordId) {
  if (!discordId) return 0;
  const d = await GateReward.findOne({ discordId }, 'discounts').lean();
  const now = Date.now();
  // descontos somam (ex.: 3 amigos = 30%), com máximo de 100
  return Math.min(100, ((d && d.discounts) || []).filter(x => x.endsAt && new Date(x.endsAt).getTime() > now).reduce((a, x) => a + (x.percent || 0), 0));
}
// Config + desconto pessoal (para os sítios onde sabemos quem é a pessoa)
async function cfgFor(discordId) {
  const cfg = await getGateConfig();
  return { ...cfg, userPercent: await userDiscountPercent(discordId) };
}

const GATE_FEATURED_DEFAULT_PERCENT = 50;
const GATE_FEATURED_HOURS = 24; // quanto tempo cada link escolhido fica em destaque

// Horários de um ciclo do destaque que começa agora (função pura).
// Ex.: days=3 → fica 24h em destaque e só daqui a 3 dias escolhe outro.
function featuredTimes(nowMs, days) {
  return {
    endsAt: new Date(nowMs + GATE_FEATURED_HOURS * 3600 * 1000),
    nextAt: new Date(nowMs + Math.max(1, days) * 24 * 3600 * 1000)
  };
}

// Escolhe o próximo link em destaque (função pura, fácil de testar)
function chooseFeaturedCode(links, mode, excludeCode, rand = Math.random) {
  if (!links.length) return null;
  let pool = links.length > 1 ? links.filter(l => l.code !== excludeCode) : links;
  const likes = l => (l.likedBy || []).length;
  if (mode === 'best_rated') {
    const max = Math.max(...pool.map(likes));
    pool = pool.filter(l => likes(l) === max);
  } else if (mode === 'least_unlocked') {
    const min = Math.min(...pool.map(l => l.clicks || 0));
    pool = pool.filter(l => (l.clicks || 0) === min);
  }
  return pool[Math.floor(rand() * pool.length)].code;
}

async function rotateFeatured(d) {
  const links = await GatedLink.find({}, 'code clicks likedBy').lean();
  d.featCode = chooseFeaturedCode(links, d.featMode || 'random', d.featCode);
  const t = featuredTimes(Date.now(), d.featDays || 1);
  d.featEndsAt = t.endsAt;
  d.featNextAt = t.nextAt;
  await d.save();
}

// ─── Link do dia (só muda a ORDEM no painel; não reduz passos) ──────────────
const GATE_DAILY_PIN = process.env.GATE_DAILY_PIN !== 'false';
const GATE_TIMEZONE = process.env.GATE_TIMEZONE || 'Europe/Lisbon';
const GATE_PIN_POOL = 3; // sorteia 1 entre os 3 com menos desbloqueios

// Dia atual no fuso configurado, como AAAA-MM-DD (o "dia" muda à meia-noite desse fuso)
function dayKey(ms = Date.now()) {
  try {
    return new Intl.DateTimeFormat('en-CA', { timeZone: GATE_TIMEZONE, year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(ms));
  } catch (e) {
    return new Date(ms).toISOString().slice(0, 10);
  }
}

// Escolhe 1 dos links com menos desbloqueios (função pura). Não repete o de ontem se houver alternativa.
function chooseDailyPin(links, excludeCode, rand = Math.random, poolSize = GATE_PIN_POOL) {
  if (!links.length) return null;
  const pool0 = links.length > 1 ? links.filter(l => l.code !== excludeCode) : links;
  const pool = pool0
    .map(l => ({ l, r: rand() }))
    .sort((x, y) => (x.l.clicks || 0) - (y.l.clicks || 0) || x.r - y.r)
    .slice(0, poolSize);
  return pool[Math.floor(rand() * pool.length)].l.code;
}
let _lastPinTry = 0;

let _gateCfg = { at: 0, val: null };
async function getGateConfigDoc() {
  let d = await GateConfig.findOne({ key: 'main' });
  if (!d) {
    try { d = await GateConfig.create({ key: 'main' }); }
    catch (e) { d = await GateConfig.findOne({ key: 'main' }); }
  }
  return d;
}
// Config atual (cache de 5s). Roda o destaque sozinho quando chega ao fim.
async function getGateConfig(force = false) {
  if (!force && _gateCfg.val && Date.now() - _gateCfg.at < 5000) return _gateCfg.val;
  const d = await getGateConfigDoc();
  // Chegou a hora de escolher outro link? (featNextAt; em dados antigos usa featEndsAt)
  const nextAt = d.featNextAt || d.featEndsAt;
  if (d.featEnabled && nextAt && nextAt.getTime() <= Date.now()) await rotateFeatured(d);
  // Link do dia: novo dia → escolhe outro (também tenta de novo se ainda não havia links)
  if (GATE_DAILY_PIN) {
    const today = dayKey();
    if (d.pinDay !== today || (!d.pinCode && Date.now() - _lastPinTry > 60 * 1000)) {
      _lastPinTry = Date.now();
      const links = await GatedLink.find({}, 'code clicks').lean();
      d.pinCode = chooseDailyPin(links, d.pinDay === today ? null : d.pinCode);
      d.pinDay = today;
      await d.save();
    }
  }
  const now = Date.now();
  const val = {
    abMode: ['enforce', 'log', 'off'].includes(d.abMode) ? d.abMode : 'log',
    abProven: !!d.abProven,
    pin: GATE_DAILY_PIN && d.pinCode ? { code: d.pinCode } : null,
    streak: {
      enabled: !!d.streakEnabled, days: d.streakDays || 7, minLinks: d.streakMinLinks || 2,
      type: d.streakRewardType === 'percent' ? 'percent' : 'slot',
      slots: d.streakSlots || 1, percent: d.streakPercent || 20, percentDays: d.streakPercentDays || 1
    },
    weekly: {
      enabled: !!d.weeklyEnabled, p1: d.weeklyP1 == null ? 30 : d.weeklyP1, p2: d.weeklyP2 == null ? 20 : d.weeklyP2,
      p3: d.weeklyP3 == null ? 10 : d.weeklyP3, days: d.weeklyDays || 1
    },
    invite: {
      enabled: !!d.inviteEnabled, percent: d.invitePercent || 10, days: d.inviteDays || 2,
      minLinks: d.inviteMinLinks || 2, batch: d.inviteBatch == null ? 5 : d.inviteBatch, batchSlots: d.inviteBatchSlots == null ? 1 : d.inviteBatchSlots
    },
    event: d.eventEndsAt && d.eventEndsAt.getTime() > now
      ? { name: d.eventName, factor: d.eventFactor, endsAt: d.eventEndsAt } : null,
    // só está "em destaque" durante as 24h; no resto do ciclo não há nenhum
    featured: d.featEnabled && d.featCode && d.featEndsAt && d.featEndsAt.getTime() > now
      ? { code: d.featCode, days: d.featDays, mode: d.featMode, percent: d.featPercent, endsAt: d.featEndsAt, nextAt: d.featNextAt } : null
  };
  _gateCfg = { at: now, val };
  return val;
}
const invalidateGateConfig = () => { _gateCfg.at = 0; };
// Roda o destaque ao minuto, mesmo sem ninguém a abrir links
setInterval(() => { getGateConfig(true).catch(() => {}); settleWeeklyTop(); }, 60 * 1000).unref();
setTimeout(() => settleWeeklyTop(), 15 * 1000).unref();

// Quantos passos este link precisa AGORA (evento e destaque; ganha o que reduz mais).
// Arredonda, mínimo 1.
function effectiveSteps(link, cfg) {
  const full = link.steps.length;
  let factor = 1;
  if (cfg && cfg.event) factor = Math.min(factor, cfg.event.factor);
  if (cfg && cfg.featured && cfg.featured.code && cfg.featured.code === link.code) {
    factor = Math.min(factor, (100 - cfg.featured.percent) / 100);
  }
  if (cfg && cfg.userPercent > 0) factor = Math.min(factor, (100 - cfg.userPercent) / 100); // desconto pessoal (prémios)
  return Math.max(1, Math.min(full, Math.round(full * factor)));
}

// ─── Passe sem anúncios (Robux) ────────────────────────────────────────────
// Escalões: quanto pagou → quantos links desbloqueia. Para detetar compras
// automaticamente, põe o ID do gamepass em cada escalão (gamePassId).
// Também dá para sobrepor tudo com a variável GATE_PASS_TIERS (JSON).
let GATE_PASS_TIERS = [
  { robux: 275,  slots: 1,  gamePassId: '2070248250' },
  { robux: 500,  slots: 2,  gamePassId: '2071416798' },
  { robux: 1000, slots: 5,  gamePassId: '2067320508' },
  { robux: 2500, slots: 15, gamePassId: '2071990455' },
  { robux: 5000, unlimited: true, gamePassId: '2071862492' },
];
try { if (process.env.GATE_PASS_TIERS) GATE_PASS_TIERS = JSON.parse(process.env.GATE_PASS_TIERS); } catch (e) { console.error('GATE_PASS_TIERS inválido:', e.message); }

const gatePassSchema = new mongoose.Schema({
  discordId:      { type: String, required: true, unique: true },
  purchases:      { type: [{ robux: Number, passId: { type: String, default: '' }, source: String, by: String, at: Date }], default: [] },
  spentCodes:     { type: [String], default: [] }, // links que gastaram 1 slot
  unlockedCodes:  { type: [String], default: [] }, // todos os links desbloqueados com o passe
  revokedPassIds: { type: [String], default: [] }, // gamepasses que não voltam a ser creditados (reembolso)
  createdAt:      { type: Date, default: Date.now }
});
const GatePass = mongoose.model('GatePass', gatePassSchema);

const gateRobloxSchema = new mongoose.Schema({
  discordId:       { type: String, required: true, unique: true },
  robloxId:        { type: String, default: undefined },
  robloxName:      { type: String, default: '' },
  verifiedAt:      { type: Date, default: null },
  pendingCode:     { type: String, default: null },
  pendingRobloxId: { type: String, default: null },
  pendingName:     { type: String, default: '' },
  pendingAt:       { type: Date, default: null }
});
gateRobloxSchema.index({ robloxId: 1 }, { unique: true, partialFilterExpression: { robloxId: { $type: 'string' } } });
const GateRoblox = mongoose.model('GateRoblox', gateRobloxSchema);

// Bónus da 1ª compra: se a PRIMEIRA compra da pessoa der 3 links ou mais,
// ganha +1 link grátis (uma única vez, para sempre).
const GATE_FIRST_BONUS_MIN_SLOTS = 3;
const GATE_FIRST_BONUS_EXTRA = 1;

// Soma slots/ilimitado + bónus a partir das compras (função pura)
function computePassTotals(purchases) {
  let unlimited = false, slots = 0;
  for (const p of purchases || []) {
    const t = GATE_PASS_TIERS.find(x => x.robux === p.robux);
    if (!t) continue;
    if (t.unlimited) unlimited = true; else slots += t.slots || 0;
  }
  let bonus = 0;
  const sorted = [...(purchases || [])].sort((a, b) => new Date(a.at || 0) - new Date(b.at || 0));
  const firstTier = sorted.length ? GATE_PASS_TIERS.find(x => x.robux === sorted[0].robux) : null;
  if (firstTier && !firstTier.unlimited && (firstTier.slots || 0) >= GATE_FIRST_BONUS_MIN_SLOTS) bonus = GATE_FIRST_BONUS_EXTRA;
  return { unlimited, slots: slots + bonus, bonus };
}

async function buildPassData(discordId) {
  const [pass, rb, rw] = await Promise.all([
    GatePass.findOne({ discordId }).lean(),
    GateRoblox.findOne({ discordId, verifiedAt: { $ne: null } }).lean(),
    GateReward.findOne({ discordId }, 'bonusSlots').lean()
  ]);
  const tot = computePassTotals(pass && pass.purchases);
  const rewardSlots = (rw && rw.bonusSlots) || 0;
  const { unlimited, bonus } = tot;
  const slots = tot.slots + rewardSlots;
  const used = pass ? pass.spentCodes.length : 0;
  return {
    unlimited, slots, used, remaining: Math.max(0, slots - used),
    bonus, rewardSlots, firstBonus: { minSlots: GATE_FIRST_BONUS_MIN_SLOTS, extra: GATE_FIRST_BONUS_EXTRA },
    tiers: GATE_PASS_TIERS.map(t => ({ robux: t.robux, slots: t.slots || 0, unlimited: !!t.unlimited, gamePassId: t.gamePassId || null })),
    robloxName: rb ? rb.robloxName : null
  };
}

// ─── Roblox (só leitura de APIs públicas) ──────────────────────────────────
function httpsJson(method, urlStr, body) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const payload = body ? JSON.stringify(body) : null;
    const req = https.request({
      method, hostname: u.hostname, path: u.pathname + u.search, timeout: 8000,
      headers: {
        Accept: 'application/json', 'User-Agent': 'RBXLSkinGallery/1.0',
        ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {})
      }
    }, (resp) => {
      let data = '';
      resp.on('data', (c) => { data += c; if (data.length > 1e6) req.destroy(); });
      resp.on('end', () => { let json = null; try { json = JSON.parse(data); } catch {} resolve({ status: resp.statusCode, json }); });
    });
    req.on('timeout', () => req.destroy(new Error('Roblox timeout')));
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}
async function robloxLookupUser(username) {
  const r = await httpsJson('POST', 'https://users.roblox.com/v1/usernames/users', { usernames: [username], excludeBannedUsers: true });
  const u = r.json && r.json.data && r.json.data[0];
  return u ? { id: String(u.id), name: u.name } : null;
}
async function robloxDescription(robloxId) {
  const r = await httpsJson('GET', `https://users.roblox.com/v1/users/${encodeURIComponent(robloxId)}`);
  return (r.json && r.json.description) || '';
}
// 'yes' | 'no' | 'private' | 'error'
async function robloxOwnsGamePass(robloxId, passId) {
  const r = await httpsJson('GET', `https://inventory.roblox.com/v1/users/${encodeURIComponent(robloxId)}/items/GamePass/${encodeURIComponent(passId)}`);
  if (r.status === 200) return r.json && Array.isArray(r.json.data) && r.json.data.length > 0 ? 'yes' : 'no';
  if (r.status === 403) return 'private';
  return 'error';
}
async function syncRobloxPurchases(discordId) {
  const rb = await GateRoblox.findOne({ discordId, verifiedAt: { $ne: null } }).lean();
  if (!rb) return { linked: false, credited: [], private: false };
  const pass = await GatePass.findOne({ discordId }).lean();
  const have = new Set(((pass && pass.purchases) || []).map(p => p.passId).filter(Boolean));
  const revoked = new Set((pass && pass.revokedPassIds) || []);
  const credited = []; let priv = false;
  for (const t of GATE_PASS_TIERS) {
    if (!t.gamePassId) continue;
    const pid = String(t.gamePassId);
    if (have.has(pid) || revoked.has(pid)) continue;
    const own = await robloxOwnsGamePass(rb.robloxId, pid);
    if (own === 'private') { priv = true; break; }
    if (own === 'yes') {
      await GatePass.updateOne({ discordId }, { $push: { purchases: { robux: t.robux, passId: pid, source: 'roblox', at: new Date() } } }, { upsert: true });
      credited.push(t.robux);
    }
  }
  return { linked: true, robloxName: rb.robloxName, private: priv, credited };
}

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
  doneAt:        { type: Date, default: null },  // quando completou TODOS os passos que o link pedia nesse momento (evento/destaque incluídos). Fica para sempre.
  viaPass:       { type: Boolean, default: false }, // desbloqueado com o passe de Robux (não conta no ranking)
  updatedAt:     { type: Date, default: Date.now }
});
// Um progresso por (link, conta Discord). Só se aplica a documentos com discordId.
gatedProgressSchema.index({ code: 1, discordId: 1 }, { unique: true, partialFilterExpression: { discordId: { $type: 'string' } } });
gatedProgressSchema.index({ sessionId: 1 });
gatedProgressSchema.index({ code: 1, pendingStep: 1, pendingIp: 1 });
gatedProgressSchema.index({ discordId: 1, updatedAt: -1 });
const GatedProgress = mongoose.model('GatedProgress', gatedProgressSchema);

// Um link desbloqueado fica desbloqueado. Se alguém completou os passos durante um
// evento/destaque (ex.: 3 em vez de 4) NÃO volta a pedir os que "faltam" quando a
// promoção acaba: conta o que já foi revelado, o que já foi completado (doneAt)
// ou o que ainda cumpre os passos exigidos agora.
function progressDone(prog, link, cfg) {
  return !!(prog && (prog.revealedAt || prog.doneAt || prog.completedSteps >= effectiveSteps(link, cfg)));
}

// Migração única no arranque: junta duplicados (mesma conta + mesmo link) e
// sincroniza os índices (remove o antigo índice único code+sessionId).
async function migrateGatedProgress() {
  try {
    const dups = await GatedProgress.aggregate([
      { $match: { discordId: { $ne: null } } },
      { $group: { _id: { code: '$code', discordId: '$discordId' }, docs: { $push: { id: '$_id', c: '$completedSteps', r: '$revealedAt' } }, n: { $sum: 1 } } },
      { $match: { n: { $gt: 1 } } }
    ]);
    for (const g of dups) {
      const best = g.docs.reduce((a, b) => (b.c > a.c ? b : a));
      const revealedAt = g.docs.map(d => d.r).filter(Boolean).sort((a, b) => a - b)[0] || null;
      await GatedProgress.updateOne({ _id: best.id }, { $set: { revealedAt } });
      await GatedProgress.deleteMany({ _id: { $in: g.docs.map(d => d.id).filter(id => String(id) !== String(best.id)) } });
    }
    await GatedProgress.syncIndexes();
  } catch (e) {
    console.error('Gated progress migration error:', e.message);
  }
}
if (mongoose.connection.readyState === 1) migrateGatedProgress();
else mongoose.connection.once('open', migrateGatedProgress);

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
const GATE_SESSION_MAX_IDLE_MS = 365 * 24 * 60 * 60 * 1000; // sessão expira após 1 ano sem uso
const GATE_COOKIE_MAX_AGE_MS = 365 * 24 * 60 * 60 * 1000;
async function getGateAccount(req) {
  const token = req.cookies && req.cookies[GATE_TOKEN_COOKIE];
  if (!token || typeof token !== 'string') return null;
  const account = await GateAccount.findOne({ sessionToken: token });
  if (!account) return null;
  const idle = Date.now() - new Date(account.lastSeen || 0).getTime();
  if (idle > GATE_SESSION_MAX_IDLE_MS) return null;
  if (idle > 60 * 60 * 1000) GateAccount.updateOne({ _id: account._id }, { lastSeen: new Date() }).catch(() => {});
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
function matchesImageMagic(data, mime) {
  let head;
  try { head = Buffer.from(String(data).replace(/^data:[^,]*,/, '').slice(0, 64), 'base64'); } catch { return false; }
  if (head.length < 12) return false;
  if (mime === 'image/png')  return head.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
  if (mime === 'image/jpeg') return head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff;
  if (mime === 'image/webp') return head.subarray(0, 4).toString('latin1') === 'RIFF' && head.subarray(8, 12).toString('latin1') === 'WEBP';
  return false;
}

app.post('/api/skins/:id/photos', express.json({ limit: '4mb' }), async (req, res) => {
  const sid = getSession(req, res);
  const { imageData, mimeType } = req.body || {};
  if (!imageData || typeof imageData !== 'string' || typeof mimeType !== 'string') return res.status(400).json({ error: 'No image data' });
  if (!['image/jpeg','image/png','image/webp'].includes(mimeType)) {
    return res.status(400).json({ error: 'Only JPEG, PNG or WebP allowed' });
  }
  // Check size (~2MB base64 limit)
  if (imageData.length > 2.8 * 1024 * 1024) {
    return res.status(400).json({ error: 'Image too large (max 2MB)' });
  }
  // O conteúdo tem de ser mesmo uma imagem do tipo declarado (não só o rótulo)
  if (!matchesImageMagic(imageData, mimeType)) {
    return res.status(400).json({ error: 'The file is not a valid JPEG, PNG or WebP image' });
  }
  // Check skin exists
  const skin = await Skin.findOne({ id: String(req.params.id) });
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
// Sem password/segredo por defeito: se faltarem no ambiente, gera valores
// aleatórios para esta execução e avisa nos logs (nunca usa valores públicos).
const OLD_DEFAULT_PW = 'rbxladmin2024';
const OLD_DEFAULT_SECRET = 'muda-esta-chave-no-env-admin';
let ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
if (!ADMIN_PASSWORD || ADMIN_PASSWORD === OLD_DEFAULT_PW || ADMIN_PASSWORD.length < 8) {
  ADMIN_PASSWORD = crypto.randomBytes(12).toString('base64url');
  console.error('⚠️  ADMIN_PASSWORD em falta, fraca ou igual à antiga por defeito. Define uma no ambiente!');
  console.error(`⚠️  Password temporária de admin (só para esta execução): ${ADMIN_PASSWORD}`);
}
let ADMIN_JWT_SECRET = process.env.ADMIN_JWT_SECRET || '';
if (!ADMIN_JWT_SECRET || ADMIN_JWT_SECRET === OLD_DEFAULT_SECRET || ADMIN_JWT_SECRET.length < 32) {
  ADMIN_JWT_SECRET = crypto.randomBytes(48).toString('hex');
  console.error('⚠️  ADMIN_JWT_SECRET em falta ou fraco (mín. 32 caracteres). A usar um segredo aleatório — as sessões de admin caem em cada reinício.');
}
const ADMIN_COOKIE = 'rbxl_admin_token';
const ADMIN_COOKIE_OPTS = {
  httpOnly: true,
  secure: IS_HTTPS,
  sameSite: 'strict',
  maxAge: 8 * 60 * 60 * 1000, // 8 horas
};

// Comparação em tempo constante (compara hashes, por isso não revela o tamanho)
const sha256 = (v) => crypto.createHash('sha256').update(String(v == null ? '' : v)).digest();
const safeEqual = (a, b) => crypto.timingSafeEqual(sha256(a), sha256(b));

// Anti força-bruta: máx. 10 falhas por IP por hora (login E header x-admin-pw).
const loginFailed = new Map(); // ip -> { count, resetAt }
const MAX_LOGIN_ATTEMPTS = 10;
const LOGIN_WINDOW_MS = 60 * 60 * 1000;
setInterval(() => {
  const now = Date.now();
  for (const [ip, r] of loginFailed) if (r.resetAt <= now) loginFailed.delete(ip);
}, 10 * 60 * 1000).unref();
function adminLockedMinutes(ip) {
  const r = loginFailed.get(ip);
  if (r && Date.now() < r.resetAt && r.count >= MAX_LOGIN_ATTEMPTS) return Math.ceil((r.resetAt - Date.now()) / 60000);
  return 0;
}
function adminRegisterFailure(ip) {
  const now = Date.now();
  let r = loginFailed.get(ip);
  if (!r || now >= r.resetAt) r = { count: 0, resetAt: now + LOGIN_WINDOW_MS };
  r.count++;
  loginFailed.set(ip, r);
}

// Gera um token JWT de sessão de admin (sem a password dentro).
// (Antes o payload tinha iat em milissegundos, o que fazia o token expirar
// só no ano 58819. Agora expira mesmo ao fim de 8h.)
function gerarTokenAdmin() {
  return jwt.sign({ admin: true }, ADMIN_JWT_SECRET, { expiresIn: '8h', algorithm: 'HS256' });
}

// O header x-admin-pw é legado. Podes desligá-lo com ADMIN_ALLOW_HEADER=false.
const ADMIN_ALLOW_HEADER = process.env.ADMIN_ALLOW_HEADER !== 'false';

function adminAuth(req, res, next) {
  const ip = getClientIp(req);
  const pwHeader = req.headers['x-admin-pw'];
  if (pwHeader) {
    if (!ADMIN_ALLOW_HEADER) return res.status(401).json({ error: 'Unauthorized' });
    const locked = adminLockedMinutes(ip);
    if (locked) return res.status(429).json({ error: `Too many failed attempts. Try again in ${locked} minute(s).` });
    if (safeEqual(pwHeader, ADMIN_PASSWORD)) return next();
    adminRegisterFailure(ip);
    return res.status(401).json({ error: 'Unauthorized' });
  }

  const token = req.cookies?.[ADMIN_COOKIE];
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    jwt.verify(token, ADMIN_JWT_SECRET, { algorithms: ['HS256'] });
    next();
  } catch {
    res.clearCookie(ADMIN_COOKIE);
    res.status(401).json({ error: 'Session expired. Please log in again.' });
  }
}

// ─── Admin: Login ────────────────────────────────────────────
app.post('/api/admin/login', (req, res) => {
  const ip = getClientIp(req);
  const locked = adminLockedMinutes(ip);
  if (locked) return res.status(429).json({ error: `Too many failed attempts. Try again in ${locked} minute(s).` });

  const password = req.body && typeof req.body.password === 'string' ? req.body.password : '';
  if (!password || !safeEqual(password, ADMIN_PASSWORD)) {
    adminRegisterFailure(ip);
    return res.status(401).json({ error: 'Wrong password' });
  }

  loginFailed.delete(ip);
  res.cookie(ADMIN_COOKIE, gerarTokenAdmin(), ADMIN_COOKIE_OPTS);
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
      { discordTag: { $regex: escapeRegex(String(q)), $options: 'i' } },
      { displayName: { $regex: escapeRegex(String(q)), $options: 'i' } }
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
    || await PartnerUser.findOne({ discordTag: { $regex: new RegExp('^' + escapeRegex(String(query)), 'i') } })
    || await PartnerUser.findOne({ displayName: { $regex: new RegExp('^' + escapeRegex(String(query)) + '$', 'i') } });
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
  if (!/^https?:\/\//i.test(targetUrl.trim())) return res.status(400).json({ error: 'O link tem de começar por http:// ou https://' });
  const stepCount = validStepCount(req.body.stepCount);
  if (!stepCount) return res.status(400).json({ error: 'O número de passos tem de ser entre 1 e 20' });
  try {
    const doc = await createGatedLinkDoc({ targetUrl, label, name: String(name || '').slice(0, 100), stepCount });
    if (req.body.imageData) {
      try { await storeGatedImageFromDataUrl(doc.code, req.body.imageData); }
      catch (e) { await GatedLink.deleteOne({ code: doc.code }); return res.status(400).json({ error: e.message }); }
    }
    if (Array.isArray(req.body.tags)) {
      await GatedLink.updateOne({ code: doc.code }, { $set: { tags: await validGateTagIds(req.body.tags) } });
    }
    res.json(await GatedLink.findOne({ code: doc.code }).lean());
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// Editar nome / foto de um link já criado (painel de admin do site)
// Muda o número de passos de um link já criado.
// - Quem JÁ ABRIU o link (ou já tinha feito todos os passos que ele pedia) fica com ele aberto para sempre,
//   mesmo que agora peça mais passos.
// - Quem estava a meio passa a precisar dos passos novos (continua de onde ficou).
// - Aumentar cria os links de Linkvertise dos passos novos sozinho; diminuir tira os últimos.
async function changeGateSteps(link, newCount) {
  const oldCount = link.steps.length;
  if (newCount === oldCount) return { changed: false, oldSteps: oldCount, newSteps: newCount, protectedCount: 0 };

  // 1) Guarda "já completou" para quem cumpria o que o link pedia ANTES da mudança
  //    (inclui quem acabou os passos mas ainda não tinha carregado em abrir o link).
  const cfg = await getGateConfig(true);
  const oldRequired = effectiveSteps(link, cfg);
  await GatedProgress.updateMany(
    { code: link.code, doneAt: null, revealedAt: null, completedSteps: { $gte: oldRequired } },
    { $set: { doneAt: new Date() } }
  );

  // 2) Ajusta os passos
  if (newCount > oldCount) {
    for (let n = oldCount + 1; n <= newCount; n++) {
      link.steps.push({ linkvertiseUrl: buildLinkvertiseUrl(`${SITE_URL}/api/gate/${link.code}/step/${n}/confirm`) });
    }
  } else {
    link.steps.splice(newCount, oldCount - newCount);
  }
  await link.save();
  invalidateGateConfig();

  // 3) Quantas pessoas ficam com o link aberto à conta da regra
  const protectedCount = await GatedProgress.countDocuments({
    code: link.code, $or: [{ doneAt: { $ne: null } }, { revealedAt: { $ne: null } }]
  });
  return { changed: true, oldSteps: oldCount, newSteps: newCount, protectedCount };
}

app.patch('/api/admin/gated-links/:code', adminAuth, async (req, res) => {
  const link = await GatedLink.findOne({ code: req.params.code });
  if (!link) return res.status(404).json({ error: 'Link não encontrado' });
  const { name, imageData, removeImage, tags } = req.body || {};
  try {
    if (typeof name === 'string') { link.name = name.trim().slice(0, 100); await link.save(); }
    if (Array.isArray(tags)) await GatedLink.updateOne({ code: link.code }, { $set: { tags: await validGateTagIds(tags) } });
    let stepsChange = null;
    if (req.body.stepCount !== undefined && req.body.stepCount !== null && req.body.stepCount !== '') {
      const n = validStepCount(req.body.stepCount);
      if (!n) return res.status(400).json({ error: 'O número de passos tem de ser entre 1 e 20' });
      stepsChange = await changeGateSteps(link, n);
    }
    if (removeImage) {
      await GatedImage.deleteOne({ code: link.code });
      await GatedLink.updateOne({ code: link.code }, { $set: { hasImage: false }, $inc: { imageVersion: 1 } });
    }
    if (imageData) await storeGatedImageFromDataUrl(link.code, imageData);
    res.json({ ...(await GatedLink.findOne({ code: link.code }).lean()), stepsChange });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

// ─── Admin: tags dos links bloqueados ──────────────────────────
app.get('/api/admin/gate-tags', adminAuth, async (req, res) => {
  const [tags, usage] = await Promise.all([
    GateTag.find().sort({ name: 1 }).lean(),
    GatedLink.aggregate([{ $unwind: '$tags' }, { $group: { _id: '$tags', n: { $sum: 1 } } }])
  ]);
  const used = Object.fromEntries(usage.map(u => [u._id, u.n]));
  res.json(tags.map(t => ({ id: t.id, name: t.name, links: used[t.id] || 0 })));
});

app.post('/api/admin/gate-tags', adminAuth, async (req, res) => {
  const name = String((req.body && req.body.name) || '').replace(/^#+/, '').replace(/\s+/g, ' ').trim().slice(0, 30);
  if (!name) return res.status(400).json({ error: 'Falta o nome da tag' });
  const exists = await GateTag.findOne({ name: { $regex: `^${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, $options: 'i' } }).lean();
  if (exists) return res.status(409).json({ error: 'Essa tag já existe' });
  const tag = await GateTag.create({ id: generateId(), name });
  res.json({ id: tag.id, name: tag.name, links: 0 });
});

app.delete('/api/admin/gate-tags/:id', adminAuth, async (req, res) => {
  const id = String(req.params.id);
  const result = await GateTag.deleteOne({ id });
  if (result.deletedCount === 0) return res.status(404).json({ error: 'Tag não encontrada' });
  await GatedLink.updateMany({ tags: id }, { $pull: { tags: id } }); // sai de todos os links
  res.json({ success: true });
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

function botView(l, cfg) {
  const feat = !!(cfg.featured && cfg.featured.code === l.code);
  return {
    code: l.code, name: l.name || l.label || '',
    steps: effectiveSteps(l, cfg), fullSteps: l.steps.length,
    clicks: l.clicks || 0, likes: (l.likedBy || []).length,
    featured: feat, featuredEndsAt: feat ? cfg.featured.endsAt : null,
    pinned: !!(cfg.pin && cfg.pin.code === l.code),
    hasImage: !!l.hasImage, imageVersion: l.imageVersion || 0,
    tags: l.tags || [],
    url: `${SITE_URL}/l/${l.code}`, createdAt: l.createdAt
  };
}

app.get('/api/bot/gated-links', botAuth, async (req, res) => {
  const [items, cfg] = await Promise.all([GatedLink.find().sort({ createdAt: -1 }).lean(), getGateConfig()]);
  res.json(items.map(l => botView(l, cfg)));
});

const DISCORD_ID_RE = /^\d{5,25}$/;
app.param('discordId', (req, res, next, val) => DISCORD_ID_RE.test(String(val)) ? next() : res.status(400).json({ error: 'Invalid Discord id' }));
const bodyDiscordId = (req) => { const v = String((req.body && req.body.discordId) || ''); return DISCORD_ID_RE.test(v) ? v : null; };

// ── Evento: todos os links precisam de uma fração dos passos durante X horas ──
app.get('/api/bot/gate-event', botAuth, async (req, res) => {
  const cfg = await getGateConfig(true);
  res.json(cfg.event ? { active: true, ...cfg.event } : { active: false });
});
app.post('/api/bot/gate-event', botAuth, async (req, res) => {
  const hours = Number(req.body && req.body.hours);
  const factor = Number(req.body && req.body.factor);
  const name = String((req.body && req.body.name) || 'Event').trim().slice(0, 60) || 'Event';
  if (!(hours >= 0.1 && hours <= 720)) return res.status(400).json({ error: 'hours has to be between 0.1 and 720' });
  if (!(factor >= 0.05 && factor <= 0.99)) return res.status(400).json({ error: 'The reduction has to be between 1% and 95%' });
  const d = await getGateConfigDoc();
  d.eventName = name; d.eventFactor = factor; d.eventEndsAt = new Date(Date.now() + hours * 3600 * 1000);
  await d.save();
  invalidateGateConfig();
  res.json({ active: true, name, factor, endsAt: d.eventEndsAt });
});
app.delete('/api/bot/gate-event', botAuth, async (req, res) => {
  const d = await getGateConfigDoc();
  const was = !!(d.eventEndsAt && d.eventEndsAt.getTime() > Date.now());
  d.eventEndsAt = null;
  await d.save();
  invalidateGateConfig();
  res.json({ ended: was });
});

// ── Destaque: de X em X dias escolhe 1 link (aleatório ou por critério) que fica 24h com X% menos passos ──
function featuredView(d) {
  const active = !!(d.featCode && d.featEndsAt && d.featEndsAt.getTime() > Date.now());
  return {
    enabled: true, active, code: active ? d.featCode : null,
    days: d.featDays, mode: d.featMode, percent: d.featPercent,
    hours: GATE_FEATURED_HOURS, endsAt: d.featEndsAt, nextAt: d.featNextAt || d.featEndsAt
  };
}
app.get('/api/bot/gate-featured', botAuth, async (req, res) => {
  await getGateConfig(true); // roda se já tiver expirado
  const d = await getGateConfigDoc();
  res.json(d.featEnabled ? featuredView(d) : { enabled: false });
});
app.post('/api/bot/gate-featured', botAuth, async (req, res) => {
  const days = parseInt(req.body && req.body.days, 10);
  const mode = ['random', 'best_rated', 'least_unlocked'].includes(req.body && req.body.mode) ? req.body.mode : 'random';
  const percent = req.body && req.body.percent != null ? parseInt(req.body.percent, 10) : GATE_FEATURED_DEFAULT_PERCENT;
  if (!(days >= 1 && days <= 90)) return res.status(400).json({ error: 'days has to be between 1 and 90' });
  if (!(percent >= 1 && percent <= 95)) return res.status(400).json({ error: 'percent has to be between 1 and 95' });
  if (!(await GatedLink.exists({}))) return res.status(400).json({ error: 'There are no links yet.' });
  const d = await getGateConfigDoc();
  d.featEnabled = true; d.featDays = days; d.featMode = mode; d.featPercent = percent;
  await rotateFeatured(d);
  invalidateGateConfig();
  res.json(featuredView(d));
});
app.post('/api/bot/gate-featured/rotate', botAuth, async (req, res) => {
  const d = await getGateConfigDoc();
  if (!d.featEnabled) return res.status(409).json({ error: 'not_enabled' });
  await rotateFeatured(d);
  invalidateGateConfig();
  res.json(featuredView(d));
});
app.delete('/api/bot/gate-featured', botAuth, async (req, res) => {
  const d = await getGateConfigDoc();
  const was = d.featEnabled;
  d.featEnabled = false; d.featCode = null; d.featEndsAt = null; d.featNextAt = null;
  await d.save();
  invalidateGateConfig();
  res.json({ disabled: !!was });
});

// ── Likes e "já desbloqueou?" ──
async function isUnlockedFor(link, discordId, cfg) {
  const prog = await GatedProgress.findOne({ code: link.code, discordId }).lean();
  return progressDone(prog, link, cfg);
}
app.get('/api/bot/gated-links/:code/me', botAuth, async (req, res) => {
  const discordId = String(req.query.discordId || '');
  if (!DISCORD_ID_RE.test(discordId)) return res.status(400).json({ error: 'Invalid Discord id' });
  const link = await GatedLink.findOne({ code: req.params.code }).lean();
  if (!link) return res.status(404).json({ error: 'Link not found' });
  const cfg = await getGateConfig();
  res.json({
    liked: (link.likedBy || []).includes(discordId),
    unlocked: await isUnlockedFor(link, discordId, cfg),
    likes: (link.likedBy || []).length
  });
});
app.post('/api/bot/gated-links/:code/like', botAuth, async (req, res) => {
  const discordId = bodyDiscordId(req);
  if (!discordId) return res.status(400).json({ error: 'Invalid Discord id' });
  const link = await GatedLink.findOne({ code: req.params.code }).lean();
  if (!link) return res.status(404).json({ error: 'Link not found' });
  const liked = (link.likedBy || []).includes(discordId);
  if (liked) {
    await GatedLink.updateOne({ code: link.code }, { $pull: { likedBy: discordId } });
  } else {
    if (!(await isUnlockedFor(link, discordId, await getGateConfig()))) return res.status(403).json({ error: 'not_unlocked' });
    await GatedLink.updateOne({ code: link.code }, { $addToSet: { likedBy: discordId } });
  }
  const fresh = await GatedLink.findOne({ code: link.code }, 'likedBy').lean();
  res.json({ liked: !liked, likes: (fresh.likedBy || []).length });
});

// ── Ranking: quem mais desbloqueou (só desbloqueios feitos no site com Discord) ──
app.get('/api/bot/gate-top', botAuth, async (req, res) => {
  const period = ['all', 'week', 'month'].includes(req.query.period) ? req.query.period : 'all';
  const revealed = { $ne: null };
  if (period !== 'all') revealed.$gte = new Date(Date.now() - (period === 'week' ? 7 : 30) * 24 * 60 * 60 * 1000);
  const rows = await GatedProgress.aggregate([
    { $match: { discordId: { $ne: null }, viaPass: { $ne: true }, revealedAt: revealed } },
    { $group: { _id: '$discordId', count: { $sum: 1 } } },
    { $sort: { count: -1, _id: 1 } },
    { $limit: 5000 }
  ]);
  const ranked = rows.map(r => ({ discordId: r._id, count: r.count, rank: 1 + rows.filter(o => o.count > r.count).length }));
  const me = String(req.query.discordId || '');
  const mine = ranked.find(r => r.discordId === me);
  const top = ranked.slice(0, 10);
  // 🏅 marca quem tem passe (apoiantes)
  const sup = new Set((await GatePass.find({ discordId: { $in: top.map(t => t.discordId) }, 'purchases.0': { $exists: true } }, 'discordId').lean()).map(x => x.discordId));
  res.json({ top: top.map(t => ({ ...t, supporter: sup.has(t.discordId) })), mine: mine ? { rank: mine.rank, count: mine.count } : null });
});

// ── Passe sem anúncios ──
app.get('/api/bot/gate-pass/:discordId', botAuth, async (req, res) => {
  const data = await buildPassData(req.params.discordId);
  // Prova social para o tutorial: quantos desbloquearam com passe nas últimas 24h e quantos apoiantes há
  const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const [passUnlocks24h, supporters] = await Promise.all([
    GatedProgress.countDocuments({ viaPass: true, revealedAt: { $gte: since } }),
    GatePass.countDocuments({ 'purchases.0': { $exists: true } })
  ]);
  res.json({ ...data, community: { passUnlocks24h, supporters } });
});
app.post('/api/bot/gate-pass/grant', botAuth, async (req, res) => {
  const discordId = bodyDiscordId(req);
  const robux = parseInt(req.body && req.body.robux, 10);
  if (!discordId) return res.status(400).json({ error: 'Invalid Discord id' });
  if (!GATE_PASS_TIERS.some(t => t.robux === robux)) {
    return res.status(400).json({ error: `No pass costs ${robux} Robux. Valid: ${GATE_PASS_TIERS.map(t => t.robux).join(', ')}` });
  }
  await GatePass.updateOne({ discordId }, {
    $push: { purchases: { robux, passId: '', source: 'grant', by: String((req.body && req.body.by) || ''), at: new Date() } }
  }, { upsert: true });
  res.json(await buildPassData(discordId));
});
app.delete('/api/bot/gate-pass/:discordId', botAuth, async (req, res) => {
  const discordId = req.params.discordId;
  const pass = await GatePass.findOne({ discordId }).lean();
  if (!pass || !pass.purchases.length) return res.json({ removed: false });
  // gamepasses comprados no Roblox não voltam a ser creditados (reembolso/engano)
  const robloxIds = pass.purchases.filter(p => p.source === 'roblox' && p.passId).map(p => p.passId);
  await GatePass.updateOne({ discordId }, {
    $set: { purchases: [], spentCodes: [], unlockedCodes: [] },
    $addToSet: { revokedPassIds: { $each: robloxIds } }
  });
  res.json({ removed: true });
});
app.post('/api/bot/gate-pass/sync', botAuth, async (req, res) => {
  const discordId = bodyDiscordId(req);
  if (!discordId) return res.status(400).json({ error: 'Invalid Discord id' });
  let sync;
  try { sync = await syncRobloxPurchases(discordId); }
  catch (e) { return res.status(502).json({ error: 'Could not reach Roblox right now' }); }
  res.json({ ...(await buildPassData(discordId)), sync });
});

// ─── Lógica partilhada entre o bot do Discord e o site ─────────────────────
// Cada função devolve { status, body } para os dois sítios responderem igual.

// Desbloquear um link com o passe (gasta 1 slot; "ilimitado" não gasta; já desbloqueado não gasta)
async function gatePremiumUnlock(code, discordId) {
  const link = await GatedLink.findOne({ code });
  if (!link) return { status: 404, body: { error: 'Link not found' } };
  const cfg = await getGateConfig();

  if (await isUnlockedFor(link, discordId, cfg)) {
    const d = await buildPassData(discordId);
    return { status: 200, body: { targetUrl: link.targetUrl, spent: false, unlimited: d.unlimited, remaining: d.remaining } };
  }

  const data = await buildPassData(discordId);
  if (!data.unlimited && data.remaining <= 0) return { status: 403, body: { error: 'no_slots', ...data } };

  let spent = false;
  if (!data.unlimited) {
    // atómico: não deixa gastar mais slots do que os que tem (cliques em simultâneo)
    const r = await GatePass.updateOne(
      { discordId, $expr: { $lt: [{ $size: '$spentCodes' }, data.slots] }, spentCodes: { $ne: link.code } },
      { $addToSet: { spentCodes: link.code, unlockedCodes: link.code } }
    );
    if (!r.modifiedCount) return { status: 403, body: { error: 'no_slots', ...(await buildPassData(discordId)) } };
    spent = true;
  } else {
    await GatePass.updateOne({ discordId }, { $addToSet: { unlockedCodes: link.code } });
  }

  await GatedProgress.findOneAndUpdate(
    { code: link.code, discordId },
    { $set: { revealedAt: new Date(), viaPass: true, updatedAt: new Date() }, $setOnInsert: { sessionId: 'pass-' + discordId, completedSteps: 0 } },
    { upsert: true }
  );
  await GatedLink.updateOne({ code: link.code }, { $inc: { clicks: 1 } });
  const streak = await recordLinkOpen(discordId);
  const after = await buildPassData(discordId);
  return { status: 200, body: { targetUrl: link.targetUrl, spent, unlimited: after.unlimited, remaining: after.remaining, streak } };
}

// ── Ligar a conta Roblox (prova: código na descrição do perfil) ──
const ROBLOX_CODE_MINUTES = 15;
async function gateRobloxStart(discordId, username) {
  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) return { status: 400, body: { error: 'That is not a valid Roblox username.' } };
  if (await GateRoblox.exists({ discordId, verifiedAt: { $ne: null } })) return { status: 409, body: { error: 'already_linked' } };
  let user;
  try { user = await robloxLookupUser(username); }
  catch (e) { return { status: 502, body: { error: 'Could not reach Roblox right now. Try again in a minute.' } }; }
  if (!user) return { status: 404, body: { error: 'Roblox user not found. Check the username.' } };
  if (await GateRoblox.exists({ robloxId: user.id, discordId: { $ne: discordId } })) return { status: 409, body: { error: 'roblox_taken' } };
  const code = 'verify-' + crypto.randomBytes(4).toString('hex');
  await GateRoblox.updateOne({ discordId }, {
    $set: { pendingCode: code, pendingRobloxId: user.id, pendingName: user.name, pendingAt: new Date() }
  }, { upsert: true });
  return { status: 200, body: { robloxName: user.name, code, expiresInMinutes: ROBLOX_CODE_MINUTES } };
}
async function gateRobloxVerify(discordId) {
  const rb = await GateRoblox.findOne({ discordId });
  const fresh = rb && rb.pendingCode && rb.pendingAt && (Date.now() - rb.pendingAt.getTime()) <= ROBLOX_CODE_MINUTES * 60 * 1000;
  if (!fresh) return { status: 400, body: { error: rb && rb.pendingCode ? 'The code expired. Run /link-roblox again.' : 'no_pending' } };
  let desc;
  try { desc = await robloxDescription(rb.pendingRobloxId); }
  catch (e) { return { status: 502, body: { error: 'Could not reach Roblox right now. Try again in a minute.' } }; }
  if (!desc.toLowerCase().includes(rb.pendingCode.toLowerCase())) {
    return { status: 400, body: { error: 'code_not_found', robloxName: rb.pendingName, code: rb.pendingCode } };
  }
  if (await GateRoblox.exists({ robloxId: rb.pendingRobloxId, discordId: { $ne: discordId } })) return { status: 409, body: { error: 'roblox_taken' } };
  rb.robloxId = rb.pendingRobloxId; rb.robloxName = rb.pendingName; rb.verifiedAt = new Date();
  rb.pendingCode = null; rb.pendingRobloxId = null; rb.pendingName = ''; rb.pendingAt = null;
  await rb.save();
  let sync;
  try { sync = await syncRobloxPurchases(discordId); } catch (e) { sync = { linked: true, robloxName: rb.robloxName, credited: [], private: false }; }
  return { status: 200, body: { ...(await buildPassData(discordId)), robloxName: rb.robloxName, sync } };
}

// ── Rotas do bot (só chamam a lógica partilhada) ──
const sendResult = (res, r) => res.status(r.status).json(r.body);
app.post('/api/bot/gated-links/:code/premium-unlock', botAuth, async (req, res) => {
  const discordId = bodyDiscordId(req);
  if (!discordId) return res.status(400).json({ error: 'Invalid Discord id' });
  sendResult(res, await gatePremiumUnlock(req.params.code, discordId));
});
app.post('/api/bot/roblox/start', botAuth, async (req, res) => {
  const discordId = bodyDiscordId(req);
  if (!discordId) return res.status(400).json({ error: 'Invalid Discord id' });
  sendResult(res, await gateRobloxStart(discordId, String((req.body && req.body.username) || '').trim()));
});
app.post('/api/bot/roblox/verify', botAuth, async (req, res) => {
  const discordId = bodyDiscordId(req);
  if (!discordId) return res.status(400).json({ error: 'Invalid Discord id' });
  sendResult(res, await gateRobloxVerify(discordId));
});

// ════════════════════════════════════════════════════════════════
// ─── Página pública "Links & Passes" (/passes) ────────────────
// Mesmos dados do bot, mas para o browser: a pessoa é reconhecida pelo
// cookie do login com Discord (gate_token), nunca por um ID enviado por ela.
// ════════════════════════════════════════════════════════════════
const passesLimiter = makeLimiter({
  windowMs: 60 * 1000, max: 20,
  key: (req) => (req.cookies && req.cookies[GATE_TOKEN_COOKIE]) || getClientIp(req),
  message: 'Too many requests. Try again in a minute.'
});

const publicTiers = () => GATE_PASS_TIERS.map(t => ({ robux: t.robux, slots: t.slots || 0, unlimited: !!t.unlimited, gamePassId: t.gamePassId || null }));

// Lista de links (sem o destino final nem os URLs dos passos) + evento + destaque
app.get('/api/passes/links', async (req, res) => {
  const [items, cfg, tags] = await Promise.all([GatedLink.find({}, '-targetUrl').sort({ createdAt: -1 }).lean(), getGateConfig(), GateTag.find().sort({ name: 1 }).lean()]);
  res.set('Cache-Control', 'no-store');
  res.json({
    links: items.map(l => botView(l, cfg)),
    tags: tags.map(t => ({ id: t.id, name: t.name })),
    event: cfg.event ? { name: cfg.event.name, factor: cfg.event.factor, endsAt: cfg.event.endsAt } : null,
    featuredPercent: cfg.featured ? cfg.featured.percent : null,
    streakRule: streakRule(cfg),
    inviteRule: inviteRule(cfg),
    weeklyRule: weeklyRule(cfg)
  });
});

// Top da semana atual (ao vivo) + vencedores da semana passada
app.get('/api/passes/weekly', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const cfg = await getGateConfig();
  const rule = weeklyRule(cfg);
  if (!rule) return res.json({ rule: null });
  const w = weekRange(Date.now());
  const [top, last] = await Promise.all([topUnlockers(w.start, w.end, 3), GateWeekly.findOne({ winners: { $ne: [] } }).sort({ weekKey: -1 }).lean()]);
  let mine = null;
  const account = await getGateAccount(req);
  if (account) {
    const all = await topUnlockers(w.start, w.end, 5000);
    const m = all.find(x => x.discordId === account.discordId);
    if (m) mine = { rank: m.rank, count: m.count };
  }
  res.json({
    rule, endsAt: new Date(w.end),
    top: top.map(t => ({ rank: t.rank, discordTag: t.discordTag, count: t.count, percent: [rule.p1, rule.p2, rule.p3][t.rank - 1] })),
    mine,
    last: last ? { weekKey: last.weekKey, winners: last.winners.map(x => ({ rank: x.rank, discordTag: x.discordTag, count: x.count, percent: x.percent })) } : null
  });
});

// Estado das minhas recompensas (streak + descontos ativos)
async function rewardsFor(discordId) {
  const cfg = await getGateConfig();
  const rule = streakRule(cfg);
  const d = await GateReward.findOne({ discordId }).lean();
  const today = dayKey(), yesterday = dayKey(Date.now() - 24 * 3600 * 1000);
  const now = Date.now();
  // se falhou um dia, o streak já está perdido (só se mostra se ainda for válido)
  const alive = d && (d.streakLast === today || d.streakLast === yesterday);
  const discounts = ((d && d.discounts) || []).filter(x => x.endsAt && new Date(x.endsAt).getTime() > now).map(x => ({ percent: x.percent, endsAt: x.endsAt, source: x.source }));
  return {
    streak: {
      rule,
      current: rule && alive ? d.streak : 0,
      doneToday: !!(d && d.streakLast === today),
      todayCount: d && d.dayKey === today ? d.dayCount : 0,
      wins: (d && d.streakWins) || 0
    },
    bonusSlots: (d && d.bonusSlots) || 0,
    discounts,
    invites: await invitesFor(discordId, cfg, d)
  };
}
async function invitesFor(discordId, cfg, d) {
  const rule = inviteRule(cfg);
  if (!rule) return { rule: null };
  const code = await getInviteCode(discordId);
  const [joined, total] = await Promise.all([
    GateReward.countDocuments({ invitedBy: discordId }),
    GateReward.countDocuments({ invitedBy: discordId, inviteDone: true })
  ]);
  const q = total;
  return {
    rule, code, path: '/i/' + code,
    joined, qualified: q,
    untilBatch: rule.batch > 0 && rule.batchSlots > 0 ? rule.batch - (q % rule.batch) : null,
    invitedBy: !!(d && d.invitedBy)
  };
}

// Quem sou eu + o meu passe. Sem login devolve só os escalões.
app.get('/api/passes/me', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const account = await getGateAccount(req);
  if (!account) {
    return res.json({ loggedIn: false, tiers: publicTiers(), firstBonus: { minSlots: GATE_FIRST_BONUS_MIN_SLOTS, extra: GATE_FIRST_BONUS_EXTRA } });
  }
  res.cookie(GATE_TOKEN_COOKIE, account.sessionToken, { httpOnly: true, secure: true, sameSite: 'lax', maxAge: GATE_COOKIE_MAX_AGE_MS });
  const id = account.discordId;
  const [data, pass] = await Promise.all([buildPassData(id), GatePass.findOne({ discordId: id }).lean()]);
  const codes = pass ? pass.unlockedCodes : [];
  const spent = pass ? pass.spentCodes : [];
  const links = codes.length ? await GatedLink.find({ code: { $in: codes } }, 'code name label').lean() : [];
  const nameOf = new Map(links.map(l => [l.code, l.name || l.label || 'Link ' + l.code]));
  const purchases = (pass ? pass.purchases : []).slice().sort((x, y) => new Date(x.at || 0) - new Date(y.at || 0)).map(p => p.robux);
  res.json({
    loggedIn: true,
    user: { discordId: id, discordTag: account.discordTag, avatar: account.avatar },
    ...data,
    purchases,
    supporter: purchases.length > 0,
    unlockedCodes: codes,
    usedNames: spent.map(c => nameOf.get(c) || 'Link ' + c),
    unlockedCount: codes.length,
    rewards: await rewardsFor(id)
  });
});

// Ligar a conta Roblox
app.post('/api/passes/roblox/start', passesLimiter, async (req, res) => {
  const account = await requireGateAccount(req, res); if (!account) return;
  sendResult(res, await gateRobloxStart(account.discordId, String((req.body && req.body.username) || '').trim()));
});
app.post('/api/passes/roblox/verify', passesLimiter, async (req, res) => {
  const account = await requireGateAccount(req, res); if (!account) return;
  sendResult(res, await gateRobloxVerify(account.discordId));
});

// "Check my purchases": volta a ler os gamepasses na Roblox
app.post('/api/passes/sync', passesLimiter, async (req, res) => {
  const account = await requireGateAccount(req, res); if (!account) return;
  let sync;
  try { sync = await syncRobloxPurchases(account.discordId); }
  catch (e) { return res.status(502).json({ error: 'Could not reach Roblox right now' }); }
  res.json({ ...(await buildPassData(account.discordId)), sync });
});

// 💎 Skip steps: desbloqueia com o passe e devolve o link final só a quem o pediu
app.post('/api/passes/unlock/:code', passesLimiter, async (req, res) => {
  const account = await requireGateAccount(req, res); if (!account) return;
  res.set('Cache-Control', 'no-store');
  sendResult(res, await gatePremiumUnlock(req.params.code, account.discordId));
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
  res.json({ success: true });
});

// ─── Gated Link — página pública e progressão anti-bypass ──────
// Janela de tempo em que um "pending" (cliquei em avançar) ainda é válido
// para ser confirmado quando o Linkvertise redireciona de volta.
const GATE_PENDING_WINDOW_MS = 6 * 60 * 60 * 1000; // 6 horas
// Tempo mínimo entre clicar em "continuar" e voltar do Linkvertise. Quem salta o
// Linkvertise abrindo o /confirm diretamente volta em milissegundos.
const GATE_MIN_STEP_MS = Math.max(0, parseInt(process.env.GATE_MIN_STEP_SECONDS || '8', 10) || 0) * 1000;

// Anti-bypass oficial do Linkvertise (opcional). Ativa-o em "Use anti-bypassing"
// nas definições da tua conta Linkvertise e põe o token no .env do site.
// Aceita os dois nomes: LINKVERTISE_ANTI_BYPASS_TOKEN e LINKVERTISE_ANTIBYPASS_TOKEN.
// O Linkvertise acrescenta ?hash=... ao destino; aqui confirma-se que o hash é válido.
const LV_ANTIBYPASS_TOKEN = (process.env.LINKVERTISE_ANTI_BYPASS_TOKEN || process.env.LINKVERTISE_ANTIBYPASS_TOKEN || '').trim();
console.log(LV_ANTIBYPASS_TOKEN
  ? '🛡️ Anti-bypass do Linkvertise: token encontrado, os hashes são verificados.'
  : '🛡️ Anti-bypass do Linkvertise: sem token — só tempo mínimo + referrer.');

// Pedido à API do Linkvertise. Devolve { status, body } ou { error }.
function lvRequest(hash) {
  return new Promise((resolve) => {
    const url = `https://publisher.linkvertise.com/api/v1/anti_bypassing?token=${encodeURIComponent(LV_ANTIBYPASS_TOKEN)}&hash=${encodeURIComponent(hash)}`;
    const r = https.get(url, { timeout: 6000 }, (resp) => {
      let body = '';
      resp.on('data', (c) => { body += c; if (body.length > 300) r.destroy(); });
      resp.on('end', () => resolve({ status: resp.statusCode, body }));
    });
    r.on('timeout', () => { r.destroy(); resolve({ error: 'timeout' }); });
    r.on('error', (e) => resolve({ error: (e && e.message) || 'erro de rede' }));
  });
}

// result: 'valid'   → o Linkvertise confirmou o hash
//         'invalid' → o Linkvertise respondeu e o hash NÃO é válido (bypass)
//         'error'   → não deu para verificar (404/5xx/timeout): não se bloqueia toda a gente por isso
async function verifyLinkvertiseHash(hash) {
  const h = String(hash || '');
  if (!h || h.length > 300) return { result: 'invalid', detail: 'sem hash na ligação' };
  const r = await lvRequest(h);
  if (r.error) return { result: 'error', detail: 'não deu para falar com o Linkvertise (' + r.error + ')' };
  if (r.status !== 200) {
    console.error(`Linkvertise anti-bypass: a API respondeu HTTP ${r.status} (confirma o token e o endpoint).`);
    return { result: 'error', detail: `API do Linkvertise: HTTP ${r.status}` };
  }
  // Só se considera "inválido" quando o Linkvertise diz CLARAMENTE false. Qualquer resposta
  // que não se perceba (JSON, HTML, mensagem de erro...) conta como "erro" e nunca bloqueia ninguém.
  const body = String(r.body || '').trim();
  const lower = body.toLowerCase();
  const shown = JSON.stringify(body.slice(0, 60));
  const saysTrue = /\btrue\b/.test(lower);
  const saysFalse = /\bfalse\b/.test(lower);
  if (saysTrue && !saysFalse) return { result: 'valid', detail: 'hash válido' };
  if (saysFalse && !saysTrue) return { result: 'invalid', detail: `o Linkvertise rejeitou o hash (resposta: ${shown})` };
  console.error(`Linkvertise anti-bypass: resposta inesperada ${shown}`);
  return { result: 'error', detail: `resposta inesperada do Linkvertise: ${shown}` };
}

// Decide o que fazer com o resultado (função pura).
// Só bloqueia se: modo "bloquear" + já se viu pelo menos 1 hash válido + o Linkvertise disse que este é falso.
function antiBypassDecision(mode, proven, verdict) {
  return { block: mode === 'enforce' && !!proven && verdict === false, hashProved: verdict === true };
}

// Registo em memória (desde o último reinício) para o painel de admin
const abStats = { counts: { ok: 0, blocked: 0, error: 0 }, recent: [] };
function recordAntiBypass(e) {
  if (e.verdict === true) abStats.counts.ok++;
  else if (e.verdict === 'error') abStats.counts.error++;
  else abStats.counts.blocked++;
  abStats.recent.unshift({ ...e, at: new Date() });
  if (abStats.recent.length > 30) abStats.recent.pop();
}

// Login com Discord é OBRIGATÓRIO para fazer os passos. O progresso fica
// guardado na conta Discord (não no browser), por isso não se perde ao mudar
// de browser/dispositivo.
const gateLoginUrl = (code) => '/api/gateauth/discord?from=' + encodeURIComponent(code);

// Liga à conta o progresso anónimo feito neste browser (cookie rbxl_sid) antes
// de iniciar sessão. Se a conta já tiver progresso nesse link, junta os dois
// (fica o maior número de passos).
async function claimAnonProgress(discordId, sid) {
  if (!sid) return;
  const anon = await GatedProgress.find({ sessionId: sid, discordId: null });
  for (const a of anon) {
    let mine = await GatedProgress.findOne({ code: a.code, discordId });
    if (!mine) {
      try { a.discordId = discordId; await a.save(); continue; } catch (e) {
        mine = await GatedProgress.findOne({ code: a.code, discordId });
      }
    }
    if (mine) {
      mine.completedSteps = Math.max(mine.completedSteps, a.completedSteps);
      mine.revealedAt = mine.revealedAt || a.revealedAt;
      mine.doneAt = mine.doneAt || a.doneAt;
      await mine.save();
      await GatedProgress.deleteOne({ _id: a._id });
    }
  }
}

async function getOrCreateProgress(code, account, req, res) {
  const sid = getSession(req, res);
  await claimAnonProgress(account.discordId, sid);
  let prog = await GatedProgress.findOne({ code, discordId: account.discordId });
  if (!prog) {
    try {
      prog = await GatedProgress.create({ code, sessionId: sid, discordId: account.discordId });
    } catch (e) {
      prog = await GatedProgress.findOne({ code, discordId: account.discordId }); // corrida rara
    }
  }
  return prog;
}

// Para endpoints JSON: 401 se não houver sessão Discord.
async function gateAccountOrJson401(req, res) {
  const account = await getGateAccount(req);
  if (!account) {
    res.status(401).json({ error: 'login_required', loginUrl: gateLoginUrl(req.params.code) });
    return null;
  }
  return account;
}

app.get('/api/gate/:code/status', async (req, res) => {
  const account = await gateAccountOrJson401(req, res); if (!account) return;
  const link = await GatedLink.findOne({ code: req.params.code }).lean();
  if (!link) return res.status(404).json({ error: 'Link não encontrado' });
  const prog = await getOrCreateProgress(req.params.code, account, req, res);
  const cfg = await cfgFor(account.discordId);
  const total = effectiveSteps(link, cfg);
  const isDone = progressDone(prog, link, cfg);
  const tagDocs = (link.tags && link.tags.length) ? await GateTag.find({ id: { $in: link.tags } }).sort({ name: 1 }).lean() : [];
  res.json({
    label: link.label,
    name: link.name || '',
    hasImage: !!link.hasImage,
    imageVersion: link.imageVersion || 0,
    tags: tagDocs.map(t => t.name),
    clicks: link.clicks || 0,
    likes: (link.likedBy || []).length,
    totalSteps: total,
    fullSteps: link.steps.length,
    event: cfg.event ? { name: cfg.event.name, endsAt: cfg.event.endsAt } : null,
    featured: !!(cfg.featured && cfg.featured.code === link.code),
    completedSteps: isDone ? Math.max(prog.completedSteps, total) : prog.completedSteps,
    done: isDone,
    revealed: !!prog.revealedAt
  });
});

// O utilizador navega (não fetch) para aqui para avançar para o próximo passo.
// Só deixa avançar para o passo que realmente falta — não dá para saltar.
app.get('/api/gate/:code/step/:n/go', async (req, res) => {
  const account = await getGateAccount(req);
  if (!account) return res.redirect(gateLoginUrl(req.params.code));
  const link = await GatedLink.findOne({ code: req.params.code }).lean();
  if (!link) return res.status(404).send('Link não encontrado.');
  const n = parseInt(req.params.n, 10);
  const prog = await getOrCreateProgress(req.params.code, account, req, res);

  const goCfg = await cfgFor(account.discordId);
  if (progressDone(prog, link, goCfg)) return res.redirect('/l/' + req.params.code); // já desbloqueado: não pede mais passos
  if (!Number.isInteger(n) || n !== prog.completedSteps + 1 || n > effectiveSteps(link, goCfg)) {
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

// Destino final de cada Linkvertise (gerado automaticamente).
app.get('/api/gate/:code/step/:n/confirm', async (req, res) => {
  const n = parseInt(req.params.n, 10);
  const code = req.params.code;
  const account = await getGateAccount(req);
  let prog = null;

  if (account) {
    prog = await getOrCreateProgress(code, account, req, res);
  } else {
    // Rede de segurança: se o cookie de login não sobreviveu à ida ao
    // Linkvertise (browsers dentro de apps, modo privado, Safari/iOS),
    // reconhece a conta pelo IP que clicou em "continuar" para este passo.
    const fallback = await GatedProgress.findOne({
      code, pendingStep: n, pendingIp: getClientIp(req), discordId: { $ne: null }
    }).sort({ pendingAt: -1 });
    if (fallback && fallback.pendingAt && (Date.now() - fallback.pendingAt.getTime()) <= GATE_PENDING_WINDOW_MS) {
      prog = fallback;
    }
  }

  const fail = (msg) => res.status(403).send(
    `<!doctype html><meta charset="utf-8"><body style="background:#0d0d1a;color:#e8e8ff;font-family:sans-serif;padding:40px;text-align:center">
      <h2>${msg}</h2>
      <p><a href="/l/${encodeURIComponent(code)}" style="color:#7289da">Voltar e tentar novamente</a></p>
    </body>`
  );

  if (!prog) return fail('Sessão não encontrada. Inicia sessão com Discord e volta a abrir o link.');
  if (prog.pendingStep !== n) return fail('Passo inválido ou fora de ordem.');
  if (!prog.pendingAt || (Date.now() - prog.pendingAt.getTime()) > GATE_PENDING_WINDOW_MS) {
    return fail('Este passo expirou. Volta a tentar.');
  }
  if ((Date.now() - prog.pendingAt.getTime()) < GATE_MIN_STEP_MS) {
    return fail('Foste demasiado rápido. Completa o passo no Linkvertise e tenta outra vez.');
  }
  // Anti-bypass do Linkvertise: enforce = bloqueia | log = só regista | off = desligado
  const abCfg = await getGateConfig();
  const abMode = abCfg.abMode;
  let hashProved = false; // hash válido substitui a verificação por referrer
  if (LV_ANTIBYPASS_TOKEN && abMode !== 'off') {
    const hash = req.query.hash;
    const v = hash ? await verifyLinkvertiseHash(hash) : { result: 'invalid', detail: 'sem hash na ligação' };
    const verdict = v.result === 'valid' ? true : (v.result === 'invalid' ? false : 'error');
    const dec = antiBypassDecision(abMode, abCfg.abProven, verdict);
    const pending = abMode === 'enforce' && !abCfg.abProven && verdict !== true ? ' · (bloqueio ainda inativo: falta ver 1 hash válido)' : '';
    recordAntiBypass({ verdict, code, step: n, hasHash: !!hash, detail: v.detail + pending });
    if (verdict === true && !abCfg.abProven) {
      GateConfig.updateOne({ key: 'main' }, { abProven: true }).then(invalidateGateConfig).catch(() => {});
    }
    if (dec.block) return fail('Não foi possível validar o passo no Linkvertise. Volta a tentar.');
    hashProved = dec.hashProved;
  }
  if (!hashProved) {
    // Verificação de referrer: o Linkvertise deve ter sido a origem do redirect.
    const referer = (req.get('referer') || '').toLowerCase();
    if (referer && !referer.includes('linkvertise') && !referer.includes('link-to.net')) {
      return fail('Não passaste pelo Linkvertise. Usa o botão da página.');
    }
  }

  prog.completedSteps = Math.max(prog.completedSteps, n);
  prog.pendingStep = null;
  prog.pendingAt = null;
  prog.updatedAt = new Date();
  // Completou os passos que o link pedia AGORA (talvez com evento/destaque):
  // fica desbloqueado para sempre, mesmo que depois voltem a pedir mais.
  const doneLink = await GatedLink.findOne({ code }).lean();
  if (doneLink && !prog.doneAt && prog.completedSteps >= effectiveSteps(doneLink, await cfgFor(prog.discordId))) {
    prog.doneAt = new Date();
  }
  await prog.save();

  res.redirect('/l/' + code);
});

app.get('/api/gate/:code/reveal', async (req, res) => {
  const account = await gateAccountOrJson401(req, res); if (!account) return;
  const link = await GatedLink.findOne({ code: req.params.code });
  if (!link) return res.status(404).json({ error: 'Link não encontrado' });
  const prog = await getOrCreateProgress(req.params.code, account, req, res);
  if (!progressDone(prog, link, await cfgFor(account.discordId))) {
    return res.status(403).json({ error: 'Ainda faltam passos' });
  }
  let streak = null;
  if (!prog.revealedAt) {
    prog.revealedAt = new Date();
    await prog.save();
    link.clicks += 1;
    await link.save();
    streak = await recordLinkOpen(account.discordId);
  }
  res.json({ targetUrl: link.targetUrl, streak });
});

// Página pública: sem sessão Discord, vai primeiro para o login e volta aqui.
app.get('/l/:code', async (req, res) => {
  const account = await getGateAccount(req);
  if (!account) return res.redirect(gateLoginUrl(req.params.code));
  res.sendFile(path.join(__dirname, 'public', 'gate.html'));
});


// Link de convite: guarda quem convidou durante 30 dias e manda para a página
app.get('/i/:code', (req, res) => {
  const c = String(req.params.code || '').toLowerCase();
  if (/^[a-f0-9]{8}$/.test(c)) res.cookie(GATE_REF_COOKIE, c, { httpOnly: true, secure: true, sameSite: 'lax', maxAge: 30 * 24 * 3600 * 1000 });
  res.redirect('/passes');
});

// ─── Admin: recompensas (streak, convites) ──────────────────────
const streakCfgOut = (d) => ({
  enabled: !!d.streakEnabled, days: d.streakDays, minLinks: d.streakMinLinks,
  type: d.streakRewardType, slots: d.streakSlots, percent: d.streakPercent, percentDays: d.streakPercentDays
});
const inviteCfgOut = (d) => ({
  enabled: !!d.inviteEnabled, percent: d.invitePercent, days: d.inviteDays,
  minLinks: d.inviteMinLinks, batch: d.inviteBatch, batchSlots: d.inviteBatchSlots
});
const weeklyCfgOut = (d) => ({ enabled: !!d.weeklyEnabled, p1: d.weeklyP1, p2: d.weeklyP2, p3: d.weeklyP3, days: d.weeklyDays });
app.get('/api/admin/rewards-config', adminAuth, async (req, res) => {
  const d = await getGateConfigDoc();
  res.json({ streak: streakCfgOut(d), invite: inviteCfgOut(d), weekly: weeklyCfgOut(d) });
});
app.post('/api/admin/rewards-config', adminAuth, async (req, res) => {
  const b = (req.body && req.body.streak) || {};
  const int = (v, lo, hi) => { const n = parseInt(v, 10); return Number.isInteger(n) && n >= lo && n <= hi ? n : null; };
  const d = await getGateConfigDoc();
  if ('enabled' in b) d.streakEnabled = !!b.enabled;
  if ('type' in b) { if (!['slot', 'percent'].includes(b.type)) return res.status(400).json({ error: 'Tipo de prémio inválido' }); d.streakRewardType = b.type; }
  for (const [key, field, lo, hi, label] of [
    ['days', 'streakDays', 1, 60, 'Dias seguidos (1-60)'],
    ['minLinks', 'streakMinLinks', 1, 50, 'Links por dia (1-50)'],
    ['slots', 'streakSlots', 1, 100, 'Links grátis (1-100)'],
    ['percent', 'streakPercent', 1, 100, 'Percentagem (1-100)'],
    ['percentDays', 'streakPercentDays', 1, 30, 'Duração do desconto em dias (1-30)']
  ]) {
    if (!(key in b)) continue;
    const n = int(b[key], lo, hi);
    if (n === null) return res.status(400).json({ error: label + ' inválido' });
    d[field] = n;
  }
  const ib = req.body && req.body.invite;
  if (ib) {
    if ('enabled' in ib) d.inviteEnabled = !!ib.enabled;
    for (const [key, field, lo, hi, label] of [
      ['percent', 'invitePercent', 1, 100, 'Percentagem por amigo (1-100)'],
      ['days', 'inviteDays', 1, 30, 'Dias do desconto (1-30)'],
      ['minLinks', 'inviteMinLinks', 1, 50, 'Links que o amigo abre (1-50)'],
      ['batch', 'inviteBatch', 0, 100, 'Amigos por prémio (0-100)'],
      ['batchSlots', 'inviteBatchSlots', 0, 100, 'Links grátis por prémio (0-100)']
    ]) {
      if (!(key in ib)) continue;
      const n = int(ib[key], lo, hi);
      if (n === null) return res.status(400).json({ error: label + ' inválido' });
      d[field] = n;
    }
  }
  const wb = req.body && req.body.weekly;
  if (wb) {
    if ('enabled' in wb) d.weeklyEnabled = !!wb.enabled;
    for (const [key, field, lo, hi, label] of [
      ['p1', 'weeklyP1', 0, 100, '% do 1º (0-100)'], ['p2', 'weeklyP2', 0, 100, '% do 2º (0-100)'],
      ['p3', 'weeklyP3', 0, 100, '% do 3º (0-100)'], ['days', 'weeklyDays', 1, 30, 'Dias do desconto (1-30)']
    ]) {
      if (!(key in wb)) continue;
      const n = int(wb[key], lo, hi);
      if (n === null) return res.status(400).json({ error: label + ' inválido' });
      d[field] = n;
    }
  }
  await d.save();
  invalidateGateConfig();
  res.json({ streak: streakCfgOut(d), invite: inviteCfgOut(d), weekly: weeklyCfgOut(d) });
});

// ─── Admin: dar descontos de passos a pessoas específicas ─────────
// POST   /api/admin/discounts      { discordIds: [...], percent: 1-100, days: 1-365 }
// GET    /api/admin/discounts      descontos de admin ainda ativos
// DELETE /api/admin/discounts/:id  retira um desconto de admin
// Usa o mesmo array GateReward.discounts que o streak/convites/top semanal,
// por isso soma com eles (máx. 100%) e expira sozinho pelo endsAt.
app.post('/api/admin/discounts', adminAuth, async (req, res) => {
  const b = req.body || {};
  const ids = [...new Set((Array.isArray(b.discordIds) ? b.discordIds : []).map(String))]
    .filter(id => /^\d{15,25}$/.test(id)).slice(0, 100);
  const percent = Math.round(Number(b.percent));
  const days = Math.round(Number(b.days));
  if (!ids.length) return res.status(400).json({ error: 'Nenhum ID Discord válido.' });
  if (!(percent >= 1 && percent <= 100)) return res.status(400).json({ error: 'Percentagem inválida (1-100).' });
  if (!(days >= 1 && days <= 365)) return res.status(400).json({ error: 'Dias inválidos (1-365).' });

  // só quem já entrou no site com Discord (evita criar registos para IDs errados)
  const known = new Set((await GateAccount.find({ discordId: { $in: ids } }, 'discordId').lean()).map(a => a.discordId));
  const skipped = ids.filter(id => !known.has(id));
  const endsAt = new Date(Date.now() + days * 24 * 3600 * 1000);
  for (const discordId of ids.filter(id => known.has(id))) {
    await GateReward.updateOne(
      { discordId },
      { $push: { discounts: { percent, endsAt, source: 'admin' } }, $set: { updatedAt: new Date() } },
      { upsert: true }
    );
  }
  res.json({ ok: true, granted: known.size, skipped, endsAt });
});

app.get('/api/admin/discounts', adminAuth, async (req, res) => {
  const now = new Date();
  const docs = await GateReward.find(
    { discounts: { $elemMatch: { source: 'admin', endsAt: { $gt: now } } } }, 'discordId discounts'
  ).lean();
  const accs = await GateAccount.find({ discordId: { $in: docs.map(d => d.discordId) } }, 'discordId discordTag').lean();
  const tagOf = new Map(accs.map(a => [a.discordId, a.discordTag]));
  const discounts = [];
  for (const d of docs) {
    for (const x of d.discounts || []) {
      if (x.source === 'admin' && x.endsAt && new Date(x.endsAt) > now) {
        discounts.push({ id: String(x._id), discordId: d.discordId, discordTag: tagOf.get(d.discordId) || '', percent: x.percent, endsAt: x.endsAt });
      }
    }
  }
  discounts.sort((a, b) => new Date(a.endsAt) - new Date(b.endsAt));
  res.json({ discounts });
});

app.delete('/api/admin/discounts/:id', adminAuth, async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: 'ID inválido' });
  const r = await GateReward.updateOne(
    { discounts: { $elemMatch: { _id: req.params.id, source: 'admin' } } },
    { $pull: { discounts: { _id: req.params.id, source: 'admin' } } }
  );
  if (!r.modifiedCount) return res.status(404).json({ error: 'Desconto não encontrado' });
  res.json({ ok: true });
});

// ─── Admin: anti-bypass do Linkvertise ─────────────────────────
app.get('/api/admin/anti-bypass', adminAuth, async (req, res) => {
  const cfg = await getGateConfig(true);
  res.json({ mode: cfg.abMode, proven: cfg.abProven, tokenSet: !!LV_ANTIBYPASS_TOKEN, counts: abStats.counts, recent: abStats.recent });
});
app.post('/api/admin/anti-bypass', adminAuth, async (req, res) => {
  const mode = req.body && req.body.mode;
  if (!['enforce', 'log', 'off'].includes(mode)) return res.status(400).json({ error: 'Modo inválido' });
  const d = await getGateConfigDoc();
  d.abMode = mode;
  await d.save();
  invalidateGateConfig();
  res.json({ mode });
});
app.post('/api/admin/anti-bypass/test', adminAuth, async (req, res) => {
  if (!LV_ANTIBYPASS_TOKEN) return res.json({ ok: false, message: 'Falta LINKVERTISE_ANTI_BYPASS_TOKEN no .env do site.' });
  const r = await lvRequest('teste-' + Date.now());
  if (r.error) return res.json({ ok: false, message: 'Não deu para falar com o Linkvertise: ' + r.error });
  const body = String(r.body || '').trim();
  if (r.status === 200 && /^(true|false)$/i.test(body)) {
    return res.json({ ok: true, message: 'O Linkvertise respondeu ao pedido (rejeitou o hash de teste, como esperado). Se num passo real aparecer ✅ abaixo, está tudo certo.' });
  }
  res.json({ ok: false, message: `O Linkvertise respondeu HTTP ${r.status}${body ? ': ' + body.slice(0, 120) : ''}` });
});

// ─── Admin: desbloqueios por pessoa ─────────────────────────────
app.get('/api/admin/gate-unlocks', adminAuth, async (req, res) => {
  const q = String(req.query.q || '').trim().slice(0, 64).toLowerCase();
  const links = await GatedLink.find({}, 'code').lean();
  const codes = links.map(l => l.code);
  const rows = await GatedProgress.aggregate([
    { $match: { discordId: { $ne: null }, revealedAt: { $ne: null }, code: { $in: codes } } },
    { $group: { _id: '$discordId', count: { $sum: 1 }, last: { $max: '$revealedAt' } } },
    { $sort: { count: -1, last: -1 } }
  ]);
  const accounts = await GateAccount.find({ discordId: { $in: rows.map(r => r._id) } }, 'discordId discordTag').lean();
  const tagOf = new Map(accounts.map(a => [a.discordId, a.discordTag]));
  let people = rows.map(r => ({ discordId: r._id, discordTag: tagOf.get(r._id) || '', count: r.count, last: r.last }));
  if (q) people = people.filter(p => p.discordTag.toLowerCase().includes(q) || p.discordId.startsWith(q));
  res.json({ people: people.slice(0, 50), totalPeople: people.length, totalLinks: codes.length });
});
app.get('/api/admin/gate-unlocks/:discordId', adminAuth, async (req, res) => {
  const discordId = req.params.discordId;
  const [progresses, links, account] = await Promise.all([
    GatedProgress.find({ discordId, revealedAt: { $ne: null } }).sort({ revealedAt: -1 }).lean(),
    GatedLink.find({}, 'code name label').lean(),
    GateAccount.findOne({ discordId }, 'discordTag').lean()
  ]);
  const byCode = new Map(links.map(l => [l.code, l]));
  const unlocked = progresses.filter(p => byCode.has(p.code)).map(p => {
    const l = byCode.get(p.code);
    return { code: p.code, name: l.name || l.label || 'Link ' + p.code, via: p.viaPass ? 'pass' : 'ads', at: p.revealedAt };
  });
  const pass = await buildPassData(discordId);
  res.json({
    discordId, discordTag: account ? account.discordTag : '',
    count: unlocked.length, totalLinks: links.length,
    pass: { unlimited: pass.unlimited, slots: pass.slots, used: pass.used },
    robloxName: pass.robloxName, unlocked
  });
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
  let from = (req.query.from || '').toString().trim().slice(0, 32);
  if (!/^[A-Za-z0-9_-]*$/.test(from)) from = '';
  const params = new URLSearchParams({
    client_id: DISCORD_CLIENT_ID,
    redirect_uri: GATE_DISCORD_REDIRECT,
    response_type: 'code',
    scope: 'identify',
    state: oauthStateStart(res, 'gate_oauth', from)
  });
  res.redirect(`https://discord.com/oauth2/authorize?${params}`);
});

app.get('/api/gateauth/callback', async (req, res) => {
  const { code, error, state } = req.query;
  const stateFrom = oauthStateCheck(req, res, 'gate_oauth', state);
  if (error || !code || typeof code !== 'string' || stateFrom === null) return res.redirect('/passes?auth=error');
  try {
    const tokens = await discordTokenExchange(code, GATE_DISCORD_REDIRECT);
    if (tokens.error) return res.redirect('/passes?auth=error');
    const profile = await discordGetUser(tokens.access_token);
    if (!profile.id) return res.redirect('/passes?auth=error');
    const avatarUrl = profile.avatar
      ? `https://cdn.discordapp.com/avatars/${profile.id}/${profile.avatar}.png?size=128`
      : `https://cdn.discordapp.com/embed/avatars/${(parseInt(profile.id) >> 22) % 6}.png`;

    let account = await GateAccount.findOne({ discordId: profile.id });
    const isNewAccount = !account;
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
    // Reutiliza o token que já existe: entrar noutro aparelho não desliga os outros.
    if (!account.sessionToken) account.sessionToken = uuidv4() + '-' + uuidv4();
    account.lastSeen = new Date();
    await account.save();

    // Link any anonymous progress already made on this browser (rbxl_sid
    // cookie) to the Discord account, so nothing you'd already started is lost.
    const anonSid = req.cookies && req.cookies[SESSION_COOKIE];
    await claimAnonProgress(profile.id, anonSid);

    res.cookie(GATE_TOKEN_COOKIE, account.sessionToken, {
      httpOnly: true, secure: true, sameSite: 'lax',
      maxAge: GATE_COOKIE_MAX_AGE_MS // 1 ano
    });

    // Convite: só conta se a conta é NOVA (quem já tinha conta não pode ser "convidado")
    if (isNewAccount && req.cookies && req.cookies[GATE_REF_COOKIE]) await attachInvite(profile.id, String(req.cookies[GATE_REF_COOKIE]));
    res.clearCookie(GATE_REF_COOKIE);

    const from = /^[A-Za-z0-9_-]{0,32}$/.test(stateFrom) ? stateFrom : '';
    if (from === '__lv__') return res.redirect('/linkvertise');
    if (from === '__passes__') return res.redirect('/passes');
    res.redirect(from ? `/l/${from}` : '/passes');
  } catch (e) {
    console.error('Gate Discord OAuth error:', e.message);
    res.redirect('/passes?auth=error');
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
  const cfg = await cfgFor(account.discordId);
  const out = progresses
    .filter(p => linkByCode[p.code])
    .map(p => {
      const link = linkByCode[p.code];
      return {
        code: p.code,
        label: link.label || '',
        name: link.name || '',
        totalSteps: effectiveSteps(link, cfg),
        completedSteps: progressDone(p, link, cfg) ? Math.max(p.completedSteps, effectiveSteps(link, cfg)) : p.completedSteps,
        done: progressDone(p, link, cfg),
        revealed: !!p.revealedAt,
        updatedAt: p.updatedAt
      };
    });
  res.json(out);
});

// ─── Linkvertise Gen — gerador rápido em /linkvertise (exige login Discord) ──
// Gera o link monetizado no servidor (para poder ficar associado a quem o pediu)
// e grava um registo para o admin conseguir ver quem gerou o quê.
const lvGenLimiter = makeLimiter({
  windowMs: 10 * 60 * 1000, max: 30,
  key: (req) => (req.cookies && req.cookies[GATE_TOKEN_COOKIE]) || getClientIp(req),
  message: 'Geraste links a mais. Espera uns minutos.'
});
app.post('/api/linkvertise/generate', lvGenLimiter, async (req, res) => {
  const account = await requireGateAccount(req, res); if (!account) return;

  let url = (req.body && req.body.url || '').toString().trim();
  if (!url || url.length > 2000) return res.status(400).json({ error: 'Introduz um link válido.' });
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

// A antiga página de perfil foi substituída pela página Links & Passes.
app.get('/profile', (req, res) => res.redirect('/passes'));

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
  let ref = (req.query.ref || '').toString().trim().toUpperCase().slice(0, 12);
  if (!/^[A-Z0-9]*$/.test(ref)) ref = '';
  const params = new URLSearchParams({
    client_id: DISCORD_CLIENT_ID,
    redirect_uri: DISCORD_REDIRECT,
    response_type: 'code',
    scope: 'identify',   // only needs basic profile, no email, no guilds
    state: oauthStateStart(res, 'partner_oauth', ref)
  });
  res.redirect(`https://discord.com/oauth2/authorize?${params}`);
});

// Step 2: Discord redirects back here with ?code=
app.get('/api/partner/auth/callback', async (req, res) => {
  const { code, error, state } = req.query;
  const refFromState = oauthStateCheck(req, res, 'partner_oauth', state);
  if (error || !code || typeof code !== 'string' || refFromState === null) return res.redirect('/partner?auth=error');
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
      const refCode = String(refFromState).trim().toUpperCase();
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

// Página pública com a lista de links e os passes (login com Discord).
app.get(['/passes', '/all-links'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'links-and-passes.html'));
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
  const status = (err && (err.status || err.statusCode)) || 500;
  // Só mostra a mensagem em erros 4xx (do cliente); os 5xx não revelam detalhes internos.
  res.status(status).json({ error: status < 500 && err && err.message ? err.message : 'Internal server error' });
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
