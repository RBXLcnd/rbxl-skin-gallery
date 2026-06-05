const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const https = require('https');
const http = require('http');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ─── Data ─────────────────────────────────────────────────────
const DATA_FILE = path.join(__dirname, 'data.json');

function generateId() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
}

const SEED_DATA = [
  // ── Original skins ──
  { id: "moovbs2y1mnw", username: "MapMapwappy",         gender: "female", description: "Best avatar for any scenario", likes: [], dislikes: [], createdAt: "2026-05-02T21:43:12.106Z" },
  { id: "mopfw8hntj01", username: "Danidearcher",        gender: "male",   description: "Man in suit",                  likes: [], dislikes: [], createdAt: "2026-05-03T07:18:58.811Z" },
  { id: "mophgve1xm0y", username: "dimpIezxblvckcat",   gender: "female", description: "Super hot",                    likes: [], dislikes: [], createdAt: "2026-05-03T08:03:01.223Z" },
  { id: "mopor7sldnti", username: "ibig102",             gender: "female", description: ".",                            likes: [], dislikes: [], createdAt: "2026-05-03T11:27:01.173Z" },
  { id: "mopoy8l61mx5", username: "PutThePhonesDown",   gender: "female", description: ".",                            likes: [], dislikes: [], createdAt: "2026-05-03T11:32:28.794Z" },
  { id: "mopp0mywghzs", username: "WithergjkAB",        gender: "female", description: ".",                            likes: [], dislikes: [], createdAt: "2026-05-03T11:34:20.694Z" },
  { id: "mopp2wsna5me", username: "insenity32",          gender: "male",   description: ".",                            likes: [], dislikes: [], createdAt: "2026-05-03T11:36:06.791Z" },
  { id: "mopp4tc4dihu", username: "Kenshin80820",        gender: "female", description: ".",                            likes: [], dislikes: [], createdAt: "2026-05-03T11:37:35.620Z" },
  { id: "mopp5oy1m80t", username: "Blooswraith",        gender: "other",  description: "Furry Male",                   likes: [], dislikes: [], createdAt: "2026-05-03T11:38:16.791Z" },
  { id: "moq2huohhb78", username: "North_cats5",        gender: "female", description: "Idk what to say",              likes: [], dislikes: [], createdAt: "2026-05-03T17:51:38.897Z" },
  { id: "mouro4t4nhuq", username: "Astro45523",         gender: "female", description: "Idk",                         likes: [], dislikes: [], createdAt: "2026-05-07T00:47:27.065Z" },
  // ── New females ──
  { id: generateId(), username: "lovevrid",             gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "pretzelzwitdip",       gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "derGamerboy0815",      gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "FranzDB1",             gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "Ben_Ten1268",          gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "Bibii_EmoGirl",        gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "Larigamer50007",       gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "IlikeCats1a",          gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "ertherthhvcvc",        gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "TrickyTheGOD_mad",     gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "qwa6",                 gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "Daresky_19",           gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "wellumaga",            gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "YukiKitty06",          gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "buttsec",              gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "kittyd0llsized",       gender: "female", description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  // ── New males ──
  { id: generateId(), username: "MrMertCHYELLOW",      gender: "male",   description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "limonhusik",           gender: "male",   description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "micnald",              gender: "male",   description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
  { id: generateId(), username: "FriendlySpiderman761", gender: "male",   description: ".", likes: [], dislikes: [], createdAt: new Date().toISOString() },
];

function loadData() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
      if (Array.isArray(parsed) && parsed.length > 0) {
        // Merge: add any seed usernames not already in saved data
        const existingUsernames = new Set(parsed.map(p => p.username.toLowerCase()));
        const toAdd = SEED_DATA.filter(s => !existingUsernames.has(s.username.toLowerCase()));
        if (toAdd.length > 0) {
          console.log(`Adding ${toAdd.length} new seed skins to existing data`);
          const merged = [...parsed, ...toAdd];
          fs.writeFileSync(DATA_FILE, JSON.stringify(merged, null, 2));
          return merged;
        }
        return parsed;
      }
    }
  } catch (e) {
    console.error('Failed to load data:', e.message);
  }
  console.log('Using seed data');
  return SEED_DATA.map(p => ({ ...p }));
}

function saveData() {
  try { fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2)); }
  catch (e) { console.error('Failed to save:', e.message); }
}

let db = loadData();

// ─── Roblox helpers ───────────────────────────────────────────
function fetchJSON(url, method = 'GET', body = null) {
  return new Promise((resolve) => {
    const lib = url.startsWith('https') ? https : http;
    const bodyStr = body ? JSON.stringify(body) : null;
    const options = {
      method,
      headers: {
        'User-Agent': 'Mozilla/5.0',
        'Content-Type': 'application/json',
        ...(bodyStr ? { 'Content-Length': Buffer.byteLength(bodyStr) } : {})
      }
    };
    const req = lib.request(url, options, (res) => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => { try { resolve(JSON.parse(data)); } catch { resolve(null); } });
    });
    req.on('error', () => resolve(null));
    if (bodyStr) req.write(bodyStr);
    req.end();
  });
}

async function getRobloxUserId(username) {
  const data = await fetchJSON('https://users.roblox.com/v1/usernames/users', 'POST', {
    usernames: [username], excludeBannedUsers: false
  });
  return data?.data?.[0]?.id || null;
}

async function getRobloxAvatarUrl(userId) {
  const data = await fetchJSON(
    `https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=${userId}&size=420x420&format=Png&isCircular=false`
  );
  return data?.data?.[0]?.imageUrl || null;
}

// ─── Avatar proxy — fetches fresh from Roblox every time ──────
// GET /api/avatar/:username  → streams the image
app.get('/api/avatar/:username', async (req, res) => {
  const { username } = req.params;
  try {
    const userId = await getRobloxUserId(username);
    if (!userId) return res.status(404).send('User not found');

    const avatarUrl = await getRobloxAvatarUrl(userId);
    if (!avatarUrl) return res.status(404).send('Avatar not found');

    // Proxy the image
    const lib = avatarUrl.startsWith('https') ? https : http;
    const imgReq = lib.get(avatarUrl, { headers: { 'User-Agent': 'Mozilla/5.0' } }, (imgRes) => {
      res.setHeader('Content-Type', imgRes.headers['content-type'] || 'image/png');
      res.setHeader('Cache-Control', 'public, max-age=3600'); // cache 1h on client
      imgRes.pipe(res);
    });
    imgReq.on('error', () => res.status(500).send('Failed to fetch image'));
  } catch (e) {
    res.status(500).send('Error');
  }
});

// ─── Helpers ──────────────────────────────────────────────────
function generateIdNew() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
}

function getClientIP(req) {
  const fw = req.headers['x-forwarded-for'];
  if (fw) return fw.split(',')[0].trim();
  return req.socket?.remoteAddress || 'unknown';
}

function normalizeGender(raw) {
  const g = (raw || '').toLowerCase().trim();
  if (g.includes('female') || g === 'f' || g.includes('girl') || g.includes('woman')) return 'female';
  if (g === 'male' || g === 'm' || g.includes('boy') || g === 'man') return 'male';
  return 'other';
}

function publicSkin(skin, ip) {
  const liked = skin.likes.includes(ip);
  const disliked = skin.dislikes.includes(ip);
  return {
    id: skin.id,
    username: skin.username,
    gender: skin.gender,
    description: skin.description,
    // Always use proxy URL so images never expire
    avatarUrl: `/api/avatar/${encodeURIComponent(skin.username)}`,
    submittedBy: skin.submittedBy || null,
    createdAt: skin.createdAt,
    likes: skin.likes.length,
    dislikes: skin.dislikes.length,
    score: skin.likes.length - skin.dislikes.length,
    voted: skin.submittedBy === ip ? 'own' : liked ? 'like' : disliked ? 'dislike' : null
  };
}

// ─── API ──────────────────────────────────────────────────────
app.get('/api/skins/stats', (req, res) => {
  res.json({
    total: db.length,
    female: db.filter(p => p.gender === 'female').length,
    male: db.filter(p => p.gender === 'male').length,
    other: db.filter(p => p.gender === 'other').length
  });
});

app.get('/api/skins/mine', (req, res) => {
  const ip = getClientIP(req);
  res.json(db.filter(p => p.submittedBy === ip).map(s => publicSkin(s, ip)));
});

app.get('/api/skins/top', (req, res) => {
  const ip = getClientIP(req);
  const gender = req.query.gender || 'any';
  let result = [...db];
  if (gender !== 'any') result = result.filter(p => p.gender === gender);
  result.sort((a, b) => (b.likes.length - b.dislikes.length) - (a.likes.length - a.dislikes.length));
  res.json(result.slice(0, 10).map(s => publicSkin(s, ip)));
});

app.get('/api/skins', (req, res) => {
  const ip = getClientIP(req);
  const gender = req.query.gender || 'any';
  const sort = req.query.sort || 'newest';
  let result = [...db];
  if (gender !== 'any') result = result.filter(p => p.gender === gender);
  if (sort === 'newest') result.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  else if (sort === 'oldest') result.sort((a, b) => new Date(a.createdAt) - new Date(b.createdAt));
  else if (sort === 'top') result.sort((a, b) => (b.likes.length - b.dislikes.length) - (a.likes.length - a.dislikes.length));
  else { for (let i = result.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [result[i], result[j]] = [result[j], result[i]]; } }
  res.json(result.map(s => publicSkin(s, ip)));
});

app.post('/api/skins', async (req, res) => {
  const { username, gender: genderRaw, description } = req.body;
  if (!username?.trim()) return res.status(400).json({ error: 'Username is required' });
  if (!description?.trim()) return res.status(400).json({ error: 'Description is required' });
  const exists = db.find(p => p.username.toLowerCase() === username.trim().toLowerCase());
  if (exists) return res.status(409).json({ error: 'A skin with this username already exists' });
  const ip = getClientIP(req);
  const gender = normalizeGender(genderRaw);
  const skin = {
    id: generateIdNew(),
    username: username.trim(),
    gender,
    description: description.trim().slice(0, 500),
    submittedBy: ip,
    likes: [],
    dislikes: [],
    createdAt: new Date().toISOString()
  };
  db.push(skin);
  saveData();
  res.status(201).json(publicSkin(skin, ip));
});

app.post('/api/skins/:id/vote', (req, res) => {
  const { type } = req.body;
  if (!['like', 'dislike'].includes(type)) return res.status(400).json({ error: 'type must be like or dislike' });
  const skin = db.find(p => p.id === req.params.id);
  if (!skin) return res.status(404).json({ error: 'Skin not found' });
  const ip = getClientIP(req);
  if (skin.submittedBy === ip) return res.status(403).json({ error: "You can't vote on your own skin" });
  skin.likes = skin.likes || [];
  skin.dislikes = skin.dislikes || [];
  if (type === 'like') {
    if (skin.likes.includes(ip)) skin.likes = skin.likes.filter(x => x !== ip);
    else { skin.likes.push(ip); skin.dislikes = skin.dislikes.filter(x => x !== ip); }
  } else {
    if (skin.dislikes.includes(ip)) skin.dislikes = skin.dislikes.filter(x => x !== ip);
    else { skin.dislikes.push(ip); skin.likes = skin.likes.filter(x => x !== ip); }
  }
  saveData();
  res.json(publicSkin(skin, ip));
});

app.delete('/api/skins/:id', (req, res) => {
  const ip = getClientIP(req);
  const idx = db.findIndex(p => p.id === req.params.id && p.submittedBy === ip);
  if (idx === -1) return res.status(404).json({ error: 'Skin not found or not yours' });
  db.splice(idx, 1);
  saveData();
  res.json({ success: true });
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`🚀 RBXL Skin Gallery on port ${PORT}`);
  console.log(`📦 ${db.length} skins loaded`);
});
