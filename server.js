const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const https = require('https');
const http = require('http');

const app = express();
const PORT = process.env.PORT || 3000;

// ─── Middleware ───────────────────────────────────────────────
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ─── Data persistence ─────────────────────────────────────────
const DATA_FILE = path.join(__dirname, 'data.json');

const SEED_DATA = [
  { id: "moovbs2y1mnw", username: "MapMapwappy", gender: "female", description: "Best avatar for any scenario", avatarUrl: "https://tr.rbxcdn.com/30DAY-AvatarHeadshot-1E2F6A3B2A919F9E048AF156998F67A6-Png/420/420/AvatarHeadshot/Png/noFilter", likes: [], dislikes: [], createdAt: "2026-05-02T21:43:12.106Z" },
  { id: "mopfw8hntj01", username: "Danidearcher", gender: "male", description: "Man in suit", avatarUrl: "https://tr.rbxcdn.com/30DAY-AvatarHeadshot-706AE6955F4BD6D4F3AEBAFAE3D3229E-Png/420/420/AvatarHeadshot/Png/noFilter", likes: [], dislikes: [], createdAt: "2026-05-03T07:18:58.811Z" },
  { id: "mophgve1xm0y", username: "dimpIezxblvckcat", gender: "female", description: "Super hot", avatarUrl: "https://tr.rbxcdn.com/30DAY-AvatarHeadshot-824ED7D53D4E0D97FEDC3A9A4FD70789-Png/420/420/AvatarHeadshot/Png/noFilter", likes: [], dislikes: [], createdAt: "2026-05-03T08:03:01.223Z" },
  { id: "mopor7sldnti", username: "ibig102", gender: "female", description: ".", avatarUrl: "https://tr.rbxcdn.com/30DAY-AvatarHeadshot-00802CD2CACF412737B926ABFF36B764-Png/420/420/AvatarHeadshot/Png/noFilter", likes: [], dislikes: [], createdAt: "2026-05-03T11:27:01.173Z" },
  { id: "mopoy8l61mx5", username: "PutThePhonesDown", gender: "female", description: ".", avatarUrl: "https://tr.rbxcdn.com/30DAY-AvatarHeadshot-346B14170BA84CFCB4A68F62EB4BC77E-Png/420/420/AvatarHeadshot/Png/noFilter", likes: [], dislikes: [], createdAt: "2026-05-03T11:32:28.794Z" },
  { id: "mopp0mywghzs", username: "WithergjkAB", gender: "female", description: ".", avatarUrl: "https://tr.rbxcdn.com/30DAY-AvatarHeadshot-A9DBE38B3CD9287EA267A0AF8919AC1B-Png/420/420/AvatarHeadshot/Png/noFilter", likes: [], dislikes: [], createdAt: "2026-05-03T11:34:20.694Z" },
  { id: "mopp2wsna5me", username: "insenity32", gender: "male", description: ".", avatarUrl: "https://tr.rbxcdn.com/30DAY-AvatarHeadshot-D44D833BADDD67E69A889E6B24C67A9E-Png/420/420/AvatarHeadshot/Png/noFilter", likes: [], dislikes: [], createdAt: "2026-05-03T11:36:06.791Z" },
  { id: "mopp4tc4dihu", username: "Kenshin80820", gender: "female", description: ".", avatarUrl: "https://tr.rbxcdn.com/30DAY-AvatarHeadshot-6BEEA08AC8C22C908FAE91CB129A099D-Png/420/420/AvatarHeadshot/Png/noFilter", likes: [], dislikes: [], createdAt: "2026-05-03T11:37:35.620Z" },
  { id: "mopp5oy1m80t", username: "Blooswraith", gender: "other", description: "Furry Male", avatarUrl: "https://tr.rbxcdn.com/30DAY-AvatarHeadshot-8E7571B08FF04A5FA8EC7B489C38A4C6-Png/420/420/AvatarHeadshot/Png/noFilter", likes: [], dislikes: [], createdAt: "2026-05-03T11:38:16.791Z" },
  { id: "moq2huohhb78", username: "North_cats5", gender: "female", description: "Idk what to say", avatarUrl: "https://tr.rbxcdn.com/30DAY-AvatarHeadshot-7CFE31953E2EC19CC20B0ABB0139B3A6-Png/420/420/AvatarHeadshot/Png/noFilter", likes: [], dislikes: [], createdAt: "2026-05-03T17:51:38.897Z" },
  { id: "mouro4t4nhuq", username: "Astro45523", gender: "female", description: "Idk", avatarUrl: "https://tr.rbxcdn.com/30DAY-AvatarHeadshot-3C1D52AA3F4C13C5B56127761365E1C4-Png/420/420/AvatarHeadshot/Png/noFilter", likes: [], dislikes: [], createdAt: "2026-05-07T00:47:27.065Z" }
];

function loadData() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const raw = fs.readFileSync(DATA_FILE, 'utf8');
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed) && parsed.length > 0) return parsed;
    }
  } catch (e) {
    console.error('Failed to load data:', e.message);
  }
  console.log('Using seed data');
  return SEED_DATA.map(p => ({ ...p, likes: [], dislikes: [] }));
}

function saveData() {
  try {
    fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2));
  } catch (e) {
    console.error('Failed to save data:', e.message);
  }
}

let db = loadData();

// ─── Helpers ──────────────────────────────────────────────────
function generateId() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
}

function getClientIP(req) {
  const forwarded = req.headers['x-forwarded-for'];
  if (forwarded) return forwarded.split(',')[0].trim();
  return req.socket?.remoteAddress || 'unknown';
}

function normalizeGender(raw) {
  const g = raw.toLowerCase().trim();
  if (g.includes('female') || g === 'f' || g.includes('girl') || g.includes('woman')) return 'female';
  if (g === 'male' || g === 'm' || g.includes('boy') || g === 'man') return 'male';
  return 'other';
}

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
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try { resolve(JSON.parse(data)); } catch { resolve(null); }
      });
    });
    req.on('error', () => resolve(null));
    if (bodyStr) req.write(bodyStr);
    req.end();
  });
}

async function getRobloxAvatar(username) {
  try {
    const userData = await fetchJSON(
      'https://users.roblox.com/v1/usernames/users',
      'POST',
      { usernames: [username], excludeBannedUsers: false }
    );
    if (!userData?.data?.[0]?.id) return null;
    const userId = userData.data[0].id;
    const avatarData = await fetchJSON(
      `https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=${userId}&size=420x420&format=Png&isCircular=false`
    );
    return avatarData?.data?.[0]?.imageUrl || null;
  } catch { return null; }
}

// ─── Public skin view (strips vote arrays, adds user-specific vote state) ────
function publicSkin(skin, ip) {
  const liked = skin.likes.includes(ip);
  const disliked = skin.dislikes.includes(ip);
  return {
    id: skin.id,
    username: skin.username,
    gender: skin.gender,
    description: skin.description,
    avatarUrl: skin.avatarUrl,
    submittedBy: skin.submittedBy || null,
    createdAt: skin.createdAt,
    likes: skin.likes.length,
    dislikes: skin.dislikes.length,
    score: skin.likes.length - skin.dislikes.length,
    voted: liked ? 'like' : disliked ? 'dislike' : null
  };
}

// ─── API Routes ───────────────────────────────────────────────

// GET /api/skins — list all skins with vote state for current IP
app.get('/api/skins', (req, res) => {
  const ip = getClientIP(req);
  const gender = req.query.gender || 'any';
  const sort = req.query.sort || 'newest';

  let result = [...db];
  if (gender !== 'any') result = result.filter(p => p.gender === gender);

  if (sort === 'newest') result.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  else if (sort === 'oldest') result.sort((a, b) => new Date(a.createdAt) - new Date(b.createdAt));
  else if (sort === 'top') result.sort((a, b) => (b.likes.length - b.dislikes.length) - (a.likes.length - a.dislikes.length));
  else {
    // random — shuffle
    for (let i = result.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [result[i], result[j]] = [result[j], result[i]];
    }
  }

  res.json(result.map(s => publicSkin(s, ip)));
});

// GET /api/skins/top — top 10
app.get('/api/skins/top', (req, res) => {
  const ip = getClientIP(req);
  const gender = req.query.gender || 'any';

  let result = [...db];
  if (gender !== 'any') result = result.filter(p => p.gender === gender);
  result.sort((a, b) => (b.likes.length - b.dislikes.length) - (a.likes.length - a.dislikes.length));
  result = result.slice(0, 10);

  res.json(result.map(s => publicSkin(s, ip)));
});

// GET /api/skins/stats — global counts
app.get('/api/skins/stats', (req, res) => {
  res.json({
    total: db.length,
    female: db.filter(p => p.gender === 'female').length,
    male: db.filter(p => p.gender === 'male').length,
    other: db.filter(p => p.gender === 'other').length
  });
});

// POST /api/skins — submit a new skin
app.post('/api/skins', async (req, res) => {
  const { username, gender: genderRaw, description } = req.body;
  if (!username || typeof username !== 'string' || username.trim().length === 0) {
    return res.status(400).json({ error: 'Username is required' });
  }
  if (!description || typeof description !== 'string' || description.trim().length === 0) {
    return res.status(400).json({ error: 'Description is required' });
  }

  const gender = normalizeGender(genderRaw || 'other');
  const ip = getClientIP(req);

  // Check duplicate username (case-insensitive)
  const exists = db.find(p => p.username.toLowerCase() === username.trim().toLowerCase());
  if (exists) {
    return res.status(409).json({ error: 'A skin with this username already exists' });
  }

  const avatarUrl = await getRobloxAvatar(username.trim());

  const skin = {
    id: generateId(),
    username: username.trim(),
    gender,
    description: description.trim().slice(0, 500),
    avatarUrl,
    submittedBy: ip,
    likes: [],
    dislikes: [],
    createdAt: new Date().toISOString()
  };

  db.push(skin);
  saveData();

  res.status(201).json(publicSkin(skin, ip));
});

// POST /api/skins/:id/vote — like or dislike (one vote per IP per skin, toggleable)
app.post('/api/skins/:id/vote', (req, res) => {
  const { type } = req.body; // 'like' | 'dislike'
  if (!['like', 'dislike'].includes(type)) {
    return res.status(400).json({ error: 'type must be like or dislike' });
  }

  const skin = db.find(p => p.id === req.params.id);
  if (!skin) return res.status(404).json({ error: 'Skin not found' });

  const ip = getClientIP(req);

  // Can't vote on your own skin
  if (skin.submittedBy === ip) {
    return res.status(403).json({ error: "You can't vote on your own skin" });
  }

  skin.likes = skin.likes || [];
  skin.dislikes = skin.dislikes || [];

  if (type === 'like') {
    if (skin.likes.includes(ip)) {
      // toggle off
      skin.likes = skin.likes.filter(x => x !== ip);
    } else {
      skin.likes.push(ip);
      skin.dislikes = skin.dislikes.filter(x => x !== ip);
    }
  } else {
    if (skin.dislikes.includes(ip)) {
      skin.dislikes = skin.dislikes.filter(x => x !== ip);
    } else {
      skin.dislikes.push(ip);
      skin.likes = skin.likes.filter(x => x !== ip);
    }
  }

  saveData();
  res.json(publicSkin(skin, ip));
});

// DELETE /api/skins/:id — delete own skin
app.delete('/api/skins/:id', (req, res) => {
  const ip = getClientIP(req);
  const idx = db.findIndex(p => p.id === req.params.id && p.submittedBy === ip);
  if (idx === -1) return res.status(404).json({ error: 'Skin not found or not yours' });
  db.splice(idx, 1);
  saveData();
  res.json({ success: true });
});

// GET /api/skins/mine — skins submitted by current IP
app.get('/api/skins/mine', (req, res) => {
  const ip = getClientIP(req);
  const mine = db.filter(p => p.submittedBy === ip);
  res.json(mine.map(s => publicSkin(s, ip)));
});

// ─── Catch-all: serve index.html for SPA ─────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ─── Start ────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`🚀 RBXL Skin Gallery running on port ${PORT}`);
  console.log(`📦 Loaded ${db.length} skins`);
});
