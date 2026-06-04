# RBXL Skin Gallery

A web gallery for sharing and rating Roblox skins.

## Features
- Browse skins with filters (gender, sort order)
- Like / Dislike — **one vote per IP per skin**, toggleable
- Top 10 leaderboard by gender
- Submit skins — avatar fetched automatically from Roblox
- Delete your own skins
- Data persists in `data.json` on the server

---

## Deploy to Render (free tier)

### 1. Push to GitHub
```bash
git init
git add .
git commit -m "Initial commit"
git remote add origin https://github.com/YOUR_USERNAME/rbxl-skin-gallery.git
git push -u origin main
```

### 2. Create a Web Service on Render
1. Go to https://render.com and sign in
2. Click **New → Web Service**
3. Connect your GitHub repo
4. Fill in:
   - **Name:** rbxl-skin-gallery
   - **Runtime:** Node
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
   - **Plan:** Free
5. Click **Create Web Service**

### 3. Persistent Disk (optional but recommended)
By default, Render's free tier resets the filesystem on each deploy — meaning `data.json` is lost.

To keep data permanently:
1. In your Render service, go to **Disks**
2. Add a disk:
   - **Mount Path:** `/opt/render/project/src`
   - **Size:** 1 GB (free tier allows 1 GB)

Or use a free external database like [MongoDB Atlas](https://www.mongodb.com/atlas) or [Turso](https://turso.tech).

---

## Run locally
```bash
npm install
npm start
```
Open http://localhost:3000
