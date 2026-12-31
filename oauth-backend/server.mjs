import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { URL } from 'node:url';

const PORT = Number(process.env.PORT || 8080);
const CLIENT_ID = (process.env.BIG_GAMES_CLIENT_ID || '').trim();
const CLIENT_SECRET = (process.env.BIG_GAMES_CLIENT_SECRET || '').trim();
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '');
const FRONTEND_URL = (process.env.FRONTEND_URL || 'https://highereconomicsrevision.co.uk/enchants/trace/').trim();
const REDIRECT_URI = (process.env.REDIRECT_URI || FRONTEND_URL).trim();
const NTFY_BASE = (process.env.NTFY_BASE || 'https://ntfy.sh').trim().replace(/\/+$/, '');
const DATA_FILE = process.env.DATA_FILE || '/tmp/ps99-oauth-tracer-store.json';

const BIG_GAMES_OAUTH_AUTHORIZE = 'https://db.biggames.io/oauth/authorize';
const BIG_GAMES_OAUTH_TOKEN = 'https://db.biggames.io/oauth/token';
const BIG_GAMES_API_BASE = 'https://ps99.biggamesapi.io';

const OAUTH_SCOPES = [
  'player-data:pet-simulator-99:profile:read',
  'player-data:pet-simulator-99:inventory:read',
  'player-data:pet-simulator-99:trades:read',
  'player-data:pet-simulator-99:booth:read',
  'player-data:pet-simulator-99:mail:read',
].join(' ');

// --- Persistent Store (invites + tokens) ---
const invites = new Map();
const pendingStates = new Map(); // state -> { inviteId, codeVerifier, createdAt }
const publicPlayerCache = new Map(); // slugLower -> { data, fetchedAt }
const PUBLIC_CACHE_TTL_MS = 3 * 60 * 1000;

function loadStore() {
  try {
    if (!fs.existsSync(DATA_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    if (Array.isArray(raw.invites)) {
      for (const inv of raw.invites) {
        if (inv && inv.inviteId) invites.set(inv.inviteId, inv);
      }
    }
  } catch (err) {
    console.warn('[store] Could not load persisted invites:', err.message);
  }
}

function saveStore() {
  try {
    const dir = path.dirname(DATA_FILE);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const payload = { invites: Array.from(invites.values()) };
    fs.writeFileSync(DATA_FILE, JSON.stringify(payload), { mode: 0o600 });
  } catch (err) {
    console.warn('[store] Could not persist invites:', err.message);
  }
}

loadStore();

// --- Helpers ---
function b64url(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function randomToken(bytes = 24) {
  return b64url(crypto.randomBytes(bytes));
}

function sha256B64url(str) {
  return b64url(crypto.createHash('sha256').update(str).digest());
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function getBaseUrl(req) {
  if (PUBLIC_BASE_URL) return PUBLIC_BASE_URL;
  const proto = (req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim();
  const host = (req.headers['x-forwarded-host'] || req.headers.host || `localhost:${PORT}`).split(',')[0].trim();
  return `${proto}://${host}`;
}

function setCorsHeaders(req, res) {
  const origin = req.headers.origin || '*';
  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Owner-Secret');
}

function sendJson(req, res, statusCode, body) {
  setCorsHeaders(req, res);
  res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

function sendHtml(res, statusCode, html) {
  res.writeHead(statusCode, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(html);
}

async function readJsonBody(req, maxBytes = 256 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8').trim();
      if (!text) return resolve({});
      try {
        resolve(JSON.parse(text));
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function checkOwnerSecret(invite, req, parsedUrl) {
  const provided = String(
    req.headers['x-owner-secret'] || parsedUrl.searchParams.get('secret') || ''
  ).trim();
  if (!provided || !invite?.ownerSecret) return false;
  const a = Buffer.from(provided);
  const b = Buffer.from(invite.ownerSecret);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

// --- BIG Games API Calls ---
async function fetchBigGames(endpoint, options = {}, retries = 2) {
  const url = `${BIG_GAMES_API_BASE}${endpoint}`;
  const headers = {
    Accept: 'application/json',
    'User-Agent': 'PS99-Enchants-Tracer/1.0',
    ...(options.headers || {}),
  };
  for (let attempt = 0; attempt <= retries; attempt++) {
    const resp = await fetch(url, { ...options, headers });
    if (resp.status === 429 && attempt < retries) {
      const retryAfter = Number(resp.headers.get('retry-after') || 2);
      const waitMs = Math.min(Math.max(retryAfter, 1), 8) * 1000;
      await new Promise(r => setTimeout(r, waitMs));
      continue;
    }
    const text = await resp.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = { status: 'error', error: { message: text.slice(0, 200) } };
    }
    return { ok: resp.ok, status: resp.status, json };
  }
  return { ok: false, status: 429, json: { status: 'error', error: { message: 'Rate limit exceeded' } } };
}

async function fetchAuthenticatedAccount(accessToken) {
  const headers = { Authorization: `Bearer ${accessToken}` };
  const endpoints = [
    ['profile', '/v1/account/profile'],
    ['inventory', '/v1/account/inventory'],
    ['trades', '/v1/account/trades'],
    ['booth', '/v1/account/booth'],
    ['mail', '/v1/account/mail'],
  ];

  const results = {};
  const errors = {};
  let authFailed = false;

  await Promise.all(
    endpoints.map(async ([key, ep]) => {
      const res = await fetchBigGames(ep, { headers });
      if (res.status === 401) {
        authFailed = true;
        errors[key] = 'Token expired or revoked (401)';
        return;
      }
      if (!res.ok || res.json?.status !== 'ok') {
        errors[key] = res.json?.error?.message || `HTTP ${res.status}`;
        return;
      }
      results[key] = res.json.data;
    })
  );

  return { authFailed, results, errors, fetchedAt: new Date().toISOString() };
}

async function fetchPublicPlayer(slug) {
  const key = String(slug).trim().toLowerCase();
  const cached = publicPlayerCache.get(key);
  if (cached && Date.now() - cached.fetchedAt < PUBLIC_CACHE_TTL_MS) {
    return cached.data;
  }

  const encoded = encodeURIComponent(String(slug).trim());
  const res = await fetchBigGames(
    `/v1/players/${encoded}?include=profile,inventory,trades,booth,mail`
  );

  let result;
  if (res.status === 404) {
    result = { found: false, private: true, status: 404, error: 'Profile is private or not linked on db.biggames.io' };
  } else if (!res.ok || res.json?.status !== 'ok') {
    result = {
      found: false,
      private: false,
      status: res.status,
      error: res.json?.error?.message || `HTTP ${res.status}`,
    };
  } else {
    const data = res.json.data || {};
    result = {
      found: true,
      private: false,
      status: 200,
      account: data.account || null,
      views: data.views || {},
    };
  }

  publicPlayerCache.set(key, { data: result, fetchedAt: Date.now() });
  return result;
}

// --- Pet / Item Normalization & Multi-Hop Tracer ---
function deriveVariant(item) {
  if (item?.variant) return String(item.variant);
  const raw = item?.rawData || {};
  const shiny = raw.sh === 1 || raw.sh === true;
  const pt = raw.pt;
  if (shiny && pt === 2) return 'Shiny Rainbow';
  if (shiny && pt === 1) return 'Shiny Golden';
  if (pt === 2) return 'Rainbow';
  if (pt === 1) return 'Golden';
  if (shiny) return 'Shiny';
  return 'Regular';
}

function itemSignature(item) {
  const id = String(item?.id || item?.displayName || '').trim();
  const variant = deriveVariant(item);
  const tier = item?.tier ?? item?.rawData?.tn ?? '';
  return `${id.toLowerCase()}::${variant.toLowerCase()}::${tier}`;
}

function normalizeItem(item) {
  const variant = deriveVariant(item);
  const count = Number(item?.count ?? item?.rawData?._am ?? 1) || 1;
  const rap = Number(item?.rap || 0) || 0;
  const id = String(item?.id || item?.displayName || 'Unknown');
  const displayName = String(item?.displayName || id);
  const category = String(item?.category || '');
  const collection = String(item?.collection || item?.class || '');
  const isHighTierPet =
    /^(huge|titanic|gargantuan)\b/i.test(id) ||
    /^(huge|titanic|gargantuan)\b/i.test(displayName) ||
    /^(huge|titanic|gargantuan)$/i.test(category);

  return {
    id,
    displayName,
    variant,
    tier: item?.tier ?? item?.rawData?.tn ?? null,
    count,
    rap,
    totalRap: rap * count,
    exists: Number(item?.exists || 0) || 0,
    rarity: item?.rarity || '',
    category,
    collection,
    isHighTierPet,
    createdAt: item?.rawData?.createdAt ?? null,
    sig: itemSignature(item),
  };
}

function isDiamondsItem(item) {
  return String(item?.id || '').toLowerCase() === 'diamonds';
}

function extractOutgoingEvents(ownerUid, ownerName, data) {
  const events = [];
  const ownerUidStr = String(ownerUid || '');

  // 1. Trades
  const tradeEntries = data?.trades?.entries || [];
  for (let i = 0; i < tradeEntries.length; i++) {
    const t = tradeEntries[i];
    const given = (t.given || []).map(normalizeItem);
    const received = (t.received || []).map(normalizeItem);
    if (!given.length) continue;

    const givenRap = given.reduce((s, x) => s + (isDiamondsItem(x) ? x.count : x.totalRap), 0);
    const receivedRap = received.reduce((s, x) => s + (isDiamondsItem(x) ? x.count : x.totalRap), 0);
    const hasHighTier = given.some(x => x.isHighTierPet);
    const oneSided =
      (givenRap >= 5_000_000 && receivedRap <= givenRap * 0.2) ||
      (hasHighTier && received.length === 0) ||
      (hasHighTier && givenRap > 0 && receivedRap <= givenRap * 0.25);

    const otherUid = String(t.otherParty?.uid ?? '');
    const otherName = String(t.otherParty?.displayName || otherUid || 'Unknown');

    events.push({
      id: `trade-${ownerUidStr}-${t.timestamp || 0}-${i}`,
      channel: 'trade',
      timestamp: Number(t.timestamp || 0),
      fromUid: ownerUidStr,
      fromName: ownerName,
      toUid: otherUid,
      toName: otherName,
      items: given,
      receivedItems: received,
      diamonds: given.filter(isDiamondsItem).reduce((s, x) => s + x.count, 0),
      totalRap: givenRap,
      receivedRap,
      suspicious: oneSided,
      suspicionReason: oneSided
        ? received.length === 0
          ? 'One-sided trade (gave items for nothing)'
          : `Severe value mismatch (gave ${formatCompact(givenRap)} RAP, got ${formatCompact(receivedRap)})`
        : '',
    });
  }

  // 2. Booth sales
  const boothEntries = data?.booth?.entries || [];
  for (let i = 0; i < boothEntries.length; i++) {
    const b = boothEntries[i];
    if (b.kind !== 'sale' && !(b.given && b.given.length)) continue;
    const given = (b.given || []).map(normalizeItem);
    const received = (b.received || []).map(normalizeItem);
    const givenRap = given.reduce((s, x) => s + (isDiamondsItem(x) ? x.count : x.totalRap), 0);
    const receivedRap = received.reduce((s, x) => s + (isDiamondsItem(x) ? x.count : x.totalRap), 0);
    const suspicious = given.some(x => x.isHighTierPet) && receivedRap < givenRap * 0.25;
    const otherUid = String(b.otherParty?.uid ?? '');
    const otherName = String(b.otherParty?.displayName || otherUid || 'Unknown');

    events.push({
      id: `booth-${ownerUidStr}-${b.timestamp || 0}-${i}`,
      channel: 'booth',
      timestamp: Number(b.timestamp || 0),
      fromUid: ownerUidStr,
      fromName: ownerName,
      toUid: otherUid,
      toName: otherName,
      items: given,
      receivedItems: received,
      diamonds: 0,
      totalRap: givenRap,
      receivedRap,
      suspicious,
      suspicionReason: suspicious ? 'Underpriced booth dump (<25% RAP)' : '',
    });
  }

  // 3. Mail sent
  const mailEntries = data?.mail?.entries || [];
  for (let i = 0; i < mailEntries.length; i++) {
    const m = mailEntries[i];
    const senderUid = m.sender?.uid != null ? String(m.sender.uid) : '';
    const receiverUid = m.receiver?.uid != null ? String(m.receiver.uid) : '';
    // Keep outgoing mail (sender matches owner, or receiver is someone else when ownerUid unknown)
    if (ownerUidStr && senderUid && senderUid !== ownerUidStr) continue;
    if (ownerUidStr && receiverUid === ownerUidStr) continue;
    if (!receiverUid) continue;

    const items = m.item ? [normalizeItem(m.item)] : [];
    const diamonds = Number(m.diamonds || 0) || 0;
    if (!items.length && diamonds <= 0) continue;

    const itemRap = items.reduce((s, x) => s + x.totalRap, 0);
    const totalRap = itemRap + diamonds;
    const suspicious = items.some(x => x.isHighTierPet) || diamonds >= 10_000_000;

    events.push({
      id: `mail-${m.uuid || `${ownerUidStr}-${m.timestamp || 0}-${i}`}`,
      channel: 'mail',
      timestamp: Number(m.timestamp || 0),
      fromUid: senderUid || ownerUidStr,
      fromName: m.sender?.displayName || ownerName,
      toUid: receiverUid,
      toName: String(m.receiver?.displayName || receiverUid),
      items,
      receivedItems: [],
      diamonds,
      totalRap,
      receivedRap: 0,
      suspicious,
      suspicionReason: suspicious ? 'Outgoing mail transfer of high-value pet/diamonds' : '',
    });
  }

  events.sort((a, b) => b.timestamp - a.timestamp);
  return events;
}

function formatCompact(n) {
  const num = Number(n || 0);
  if (num >= 1e12) return `${(num / 1e12).toFixed(2)}T`;
  if (num >= 1e9) return `${(num / 1e9).toFixed(2)}B`;
  if (num >= 1e6) return `${(num / 1e6).toFixed(2)}M`;
  if (num >= 1e3) return `${(num / 1e3).toFixed(1)}K`;
  return String(Math.round(num));
}

function getInventoryMatches(inventoryData, trackedSigs) {
  const items = inventoryData?.items || [];
  const matches = [];
  for (const raw of items) {
    const norm = normalizeItem(raw);
    if (trackedSigs.has(norm.sig)) {
      matches.push(norm);
    }
  }
  return matches;
}

async function runMultiHopTrace({
  rootUid,
  rootName,
  rootSource,
  rootData,
  sinceTimestamp = 0,
  maxHops = 3,
  itemQuery = '',
  suspiciousOnly = false,
  includeDiamonds = true,
  maxNodes = 40,
}) {
  const clampedMaxHops = Math.min(Math.max(Number(maxHops) || 3, 1), 5);
  const queryLower = String(itemQuery || '').trim().toLowerCase();

  // Extract Hop 0 outgoing events
  let rootEvents = extractOutgoingEvents(rootUid, rootName, rootData);
  if (sinceTimestamp > 0) {
    rootEvents = rootEvents.filter(e => e.timestamp >= sinceTimestamp);
  }
  if (suspiciousOnly) {
    rootEvents = rootEvents.filter(e => e.suspicious);
  }
  if (queryLower) {
    rootEvents = rootEvents.filter(e =>
      e.items.some(
        it =>
          it.displayName.toLowerCase().includes(queryLower) ||
          it.id.toLowerCase().includes(queryLower) ||
          it.variant.toLowerCase().includes(queryLower)
      ) || e.toName.toLowerCase().includes(queryLower) || e.toUid === queryLower
    );
  }

  // Tracked item signatures from Hop 0
  const trackedSigInfo = new Map(); // sig -> { item, hops: [] }
  const nodes = new Map(); // uid -> nodeObj
  const allEdges = [];

  const rootKey = String(rootUid || rootName || 'victim');
  nodes.set(rootKey, {
    uid: rootKey,
    displayName: rootName || rootKey,
    hop: 0,
    status: 'victim',
    publicViews: { trades: true, booth: true, mail: true, inventory: true },
    stillHolding: [],
    totalIncomingRap: 0,
    totalOutgoingRap: 0,
    robloxUrl: /^\d+$/.test(rootKey) ? `https://www.roblox.com/users/${rootKey}/profile` : null,
    bigGamesUrl: `https://db.biggames.io/players/${encodeURIComponent(rootKey)}`,
  });

  // Queue per hop: uid -> { uid, displayName, hop, earliestAt, sigs: Set<string> }
  const visitedUids = new Set([rootKey]);
  let frontier = new Map();

  for (const ev of rootEvents) {
    const matchedItems = ev.items.filter(it => {
      if (!includeDiamonds && isDiamondsItem(it)) return false;
      if (queryLower) {
        return (
          it.displayName.toLowerCase().includes(queryLower) ||
          it.id.toLowerCase().includes(queryLower) ||
          it.variant.toLowerCase().includes(queryLower) ||
          ev.toName.toLowerCase().includes(queryLower) ||
          ev.toUid === queryLower
        );
      }
      return true;
    });

    if (!matchedItems.length && !(includeDiamonds && ev.diamonds > 0)) continue;

    allEdges.push({ ...ev, hop: 1, matchedItems });
    nodes.get(rootKey).totalOutgoingRap += ev.totalRap;

    for (const it of matchedItems) {
      if (!trackedSigInfo.has(it.sig)) {
        trackedSigInfo.set(it.sig, {
          sig: it.sig,
          id: it.id,
          displayName: it.displayName,
          variant: it.variant,
          tier: it.tier,
          rap: it.rap,
          isHighTierPet: it.isHighTierPet,
          events: [],
          currentHolders: [],
        });
      }
      trackedSigInfo.get(it.sig).events.push({
        hop: 1,
        channel: ev.channel,
        timestamp: ev.timestamp,
        fromUid: ev.fromUid,
        fromName: ev.fromName,
        toUid: ev.toUid,
        toName: ev.toName,
        count: it.count,
      });
    }

    if (!ev.toUid || ev.toUid === rootKey) continue;
    const entry = frontier.get(ev.toUid) || {
      uid: ev.toUid,
      displayName: ev.toName,
      hop: 1,
      earliestAt: ev.timestamp,
      sigs: new Set(),
      incomingRap: 0,
    };
    entry.earliestAt = Math.min(entry.earliestAt, ev.timestamp);
    entry.incomingRap += ev.totalRap;
    for (const it of matchedItems) entry.sigs.add(it.sig);
    frontier.set(ev.toUid, entry);
  }

  // BFS across hops 1..clampedMaxHops
  for (let hop = 1; hop <= clampedMaxHops && frontier.size > 0; hop++) {
    const batch = Array.from(frontier.values()).slice(0, Math.max(0, maxNodes - nodes.size));
    const nextFrontier = new Map();

    // Concurrency-limited fetch (4 at a time)
    const CONCURRENCY = 4;
    for (let i = 0; i < batch.length; i += CONCURRENCY) {
      const slice = batch.slice(i, i + CONCURRENCY);
      await Promise.all(
        slice.map(async target => {
          visitedUids.add(target.uid);
          const pub = await fetchPublicPlayer(target.uid);

          const resolvedName = pub.account?.displayName || pub.account?.username || target.displayName || target.uid;
          const publicViews = pub.account?.publicViews || {};
          const hasAnyTransferView = Boolean(
            pub.views?.trades?.available || pub.views?.booth?.available || pub.views?.mail?.available
          );
          const hasInvView = Boolean(pub.views?.inventory?.available);

          let status = 'private';
          if (pub.found) {
            status = hasAnyTransferView && hasInvView ? 'public' : hasAnyTransferView || hasInvView ? 'partial' : 'private';
          }

          const stillHolding = hasInvView
            ? getInventoryMatches(pub.views.inventory.data, target.sigs)
            : [];

          for (const held of stillHolding) {
            const info = trackedSigInfo.get(held.sig);
            if (info) {
              info.currentHolders.push({
                uid: target.uid,
                displayName: resolvedName,
                hop,
                count: held.count,
                createdAt: held.createdAt,
              });
            }
          }

          const nodeObj = {
            uid: target.uid,
            displayName: resolvedName,
            username: pub.account?.username || null,
            hop,
            status,
            publicViews,
            stillHolding,
            totalIncomingRap: target.incomingRap,
            totalOutgoingRap: 0,
            error: pub.found ? null : pub.error,
            robloxUrl: /^\d+$/.test(target.uid)
              ? `https://www.roblox.com/users/${target.uid}/profile`
              : null,
            bigGamesUrl: `https://db.biggames.io/players/${encodeURIComponent(
              pub.account?.username || target.uid
            )}`,
          };
          nodes.set(target.uid, nodeObj);

          if (!pub.found || !hasAnyTransferView || hop >= clampedMaxHops) return;

          // Extract outgoing events from this hop's player AFTER they received the stolen items
          const playerData = {
            trades: pub.views?.trades?.available ? pub.views.trades.data : { entries: [] },
            booth: pub.views?.booth?.available ? pub.views.booth.data : { entries: [] },
            mail: pub.views?.mail?.available ? pub.views.mail.data : { entries: [] },
          };
          const outEvents = extractOutgoingEvents(target.uid, resolvedName, playerData);
          const minTime = Math.max(0, target.earliestAt - 120);

          for (const ev of outEvents) {
            if (ev.timestamp < minTime) continue;
            const matched = ev.items.filter(it => target.sigs.has(it.sig));
            if (!matched.length) continue;

            allEdges.push({ ...ev, hop: hop + 1, matchedItems: matched });
            nodeObj.totalOutgoingRap += ev.totalRap;

            for (const it of matched) {
              const info = trackedSigInfo.get(it.sig);
              if (info) {
                info.events.push({
                  hop: hop + 1,
                  channel: ev.channel,
                  timestamp: ev.timestamp,
                  fromUid: target.uid,
                  fromName: resolvedName,
                  toUid: ev.toUid,
                  toName: ev.toName,
                  count: it.count,
                });
              }
            }

            if (!ev.toUid || visitedUids.has(ev.toUid)) continue;
            const nextEntry = nextFrontier.get(ev.toUid) || {
              uid: ev.toUid,
              displayName: ev.toName,
              hop: hop + 1,
              earliestAt: ev.timestamp,
              sigs: new Set(),
              incomingRap: 0,
            };
            nextEntry.earliestAt = Math.min(nextEntry.earliestAt, ev.timestamp);
            nextEntry.incomingRap += ev.totalRap;
            for (const it of matched) nextEntry.sigs.add(it.sig);
            nextFrontier.set(ev.toUid, nextEntry);
          }
        })
      );
    }

    frontier = nextFrontier;
  }

  // Ensure any final-hop recipients that weren't expanded still appear as nodes
  for (const edge of allEdges) {
    if (edge.toUid && !nodes.has(edge.toUid)) {
      nodes.set(edge.toUid, {
        uid: edge.toUid,
        displayName: edge.toName || edge.toUid,
        hop: edge.hop,
        status: 'unexpanded',
        publicViews: {},
        stillHolding: [],
        totalIncomingRap: edge.totalRap,
        totalOutgoingRap: 0,
        robloxUrl: /^\d+$/.test(edge.toUid)
          ? `https://www.roblox.com/users/${edge.toUid}/profile`
          : null,
        bigGamesUrl: `https://db.biggames.io/players/${encodeURIComponent(edge.toUid)}`,
      });
    }
  }

  const nodeList = Array.from(nodes.values()).sort((a, b) => a.hop - b.hop || b.totalIncomingRap - a.totalIncomingRap);
  const trackedItems = Array.from(trackedSigInfo.values()).sort((a, b) => b.rap - a.rap);

  // Full root inventory + Full In/Out transfers + Stolen vs Current Recovery Diff
  const rootInventory = (rootData?.inventory?.items || [])
    .map(normalizeItem)
    .sort((a, b) => b.totalRap - a.totalRap || b.rap - a.rap);

  const inventorySummary = {
    totalStacks: rootInventory.length,
    totalRap: rootInventory.reduce((s, i) => s + (isDiamondsItem(i) ? 0 : i.totalRap), 0),
    diamonds: rootInventory.filter(isDiamondsItem).reduce((s, i) => s + i.count, 0),
    gargantuans: rootInventory.filter(i => /^gargantuan\b/i.test(i.id) || /^gargantuan\b/i.test(i.displayName)).reduce((s, i) => s + i.count, 0),
    titanics: rootInventory.filter(i => /^titanic\b/i.test(i.id) || /^titanic\b/i.test(i.displayName)).reduce((s, i) => s + i.count, 0),
    huges: rootInventory.filter(i => /^huge\b/i.test(i.id) || /^huge\b/i.test(i.displayName)).reduce((s, i) => s + i.count, 0),
  };

  const allTransfers = extractAllRootTransfers(rootUid, rootName, rootData);
  const recoveryDiff = buildRecoveryDiff(allTransfers, rootInventory, sinceTimestamp);

  return {
    root: {
      uid: rootKey,
      displayName: rootName || rootKey,
      source: rootSource,
      fetchedAt: new Date().toISOString(),
    },
    stats: {
      nodesVisited: nodeList.length,
      publicNodes: nodeList.filter(n => n.status === 'public' || n.status === 'partial').length,
      privateDeadEnds: nodeList.filter(n => n.status === 'private').length,
      totalEdges: allEdges.length,
      totalDrainedRap: nodes.get(rootKey)?.totalOutgoingRap || 0,
      stillHeldCount: nodeList.reduce((s, n) => s + n.stillHolding.length, 0),
      maxHopReached: nodeList.reduce((m, n) => Math.max(m, n.hop), 0),
    },
    nodes: nodeList,
    edges: allEdges,
    trackedItems,
    rootInventory,
    inventorySummary,
    allTransfers,
    recoveryDiff,
  };
}

function inferOwnerUidFromMail(mailEntries, fallbackUid) {
  if (/^\d+$/.test(String(fallbackUid || ''))) return String(fallbackUid);
  const counts = new Map();
  for (const m of mailEntries || []) {
    const s = m.sender?.uid != null ? String(m.sender.uid) : '';
    const r = m.receiver?.uid != null ? String(m.receiver.uid) : '';
    if (s) counts.set(s, (counts.get(s) || 0) + 1);
    if (r && r !== s) counts.set(r, (counts.get(r) || 0) + 1);
  }
  let best = '';
  let bestCount = 0;
  for (const [uid, c] of counts.entries()) {
    if (c > bestCount) { best = uid; bestCount = c; }
  }
  return best || String(fallbackUid || '');
}

function extractAllRootTransfers(ownerUid, ownerName, data) {
  const rows = [];
  const mailEntries = data?.mail?.entries || [];
  const resolvedOwnerUid = inferOwnerUidFromMail(mailEntries, ownerUid);

  // 1. Trades (both in & out)
  for (let i = 0; i < (data?.trades?.entries || []).length; i++) {
    const t = data.trades.entries[i];
    const given = (t.given || []).map(normalizeItem);
    const received = (t.received || []).map(normalizeItem);
    const givenRap = given.reduce((s, x) => s + (isDiamondsItem(x) ? x.count : x.totalRap), 0);
    const receivedRap = received.reduce((s, x) => s + (isDiamondsItem(x) ? x.count : x.totalRap), 0);
    const hasHighOut = given.some(x => x.isHighTierPet);
    const hasHighIn = received.some(x => x.isHighTierPet);
    const suspicious =
      (givenRap >= 5_000_000 && receivedRap <= givenRap * 0.2) ||
      (hasHighOut && received.length === 0) ||
      (hasHighOut && givenRap > 0 && receivedRap <= givenRap * 0.25);
    const direction = given.length && received.length ? 'both' : given.length ? 'out' : 'in';

    rows.push({
      id: `tr-${t.timestamp || 0}-${i}`,
      channel: 'trade',
      direction,
      timestamp: Number(t.timestamp || 0),
      otherUid: String(t.otherParty?.uid ?? ''),
      otherName: String(t.otherParty?.displayName || t.otherParty?.uid || 'Unknown'),
      given,
      received,
      givenRap,
      receivedRap,
      netRap: receivedRap - givenRap,
      hasHighTier: hasHighOut || hasHighIn,
      suspicious,
      suspicionReason: suspicious
        ? received.length === 0
          ? 'One-sided outgoing trade (gave for nothing)'
          : `Value mismatch (gave ${formatCompact(givenRap)}, got ${formatCompact(receivedRap)})`
        : direction === 'in' && hasHighIn
          ? 'Incoming gift/return (received for nothing)'
          : '',
    });
  }

  // 2. Booth (sales & purchases)
  for (let i = 0; i < (data?.booth?.entries || []).length; i++) {
    const b = data.booth.entries[i];
    const given = (b.given || []).map(normalizeItem);
    const received = (b.received || []).map(normalizeItem);
    const givenRap = given.reduce((s, x) => s + (isDiamondsItem(x) ? x.count : x.totalRap), 0);
    const receivedRap = received.reduce((s, x) => s + (isDiamondsItem(x) ? x.count : x.totalRap), 0);
    const isSale = b.kind === 'sale' || (given.length > 0 && !given.every(isDiamondsItem));
    const direction = isSale ? 'out' : 'in';
    const suspicious = isSale && given.some(x => x.isHighTierPet) && receivedRap < givenRap * 0.25;

    rows.push({
      id: `bo-${b.timestamp || 0}-${i}`,
      channel: 'booth',
      direction,
      timestamp: Number(b.timestamp || 0),
      otherUid: String(b.otherParty?.uid ?? ''),
      otherName: String(b.otherParty?.displayName || b.otherParty?.uid || 'Unknown'),
      given,
      received,
      givenRap,
      receivedRap,
      netRap: receivedRap - givenRap,
      hasHighTier: given.some(x => x.isHighTierPet) || received.some(x => x.isHighTierPet),
      suspicious,
      suspicionReason: suspicious ? 'Underpriced booth sale (<25% RAP)' : '',
    });
  }

  // 3. Mail (sent & received)
  for (let i = 0; i < mailEntries.length; i++) {
    const m = mailEntries[i];
    const senderUid = m.sender?.uid != null ? String(m.sender.uid) : '';
    const receiverUid = m.receiver?.uid != null ? String(m.receiver.uid) : '';
    const isOut = resolvedOwnerUid ? senderUid === resolvedOwnerUid && receiverUid !== resolvedOwnerUid : Boolean(receiverUid);
    const itemList = m.item ? [normalizeItem(m.item)] : [];
    const diamonds = Number(m.diamonds || 0) || 0;
    if (diamonds > 0) {
      itemList.push({
        id: 'Diamonds', displayName: 'Diamonds', variant: 'Regular', tier: null,
        count: diamonds, rap: 1, totalRap: diamonds, exists: 0, rarity: 'Currency',
        category: 'Currency', collection: 'Currency', isHighTierPet: false,
        createdAt: null, sig: 'diamonds::regular::',
      });
    }
    if (!itemList.length) continue;
    const totalVal = itemList.reduce((s, x) => s + (isDiamondsItem(x) ? x.count : x.totalRap), 0);
    const hasHigh = itemList.some(x => x.isHighTierPet);

    rows.push({
      id: `ml-${m.uuid || `${m.timestamp || 0}-${i}`}`,
      channel: 'mail',
      direction: isOut ? 'out' : 'in',
      timestamp: Number(m.timestamp || 0),
      otherUid: isOut ? receiverUid : senderUid,
      otherName: isOut
        ? String(m.receiver?.displayName || receiverUid || 'Unknown')
        : String(m.sender?.displayName || senderUid || 'Unknown'),
      given: isOut ? itemList : [],
      received: isOut ? [] : itemList,
      givenRap: isOut ? totalVal : 0,
      receivedRap: isOut ? 0 : totalVal,
      netRap: isOut ? -totalVal : totalVal,
      hasHighTier: hasHigh,
      suspicious: isOut && (hasHigh || diamonds >= 10_000_000),
      suspicionReason: isOut && hasHigh ? 'Outgoing mail of high-tier pet' : '',
    });
  }

  rows.sort((a, b) => b.timestamp - a.timestamp);
  return rows;
}

function buildRecoveryDiff(allTransfers, rootInventory, sinceTimestamp = 0) {
  // Identify suspicious one-sided drains (focus on the latest drain cluster, or sinceTimestamp)
  const drains = allTransfers.filter(
    t => t.suspicious && t.given.length > 0 && (sinceTimestamp > 0 ? t.timestamp >= sinceTimestamp : true)
  );

  // Find the most recent major drain cluster (within 2 hours of the newest suspicious drain)
  const latestDrainTs = drains.length ? drains[0].timestamp : 0;
  const clusterStart = sinceTimestamp > 0 ? sinceTimestamp : Math.max(0, latestDrainTs - 7200);
  const clusterDrains = drains.filter(t => t.timestamp >= clusterStart);

  // Count stolen quantities by item signature
  const stolenMap = new Map();
  for (const t of clusterDrains) {
    for (const it of t.given) {
      if (isDiamondsItem(it)) continue;
      const cur = stolenMap.get(it.sig) || {
        sig: it.sig, id: it.id, displayName: it.displayName, variant: it.variant,
        rap: it.rap, isHighTierPet: it.isHighTierPet,
        stolenCount: 0, stolenBy: new Set(), stolenAt: t.timestamp,
      };
      cur.stolenCount += it.count;
      if (t.otherName) cur.stolenBy.add(`${t.otherName} (${t.otherUid})`);
      cur.stolenAt = Math.max(cur.stolenAt, t.timestamp);
      stolenMap.set(it.sig, cur);
    }
  }

  // Count current inventory quantities by item signature
  const invMap = new Map();
  for (const it of rootInventory) {
    const cur = invMap.get(it.sig) || { count: 0, createdAts: [] };
    cur.count += it.count;
    if (it.createdAt) cur.createdAts.push(it.createdAt);
    invMap.set(it.sig, cur);
  }

  // Post-drain incoming transfers (anything received AFTER clusterStart)
  const postDrainIncoming = latestDrainTs
    ? allTransfers.filter(t => t.timestamp > latestDrainTs && t.received.length > 0)
    : [];

  const receivedBackMap = new Map();
  for (const t of postDrainIncoming) {
    for (const it of t.received) {
      const cur = receivedBackMap.get(it.sig) || { count: 0, sources: new Set() };
      cur.count += it.count;
      cur.sources.add(`${t.otherName} (${t.otherUid})`);
      receivedBackMap.set(it.sig, cur);
    }
  }

  const items = [];
  let totalStolenCount = 0;
  let totalStolenRap = 0;
  let recoveredCount = 0;
  let recoveredRap = 0;
  let stillMissingCount = 0;
  let stillMissingRap = 0;

  for (const st of stolenMap.values()) {
    const inv = invMap.get(st.sig) || { count: 0, createdAts: [] };
    const rb = receivedBackMap.get(st.sig) || { count: 0, sources: new Set() };
    const inInvNow = inv.count;
    const matchedBack = Math.min(st.stolenCount, Math.max(inInvNow, rb.count));
    const missing = Math.max(0, st.stolenCount - matchedBack);

    totalStolenCount += st.stolenCount;
    totalStolenRap += st.stolenCount * st.rap;
    recoveredCount += matchedBack;
    recoveredRap += matchedBack * st.rap;
    stillMissingCount += missing;
    stillMissingRap += missing * st.rap;

    items.push({
      sig: st.sig,
      displayName: st.displayName,
      variant: st.variant,
      rap: st.rap,
      isHighTierPet: st.isHighTierPet,
      stolenCount: st.stolenCount,
      inInventoryNow: inInvNow,
      receivedAfterDrain: rb.count,
      missingCount: missing,
      status: missing === 0 ? 'recovered' : matchedBack > 0 ? 'partial' : 'missing',
      stolenBy: Array.from(st.stolenBy),
      returnedBy: Array.from(rb.sources),
      createdAts: inv.createdAts,
    });
  }

  items.sort((a, b) => (b.rap * b.stolenCount) - (a.rap * a.stolenCount));

  return {
    latestDrainTs,
    clusterStart,
    drainTradeCount: clusterDrains.length,
    summary: {
      totalStolenCount,
      totalStolenRap,
      recoveredCount,
      recoveredRap,
      stillMissingCount,
      stillMissingRap,
      postDrainIncomingCount: postDrainIncoming.length,
      postDrainIncomingRap: postDrainIncoming.reduce((s, t) => s + t.receivedRap, 0),
    },
    items,
    postDrainIncoming,
  };
}

// --- Callback Confirmation HTML ---
function renderCallbackPage({ ok, title, message, detail }) {
  const accent = ok ? '#34d399' : '#f87171';
  const icon = ok ? '✓' : '!';
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow" />
  <title>${escapeHtml(title)} · PS99 Pet Tracer</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 20px;
      background: radial-gradient(circle at 20% 20%, rgba(56,189,248,0.12), transparent 45%), #080b11;
      color: #e6edf7; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    }
    .card {
      width: 100%; max-width: 440px; background: rgba(17,22,34,0.95);
      border: 1px solid #232c40; border-radius: 16px; padding: 28px; text-align: center;
      box-shadow: 0 24px 60px rgba(0,0,0,0.55);
    }
    .badge {
      width: 52px; height: 52px; border-radius: 50%; margin: 0 auto 16px;
      display: grid; place-items: center; font-size: 24px; font-weight: 700;
      color: ${accent}; background: rgba(255,255,255,0.04); border: 2px solid ${accent};
    }
    h1 { margin: 0 0 8px; font-size: 1.25rem; }
    p { margin: 0 0 12px; color: #94a3b8; line-height: 1.5; font-size: 0.92rem; }
    .detail { font-size: 0.8rem; color: #64748b; background: #0a0e17; padding: 10px 12px; border-radius: 8px; border: 1px solid #1e293b; }
  </style>
</head>
<body>
  <main class="card">
    <div class="badge" aria-hidden="true">${icon}</div>
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(message)}</p>
    ${detail ? `<div class="detail">${escapeHtml(detail)}</div>` : ''}
  </main>
</body>
</html>`;
}

// --- Zero-Tunnel OAuth Exchange & ntfy.sh Relay Poller ---
async function completeOAuthExchange({ invite, code, codeVerifier, state, redirectUri = REDIRECT_URI }) {
  const basic = Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString('base64');
  const formBody = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
    code_verifier: codeVerifier,
  });

  const tokenResp = await fetch(BIG_GAMES_OAUTH_TOKEN, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${basic}`,
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: formBody.toString(),
  });

  const tokenJson = await tokenResp.json().catch(() => ({}));
  if (!tokenResp.ok || !tokenJson.access_token) {
    const errMsg = tokenJson.error_description || tokenJson.error || `HTTP ${tokenResp.status}`;
    invite.lastError = errMsg;
    return { ok: false, error: errMsg };
  }

  pendingStates.delete(state);
  const expiresIn = Number(tokenJson.expires_in || 2592000);
  invite.linked = true;
  invite.linkedAt = new Date().toISOString();
  invite.expiresAt = new Date(Date.now() + expiresIn * 1000).toISOString();
  invite.scopes = String(tokenJson.scope || OAUTH_SCOPES).split(/\s+/).filter(Boolean);
  invite.accessToken = tokenJson.access_token;
  invite.lastError = null;

  const snap = await fetchAuthenticatedAccount(invite.accessToken);
  invite.cachedAccount = snap;
  saveStore();

  const summary = {
    tradesCount: snap.results?.trades?.entries?.length ?? 0,
    boothCount: snap.results?.booth?.entries?.length ?? 0,
    mailCount: snap.results?.mail?.entries?.length ?? 0,
    inventoryCount: snap.results?.inventory?.items?.length ?? 0,
  };
  console.log(`[oauth] Linked invite ${invite.inviteId} (${invite.label}): ${summary.tradesCount} trades, ${summary.boothCount} booth, ${summary.mailCount} mail`);
  return { ok: true, summary };
}

function startRelayPoller(fullState, inviteId, codeVerifier, relayTopic) {
  const startedAt = Math.floor(Date.now() / 1000) - 5;
  const deadline = Date.now() + 15 * 60 * 1000;
  const seenRids = new Set();

  const tick = async () => {
    const invite = invites.get(inviteId);
    if (!invite || invite.linked || Date.now() > deadline) return;
    try {
      const resp = await fetch(`${NTFY_BASE}/${encodeURIComponent(relayTopic)}/json?poll=1&since=${startedAt}`, {
        headers: { Accept: 'application/x-ndjson' },
      });
      if (resp.ok) {
        const text = await resp.text();
        for (const line of text.split('\n')) {
          if (!line.trim()) continue;
          let outer;
          try { outer = JSON.parse(line); } catch { continue; }
          if (outer.event !== 'message' || !outer.message) continue;
          let msg;
          try { msg = JSON.parse(outer.message); } catch { continue; }
          if (!msg || !msg.code || msg.state !== fullState) continue;
          if (msg.rid && seenRids.has(msg.rid)) continue;
          if (msg.rid) seenRids.add(msg.rid);

          const resEx = await completeOAuthExchange({
            invite,
            code: String(msg.code),
            codeVerifier,
            state: fullState,
            redirectUri: REDIRECT_URI,
          });

          // Send ACK back to friend's browser via ntfy
          await fetch(`${NTFY_BASE}/${encodeURIComponent(relayTopic)}`, {
            method: 'POST',
            body: JSON.stringify({
              ack: msg.rid || 'ok',
              ok: resEx.ok,
              error: resEx.error || null,
              summary: resEx.summary || null,
            }),
          }).catch(() => {});

          if (resEx.ok) return;
        }
      }
    } catch {
      // Transient network error, retry next tick
    }
    setTimeout(tick, 2500);
  };

  setTimeout(tick, 2500);
}

// --- HTTP Server ---
const server = http.createServer(async (req, res) => {
  try {
    if (req.method === 'OPTIONS') {
      setCorsHeaders(req, res);
      res.writeHead(204);
      res.end();
      return;
    }

    const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;

    // 1. Health & setup check
    if (req.method === 'GET' && (pathname === '/' || pathname === '/health')) {
      return sendJson(req, res, 200, {
        status: 'ok',
        service: 'ps99-oauth-tracer-backend',
        oauthConfigured: Boolean(CLIENT_ID && CLIENT_SECRET),
        redirectUri: REDIRECT_URI,
        scopes: OAUTH_SCOPES.split(' '),
        activeInvites: invites.size,
      });
    }

    // 1b. Localhost-only saved linked invites (lets /enchants/trace/ reconnect to saved 30-day tokens automatically)
    if (req.method === 'GET' && pathname === '/api/local/invites') {
      const addr = req.socket?.remoteAddress || '';
      const isLoopback = addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1';
      if (!isLoopback) {
        return sendJson(req, res, 403, { status: 'error', error: 'Localhost only' });
      }
      const list = Array.from(invites.values())
        .filter(inv => inv.linked)
        .map(inv => {
          const snap = inv.cachedAccount?.results || {};
          return {
            inviteId: inv.inviteId,
            ownerSecret: inv.ownerSecret,
            label: inv.label,
            linked: inv.linked,
            linkedAt: inv.linkedAt,
            expiresAt: inv.expiresAt,
            summary: {
              tradesCount: snap.trades?.entries?.length ?? 0,
              boothCount: snap.booth?.entries?.length ?? 0,
              mailCount: snap.mail?.entries?.length ?? 0,
              inventoryCount: snap.inventory?.items?.length ?? 0,
            },
          };
        });
      return sendJson(req, res, 200, { status: 'ok', invites: list });
    }

    // 2. Create shareable friend invite link (zero-tunnel via static redirectUri + ntfy relay)
    if (req.method === 'POST' && pathname === '/api/invites') {
      const body = await readJsonBody(req);
      if (!CLIENT_ID || !CLIENT_SECRET) {
        return sendJson(req, res, 503, {
          status: 'error',
          error: 'BIG_GAMES_CLIENT_ID and BIG_GAMES_CLIENT_SECRET must be set before generating links.',
        });
      }
      const inviteId = randomToken(9);
      const ownerSecret = randomToken(24);
      const codeVerifier = randomToken(64);
      const codeChallenge = sha256B64url(codeVerifier);
      const stateToken = randomToken(12);
      const relayTopic = 'ps99tr-' + crypto.randomBytes(10).toString('hex');
      const fullState = `${inviteId}.${stateToken}.${relayTopic}`;

      const authUrl = new URL(BIG_GAMES_OAUTH_AUTHORIZE);
      authUrl.searchParams.set('client_id', CLIENT_ID);
      authUrl.searchParams.set('redirect_uri', REDIRECT_URI);
      authUrl.searchParams.set('scope', OAUTH_SCOPES);
      authUrl.searchParams.set('code_challenge', codeChallenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
      authUrl.searchParams.set('state', fullState);

      const record = {
        inviteId,
        ownerSecret,
        label: String(body.label || 'Beamed Account Trace').slice(0, 80),
        createdAt: new Date().toISOString(),
        linked: false,
        linkedAt: null,
        expiresAt: null,
        scopes: [],
        accessToken: null,
        cachedAccount: null,
        relayTopic,
        lastError: null,
      };
      invites.set(inviteId, record);
      pendingStates.set(fullState, { inviteId, codeVerifier, relayTopic, createdAt: Date.now() });
      saveStore();

      // Start background outbound poller on ntfy.sh (no inbound tunnel required!)
      startRelayPoller(fullState, inviteId, codeVerifier, relayTopic);

      return sendJson(req, res, 201, {
        status: 'ok',
        inviteId,
        ownerSecret,
        label: record.label,
        oauthConfigured: true,
        friendAuthUrl: authUrl.toString(),
        redirectUri: REDIRECT_URI,
      });
    }

    // 2b. Manual fallback code exchange (if relay was blocked)
    const completeMatch = pathname.match(/^\/api\/invites\/([A-Za-z0-9_-]+)\/complete$/);
    if (req.method === 'POST' && completeMatch) {
      const inviteId = completeMatch[1];
      const invite = invites.get(inviteId);
      if (!invite) return sendJson(req, res, 404, { status: 'error', error: 'Invite not found' });
      if (!checkOwnerSecret(invite, req, parsedUrl)) {
        return sendJson(req, res, 403, { status: 'error', error: 'Invalid owner secret' });
      }
      const body = await readJsonBody(req);
      let code = String(body.code || '').trim();
      let state = String(body.state || '').trim();
      if (body.bundle && !code) {
        const parts = String(body.bundle).trim().split('|');
        if (parts.length === 2) {
          state = parts[0].trim();
          code = parts[1].trim();
        }
      }
      const pending = pendingStates.get(state);
      if (!pending || pending.inviteId !== inviteId || !code) {
        return sendJson(req, res, 400, { status: 'error', error: 'Invalid or expired state/code' });
      }
      const resEx = await completeOAuthExchange({ invite, code, codeVerifier: pending.codeVerifier, state });
      if (!resEx.ok) {
        return sendJson(req, res, 400, { status: 'error', error: resEx.error });
      }
      return sendJson(req, res, 200, { status: 'ok', summary: resEx.summary });
    }

    // 3. Legacy /auth/start route (still works if someone hits backend directly)
    if (req.method === 'GET' && pathname === '/auth/start') {
      const inviteId = parsedUrl.searchParams.get('invite') || '';
      const invite = invites.get(inviteId);
      if (!invite) {
        return sendHtml(
          res,
          404,
          renderCallbackPage({
            ok: false,
            title: 'Invalid or Expired Link',
            message: 'This account-linking invite was not found. Ask your friend to generate a fresh link.',
          })
        );
      }
      if (!CLIENT_ID || !CLIENT_SECRET) {
        return sendHtml(
          res,
          503,
          renderCallbackPage({
            ok: false,
            title: 'OAuth Not Configured Yet',
            message: 'Set BIG_GAMES_CLIENT_ID and BIG_GAMES_CLIENT_SECRET on the backend.',
          })
        );
      }

      const codeVerifier = randomToken(64);
      const codeChallenge = sha256B64url(codeVerifier);
      const state = randomToken(24);
      pendingStates.set(state, { inviteId, codeVerifier, createdAt: Date.now() });

      // Clean up stale states (> 15 min)
      for (const [k, v] of pendingStates.entries()) {
        if (Date.now() - v.createdAt > 15 * 60 * 1000) pendingStates.delete(k);
      }

      const redirectUri = `${getBaseUrl(req)}/oauth/callback`;
      const authUrl = new URL(BIG_GAMES_OAUTH_AUTHORIZE);
      authUrl.searchParams.set('client_id', CLIENT_ID);
      authUrl.searchParams.set('redirect_uri', redirectUri);
      authUrl.searchParams.set('scope', OAUTH_SCOPES);
      authUrl.searchParams.set('code_challenge', codeChallenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
      authUrl.searchParams.set('state', state);

      res.writeHead(302, { Location: authUrl.toString(), 'Cache-Control': 'no-store' });
      res.end();
      return;
    }

    // 4. BIG Games OAuth callback
    if (req.method === 'GET' && pathname === '/oauth/callback') {
      const error = parsedUrl.searchParams.get('error');
      const code = parsedUrl.searchParams.get('code');
      const state = parsedUrl.searchParams.get('state');

      if (error) {
        return sendHtml(
          res,
          400,
          renderCallbackPage({
            ok: false,
            title: 'Authorization Cancelled',
            message: 'You declined or cancelled the BIG Games account link. No data was shared.',
            detail: `OAuth error: ${error}`,
          })
        );
      }

      if (!state || !pendingStates.has(state)) {
        return sendHtml(
          res,
          400,
          renderCallbackPage({
            ok: false,
            title: 'Session Expired',
            message: 'The OAuth state token was missing or expired. Please click your friend’s invite link again.',
          })
        );
      }

      const pending = pendingStates.get(state);
      pendingStates.delete(state);

      const invite = invites.get(pending.inviteId);
      if (!invite || !code) {
        return sendHtml(
          res,
          400,
          renderCallbackPage({
            ok: false,
            title: 'Missing Authorization Code',
            message: 'Could not complete linking. Please ask your friend for a fresh link.',
          })
        );
      }

      const redirectUri = `${getBaseUrl(req)}/oauth/callback`;
      const basic = Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString('base64');
      const formBody = new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        code_verifier: pending.codeVerifier,
      });

      const tokenResp = await fetch(BIG_GAMES_OAUTH_TOKEN, {
        method: 'POST',
        headers: {
          Authorization: `Basic ${basic}`,
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: formBody.toString(),
      });

      const tokenJson = await tokenResp.json().catch(() => ({}));
      if (!tokenResp.ok || !tokenJson.access_token) {
        return sendHtml(
          res,
          400,
          renderCallbackPage({
            ok: false,
            title: 'Token Exchange Failed',
            message: 'BIG Games rejected the authorization code. Please try the invite link again.',
            detail: tokenJson.error_description || tokenJson.error || `HTTP ${tokenResp.status}`,
          })
        );
      }

      const expiresIn = Number(tokenJson.expires_in || 2592000);
      invite.linked = true;
      invite.linkedAt = new Date().toISOString();
      invite.expiresAt = new Date(Date.now() + expiresIn * 1000).toISOString();
      invite.scopes = String(tokenJson.scope || OAUTH_SCOPES).split(/\s+/).filter(Boolean);
      invite.accessToken = tokenJson.access_token;

      // Immediately snapshot account data
      const snap = await fetchAuthenticatedAccount(invite.accessToken);
      invite.cachedAccount = snap;
      saveStore();

      const tradeCount = snap.results?.trades?.entries?.length ?? 0;
      const boothCount = snap.results?.booth?.entries?.length ?? 0;
      const mailCount = snap.results?.mail?.entries?.length ?? 0;

      return sendHtml(
        res,
        200,
        renderCallbackPage({
          ok: true,
          title: 'Account Linked (Read-Only)',
          message: 'Your PS99 trade, booth, mail, and inventory history are now connected. You can close this tab and let your friend run the trace.',
          detail: `Loaded ${tradeCount} trades · ${boothCount} booth logs · ${mailCount} mail records. You can revoke access anytime at db.biggames.io under Connected Apps.`,
        })
      );
    }

    // 5. Invite status & account endpoints
    const inviteMatch = pathname.match(/^\/api\/invites\/([A-Za-z0-9_-]+)(?:\/(status|account))?$/);
    if (inviteMatch) {
      const [, inviteId, action] = inviteMatch;
      const invite = invites.get(inviteId);
      if (!invite) return sendJson(req, res, 404, { status: 'error', error: 'Invite not found' });
      if (!checkOwnerSecret(invite, req, parsedUrl)) {
        return sendJson(req, res, 403, { status: 'error', error: 'Invalid owner secret' });
      }

      if (req.method === 'DELETE' && !action) {
        invites.delete(inviteId);
        saveStore();
        return sendJson(req, res, 200, { status: 'ok', deleted: true });
      }

      if (req.method === 'GET' && action === 'status') {
        const snap = invite.cachedAccount?.results || {};
        return sendJson(req, res, 200, {
          status: 'ok',
          inviteId: invite.inviteId,
          label: invite.label,
          linked: invite.linked,
          linkedAt: invite.linkedAt,
          expiresAt: invite.expiresAt,
          scopes: invite.scopes,
          summary: invite.linked
            ? {
                tradesCount: snap.trades?.entries?.length ?? 0,
                boothCount: snap.booth?.entries?.length ?? 0,
                mailCount: snap.mail?.entries?.length ?? 0,
                inventoryCount: snap.inventory?.items?.length ?? 0,
              }
            : null,
        });
      }

      if (req.method === 'GET' && action === 'account') {
        if (!invite.linked || !invite.accessToken) {
          return sendJson(req, res, 409, { status: 'error', error: 'Friend has not completed OAuth linking yet' });
        }
        const forceRefresh = parsedUrl.searchParams.get('refresh') === '1';
        if (forceRefresh || !invite.cachedAccount) {
          const snap = await fetchAuthenticatedAccount(invite.accessToken);
          if (snap.authFailed) {
            invite.linked = false;
            invite.accessToken = null;
            saveStore();
            return sendJson(req, res, 401, { status: 'error', error: 'Access token expired or revoked; please re-link' });
          }
          invite.cachedAccount = snap;
          saveStore();
        }
        return sendJson(req, res, 200, {
          status: 'ok',
          inviteId: invite.inviteId,
          label: invite.label,
          fetchedAt: invite.cachedAccount.fetchedAt,
          errors: invite.cachedAccount.errors,
          data: invite.cachedAccount.results,
        });
      }
    }

    // 6. Public player lookup proxy
    const playerMatch = pathname.match(/^\/api\/player\/(.+)$/);
    if (req.method === 'GET' && playerMatch) {
      const slug = decodeURIComponent(playerMatch[1]);
      const result = await fetchPublicPlayer(slug);
      return sendJson(req, res, result.found ? 200 : result.status || 404, {
        status: result.found ? 'ok' : 'error',
        ...result,
      });
    }

    // 7. Full Multi-Hop Pet & Asset Tracer
    if (req.method === 'POST' && pathname === '/api/trace') {
      const body = await readJsonBody(req);
      let rootData = null;
      let rootUid = '';
      let rootName = '';
      let rootSource = 'public';

      if (body.inviteId) {
        const invite = invites.get(String(body.inviteId));
        if (!invite) return sendJson(req, res, 404, { status: 'error', error: 'Invite not found' });
        if (!checkOwnerSecret(invite, req, parsedUrl) && body.ownerSecret !== invite.ownerSecret) {
          return sendJson(req, res, 403, { status: 'error', error: 'Invalid owner secret' });
        }
        if (!invite.linked || !invite.accessToken) {
          return sendJson(req, res, 409, { status: 'error', error: 'Friend has not linked their account yet' });
        }
        if (body.refresh || !invite.cachedAccount) {
          const snap = await fetchAuthenticatedAccount(invite.accessToken);
          if (snap.authFailed) {
            return sendJson(req, res, 401, { status: 'error', error: 'OAuth token expired or revoked' });
          }
          invite.cachedAccount = snap;
          saveStore();
        }
        rootData = invite.cachedAccount.results;
        rootSource = 'oauth';
        // Infer victim uid/name from mail or user-provided hint
        const mailEntries = rootData?.mail?.entries || [];
        const inferred = mailEntries.find(m => m.sender?.uid || m.receiver?.uid);
        rootUid = String(body.victimUid || inferred?.sender?.uid || invite.label || 'linked-account');
        rootName = String(body.victimName || invite.label || 'Linked Friend');
      } else if (body.publicSlug) {
        const pub = await fetchPublicPlayer(body.publicSlug);
        if (!pub.found) {
          return sendJson(req, res, 404, {
            status: 'error',
            error: pub.error || 'Public profile not found or all views private',
          });
        }
        rootUid = String(pub.account?.robloxUserId || body.publicSlug);
        rootName = String(pub.account?.displayName || pub.account?.username || body.publicSlug);
        rootData = {
          profile: pub.views?.profile?.available ? pub.views.profile.data : null,
          inventory: pub.views?.inventory?.available ? pub.views.inventory.data : { items: [] },
          trades: pub.views?.trades?.available ? pub.views.trades.data : { entries: [] },
          booth: pub.views?.booth?.available ? pub.views.booth.data : { entries: [] },
          mail: pub.views?.mail?.available ? pub.views.mail.data : { entries: [] },
        };
      } else {
        return sendJson(req, res, 400, {
          status: 'error',
          error: 'Provide either inviteId + ownerSecret or publicSlug',
        });
      }

      const trace = await runMultiHopTrace({
        rootUid,
        rootName,
        rootSource,
        rootData,
        sinceTimestamp: Number(body.sinceTimestamp || 0),
        maxHops: Number(body.maxHops || 3),
        itemQuery: body.itemQuery || '',
        suspiciousOnly: Boolean(body.suspiciousOnly),
        includeDiamonds: body.includeDiamonds !== false,
        maxNodes: Math.min(Math.max(Number(body.maxNodes || 40), 5), 60),
      });

      return sendJson(req, res, 200, { status: 'ok', trace });
    }

    return sendJson(req, res, 404, { status: 'error', error: 'Not found' });
  } catch (err) {
    console.error('[server error]', err);
    return sendJson(req, res, 500, { status: 'error', error: err.message || 'Internal server error' });
  }
});

server.listen(PORT, () => {
  console.log(`[ps99-oauth-tracer] listening on port ${PORT} (oauthConfigured=${Boolean(CLIENT_ID && CLIENT_SECRET)})`);
});
