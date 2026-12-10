// The chat server. No dependencies.
// Knows: usernames, public keys, locked accounts it can't open, and, while they wait, locked messages.
// Writes to disk: the users and invites tables below. Never writes messages, addresses, times or who talks to whom.
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { chmodSync, readFileSync, readdirSync, rmSync, utimesSync } from 'node:fs';
import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { gzipSync } from 'node:zlib';

const { WEB = '8810', ADMIN = '8811', DB = ':memory:', ONION = '', SITE = '', OPEN = '' } = process.env; // OPEN=1 lets anyone make an account
const NAME = /^[a-z0-9](?:[a-z0-9-]{1,22}[a-z0-9])$/;
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
const DAY = 86_400_000;
const WAIT = 7 * DAY, INVITE = 7 * DAY;
const QUEUE_MAX = 500, QUEUE_BYTES = 8e6, SMALL = 128 * 1024, LARGE = 3e6;
// Strangers can sign up, so nobody gets to fill the disk, the memory or someone else's queue.
// ponytail: one shared limit on new accounts, so a nuisance can close open sign-up for an hour (invites still work). Proof of work is the next step if that happens.
const NEW_PER_HOUR = 30, ACCOUNTS = 2000, FROM_ONE = 100, HELD = 100e6, SAVED_PER_HOUR = 400e6;

const db = new DatabaseSync(DB);
db.exec(`PRAGMA secure_delete = ON; PRAGMA synchronous = FULL; PRAGMA journal_mode = DELETE;
CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, login TEXT NOT NULL, id TEXT NOT NULL, fallback TEXT NOT NULL, vault TEXT NOT NULL, tag TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS invites(hash TEXT PRIMARY KEY, until INTEGER NOT NULL) WITHOUT ROWID;`);
const q = {
  user: db.prepare('SELECT * FROM users WHERE name = ?'),
  count: db.prepare('SELECT count(*) AS n FROM users'),
  names: db.prepare('SELECT name FROM users ORDER BY name'),
  addUser: db.prepare('INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)'),
  saveVault: db.prepare('UPDATE users SET vault = ?, tag = ? WHERE name = ?'),
  saveFallback: db.prepare('UPDATE users SET fallback = ? WHERE name = ?'),
  delUser: db.prepare('DELETE FROM users WHERE name = ?'),
  addInvite: db.prepare('INSERT INTO invites VALUES (?, ?)'),
  useInvite: db.prepare('DELETE FROM invites WHERE hash = ? AND until > ?'),
  oldInvites: db.prepare('DELETE FROM invites WHERE until <= ?'),
};

// Memory only. A restart empties these; pages sign in again and resend anything undelivered.
const tokens = new Map();   // token -> name
const streams = new Map();  // name -> open response
const queues = new Map();   // name -> [{ id, from, kind, body, at }]
const otks = new Map();     // name -> [{ key, sig }]
const spent = new Set();    // names whose fallback key has been handed out
const saved = new Map();    // name -> bytes saved this hour
let held = 0;               // size of everything in queues
let made = 0;               // accounts made without an invite this hour

const weigh = list => list.reduce((n, m) => n + m.body.length + 300, 0);
function setQueue(who, list) {
  held += weigh(list) - weigh(queues.get(who) ?? []);
  if (list.length) queues.set(who, list); else queues.delete(who);
}

class Refuse extends Error { constructor(status, code) { super(code); this.status = status; } }
const need = (ok, status = 400, code = 'bad') => { if (!ok) throw new Refuse(status, code); };
const sha = s => createHash('sha256').update(s).digest('base64url');
const b64 = (v, max) => { need(typeof v === 'string' && v.length <= max && B64.test(v)); return v; };
const key = k => ({ key: b64(k?.key, 44), sig: b64(k?.sig, 88) });
const name = v => { need(typeof v === 'string' && NAME.test(v), 400, 'name'); return v; };
const list = (v, max) => { need(v === undefined || (Array.isArray(v) && v.length <= max)); return v ?? []; };
const find = who => { const u = q.user.get(name(who)); need(u, 404, 'nobody'); return u; };

function signIn(who) {
  for (const [t, n] of tokens) if (n === who) tokens.delete(t);
  push(who, { elsewhere: true });
  streams.get(who)?.end();
  streams.delete(who);
  const token = randomBytes(32).toString('base64url');
  tokens.set(token, who);
  return token;
}
function push(who, event) { streams.get(who)?.write(`data: ${JSON.stringify(event)}\n\n`); }
const letter = ({ at, ...m }) => ({ message: m });

function remove(who) {
  const gone = q.delUser.run(who).changes > 0;
  for (const [t, n] of tokens) if (n === who) tokens.delete(t);
  streams.get(who)?.end();
  setQueue(who, []);
  for (const m of [streams, otks]) m.delete(who);
  for (const [to, queue] of queues) setQueue(to, queue.filter(m => m.from !== who));
  spent.delete(who);
  return gone;
}

const open = {
  signup(b) {
    const who = name(b.user);
    const row = [who, sha(b64(b.login, 44)), JSON.stringify({ user: who, ed: b64(b.id?.ed, 44), curve: b64(b.id?.curve, 44), sig: b64(b.id?.sig, 88) }),
      JSON.stringify(key(b.fallback)), b64(b.vault, SMALL), b64(b.tag, 44)];
    const first = list(b.otks, 60).map(key);
    const invited = b.invite !== undefined;
    if (invited) need(typeof b.invite === 'string' && b.invite.length < 100);
    else { need(OPEN, 403, 'invite'); need(made < NEW_PER_HOUR && q.count.get().n < ACCOUNTS, 429, 'busy'); }
    db.exec('BEGIN IMMEDIATE');
    try {
      if (invited) need(q.useInvite.run(sha(b.invite), Date.now()).changes, 403, 'invite');
      need(!q.user.get(who), 409, 'taken');
      q.addUser.run(...row);
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    if (!invited) made++;
    otks.set(who, first);
    return { token: signIn(who) };
  },
  login(b) {
    const u = q.user.get(name(b.user));
    const given = Buffer.from(sha(b64(b.login, 44))), wanted = Buffer.from(u?.login ?? sha('nobody'));
    need(timingSafeEqual(given, wanted) && u, 401, 'login');
    return { token: signIn(u.name), vault: u.vault, tag: u.tag, otks: otks.get(u.name)?.length ?? 0, fallback: spent.has(u.name) };
  },
};
const signedIn = {
  who: (b) => ({ id: JSON.parse(find(b.user).id) }),
  claim(b) {
    const u = find(b.user);
    const otk = otks.get(u.name)?.shift();
    if (!otk) spent.add(u.name);
    return { id: JSON.parse(u.id), otk: otk ?? JSON.parse(u.fallback) };
  },
  // The only way anything changes: saves the locked account and delivers what goes with it as one step.
  // Safe to repeat: `next` shows this exact request already went through.
  sync(b, me) {
    const u = find(me);
    const ack = new Set(list(b.ack, QUEUE_MAX).map(id => b64(id, 24)));
    const keys = list(b.otks, 60).map(key), fallback = b.fallback && JSON.stringify(key(b.fallback));
    const send = list(b.send, QUEUE_MAX).map(m => {
      need(m?.kind === 0 || m?.kind === 1);
      return { to: name(m.to), ed: b64(m.ed, 44), id: b64(m.id, 24), kind: m.kind, body: b64(m.body, 64 * 1024) };
    });
    if (u.tag !== b.next) {
      need(u.tag === b.tag, 409, 'stale');
      const bytes = (saved.get(me) ?? 0) + b64(b.vault, LARGE).length;
      need(bytes < SAVED_PER_HOUR, 503, 'slow');
      saved.set(me, bytes);
      q.saveVault.run(b64(b.vault, LARGE), b64(b.next, 44), me);
    }
    if (fallback) { q.saveFallback.run(fallback, me); spent.delete(me); }
    const mine = otks.get(me) ?? [];
    otks.set(me, [...mine, ...keys.filter(k => !mine.some(m => m.key === k.key))].slice(-100));
    if (ack.size) setQueue(me, (queues.get(me) ?? []).filter(m => !ack.has(m.id)));

    const sent = {};
    for (const { to, ed, ...m } of send) {
      const peer = q.user.get(to), queue = queues.get(to) ?? [];
      if (!peer) sent[m.id] = 'gone';
      else if (JSON.parse(peer.id).ed !== ed) sent[m.id] = 'changed';
      else if (queue.some(x => x.id === m.id && x.from === me)) sent[m.id] = 'ok';
      else if (queue.length >= QUEUE_MAX || held > HELD || queue.filter(x => x.from === me).length >= FROM_ONE || queue.reduce((n, x) => n + x.body.length, m.body.length) > QUEUE_BYTES) sent[m.id] = 'full';
      else {
        const x = { ...m, from: me, at: Date.now() };
        setQueue(to, [...queue, x]);
        push(to, letter(x));
        sent[m.id] = 'ok';
      }
    }
    return { sent };
  },
  logout(_, me, token) { tokens.delete(token); streams.get(me)?.end(); streams.delete(me); return {}; },
  leave(_, me) { remove(me); return {}; },
};

const HEADERS = {
  'content-security-policy': "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'",
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-embedder-policy': 'require-corp',
  'cross-origin-resource-policy': 'same-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), browsing-topics=()',
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'x-robots-tag': 'noindex, nofollow',
  'cache-control': 'no-store, no-transform',
};
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', wasm: 'application/wasm', woff2: 'font/woff2', webp: 'image/webp', svg: 'image/svg+xml', txt: 'text/plain; charset=utf-8' };
const typeOf = f => TYPES[f.split('.').pop()], load = f => readFileSync(new URL(`./web/${f}`, import.meta.url));
const files = new Map(readdirSync(new URL('./web/', import.meta.url)).map(f => {
  const type = typeOf(f);
  let raw = load(f);
  // Firefox switches a page's images to https, which an onion address doesn't have. Built in, they always show.
  if (f === 'index.html') raw = Buffer.from(raw.toString().replace('<body>', OPEN ? '<body data-open>' : '<body>').replace(/src="\/([\w-]+\.(?:webp|svg))"/g, (_, i) => `src="data:${typeOf(i)};base64,${load(i).toString('base64')}"`));
  return [f === 'index.html' ? '/' : `/${f}`, { type, raw, gz: /html|text|javascript|wasm|svg/.test(type) && gzipSync(raw, { level: 9 }) }];
}));

async function read(req, max) {
  const parts = [];
  let size = 0;
  for await (const p of req) { need((size += p.length) <= max, 413, 'big'); parts.push(p); }
  try { const b = JSON.parse(Buffer.concat(parts)); need(b && typeof b === 'object'); return b; } catch { throw new Refuse(400, 'bad'); }
}

const web = createServer({ requestTimeout: 120_000, headersTimeout: 20_000, maxHeaderSize: 8192 }, async (req, res) => {
  for (const [k, v] of Object.entries(HEADERS)) res.setHeader(k, v);
  const json = (status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
  try {
    const path = req.url.split('?')[0];
    if (!path.startsWith('/api/')) {
      const f = files.get(path);
      need(f && (req.method === 'GET' || req.method === 'HEAD'), 404, 'nothing here');
      if (ONION && !req.headers.host?.endsWith('.onion')) {
        res.setHeader('onion-location', ONION);
        // T1 is how Cloudflare marks the Tor network: skip Cloudflare from here on. The browser carries an invite's # part along by itself.
        // The visitor's address also arrives in a header (cf-connecting-ip). Nothing here reads it, on purpose.
        if (path === '/' && req.headers['cf-ipcountry'] === 'T1') { res.writeHead(302, { location: `${ONION}/` }); return res.end(); }
      }
      const gz = f.gz && /\bgzip\b/.test(req.headers['accept-encoding'] ?? '');
      if (gz) res.setHeader('content-encoding', 'gzip');
      res.writeHead(200, { 'content-type': f.type, vary: 'accept-encoding' });
      return res.end(req.method === 'HEAD' ? undefined : gz ? f.gz : f.raw);
    }
    const call = path.slice(5);
    if (req.method === 'POST' && Object.hasOwn(open, call)) return json(200, open[call](await read(req, SMALL)));

    const token = /^Bearer ([\w-]{43})$/.exec(req.headers.authorization ?? '')?.[1];
    const me = tokens.get(token);
    need(me, 401, 'token');
    if (req.method === 'GET' && call === 'stream') {
      streams.get(me)?.end();
      // Labelled as an event stream so proxies pass each line on at once.
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      streams.set(me, res);
      res.on('close', () => { if (streams.get(me) === res) streams.delete(me); });
      res.write(':\n\n');
      for (const m of queues.get(me) ?? []) push(me, letter(m));
      return;
    }
    need(req.method === 'POST' && Object.hasOwn(signedIn, call), 404, 'nothing here');
    const body = await read(req, call === 'sync' ? LARGE + SMALL * 4 : SMALL);
    need(tokens.get(token) === me, 401, 'token'); // may have signed in elsewhere while this was arriving
    json(200, signedIn[call](body, me, token));
  } catch (e) {
    if (res.headersSent) return res.destroy();
    if (!(e instanceof Refuse)) return json(500, { error: 'server' });
    if (e.status === 413) res.setHeader('connection', 'close');
    json(e.status, { error: e.message });
  }
});
web.maxConnections = 300;

// Owner only: reached through a socket that just root can open. Used by the secure-chat command.
const admin = createServer((req, res) => {
  const [, call, who] = req.url.split('/');
  const out = {
    invite() {
      const code = randomBytes(16).toString('base64url');
      q.addInvite.run(sha(code), Date.now() + INVITE);
      return [ONION, SITE].filter(Boolean).map(s => `${s}/#${code}`).join('\n') || code;
    },
    list: () => q.names.all().map(u => u.name).join('\n') || 'No accounts yet.',
    remove: () => (remove(who ?? '') ? `Removed ${who}.` : `There is no account called ${who}.`),
  };
  res.end(`${Object.hasOwn(out, call) ? out[call]() : 'Use: invite, list or remove NAME'}\n`);
});

function tidy() {
  const now = Date.now();
  q.oldInvites.run(now);
  for (const [who, queue] of queues) setQueue(who, queue.filter(m => now - m.at < WAIT));
  // Touch the file on a fixed beat, so its date never shows when someone last used the chat.
  if (DB !== ':memory:') utimesSync(DB, 0, 0);
}
tidy();
setInterval(tidy, 5 * 60_000).unref();
setInterval(() => { made = 0; saved.clear(); }, 3_600_000).unref();
setInterval(() => { for (const s of streams.values()) s.write(':\n\n'); }, 20_000).unref();

const listen = (server, at, mode) => {
  if (/^\d+$/.test(at)) return server.listen(Number(at), '127.0.0.1');
  rmSync(at, { force: true });
  server.listen(at, () => chmodSync(at, mode));
};
listen(web, WEB, 0o666);
listen(admin, ADMIN, 0o600);
for (const s of ['SIGTERM', 'SIGINT']) process.on(s, () => { db.close(); process.exit(0); });
