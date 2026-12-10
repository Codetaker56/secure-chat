// Real server, real encryption, several people. Run: node test/chat.mjs
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Chat, cleanPassphrase, loadCrypto, newPassphrase } from '../web/core.js';

const root = new URL('..', import.meta.url), dir = mkdtempSync(join(tmpdir(), 'chat-')), DB = join(dir, 'chat.db');
const WEB = 18810, ADMIN = 18811, EVIL = 18812, base = `http://127.0.0.1:${WEB}`;
const fresh = await loadCrypto(readFileSync(new URL('web/crypto.wasm', root)));
const sleep = ms => new Promise(r => setTimeout(r, ms));
let server, out = '', open = '';
async function start() {
  server = spawn(process.execPath, ['--no-warnings', 'server.mjs'], { cwd: root, env: { ...process.env, WEB, ADMIN, DB, OPEN: open }, stdio: ['ignore', 'pipe', 'pipe'] });
  for (const s of [server.stdout, server.stderr]) s.on('data', d => { out += d; });
  for (;;) { try { await fetch(base); return; } catch { await sleep(50); } }
}
const stop = () => new Promise(r => { server.on('exit', r); server.kill('SIGKILL'); });
const admin = async p => (await (await fetch(`http://127.0.0.1:${ADMIN}/${p}`)).text()).trim();
const until = async (what, f) => { for (let i = 0; i < 400; i++) { if (await f()) return; await sleep(50); } assert.fail(`never happened: ${what}`); };
const texts = (c, who) => c.state.log.filter(m => m.peer === who).map(m => (m.me ? '>' : '<') + (m.bad ? 'UNREADABLE' : m.text));
const last = (c, who) => c.state.log.filter(m => m.peer === who && m.me).at(-1)?.st;
const raw = (call, body, token, at = base) => fetch(`${at}/api/${call}`, { method: 'POST', body: JSON.stringify(body), headers: token ? { authorization: `Bearer ${token}` } : {} });
const join_ = async (user, pass = newPassphrase(), opts = {}) => { const c = await Chat.open(fresh, { base, ...opts }); await c.signUp(await admin('invite'), user, pass); return [c, pass]; };
const step = async (name, f) => { const t = Date.now(); await f(); console.log(`PASS ${name} (${Date.now() - t} ms)`); };

let alice, bob, ap, bp;
try {
  await start();
  await step('two people sign up, add each other and talk', async () => {
    [alice, ap] = await join_('alice'); [bob, bp] = await join_('bob');
    assert.equal(ap.split(' ').length, 6);
    await alice.add('bob');
    await alice.say('bob', 'hi bob'); await alice.say('bob', 'två 👋 <img src=x onerror=alert(1)>');
    await until('bob reads', () => texts(bob, 'alice').length === 2);
    await bob.say('alice', 'hey');
    await until('alice reads', () => texts(alice, 'bob').length === 3);
    assert.deepEqual(texts(alice, 'bob'), ['>hi bob', '>två 👋 <img src=x onerror=alert(1)>', '<hey']);
    await until('delivered', () => last(alice, 'bob') === 'got' && last(bob, 'alice') === 'got');
    assert.deepEqual(alice.code('bob'), bob.code('alice'));
  });
  await step('both start at the same moment', async () => {
    const [x] = await join_('xavier'), [y] = await join_('yara');
    await x.add('yara'); await y.add('xavier');
    await Promise.all([x.say('yara', '1'), y.say('xavier', '2')]);
    await until('both', () => texts(x, 'yara').length === 2 && texts(y, 'xavier').length === 2);
    for (let i = 0; i < 6; i++) await Promise.all([x.say('yara', `x${i}`), y.say('xavier', `y${i}`)]);
    await until('all', () => texts(x, 'yara').length === 14 && texts(y, 'xavier').length === 14);
    assert(!texts(x, 'yara').concat(texts(y, 'xavier')).includes('<UNREADABLE'));
    await x.signOut(); await y.leave();
  });
  await step('offline messages arrive, and signing in again restores the chat', async () => {
    await bob.signOut();
    await alice.say('bob', 'while you were out');
    await alice.settled();
    bob = await Chat.open(fresh, { base });
    await bob.signIn('bob', `  ${bp.toUpperCase().replaceAll(' ', '-')} `);
    await until('arrives', () => texts(bob, 'alice').at(-1) === '<while you were out');
    assert.equal(texts(bob, 'alice').length, 4);
  });
  await step('server killed with a message waiting: it still arrives, once', async () => {
    await bob.signOut();
    await alice.say('bob', 'survives'); await alice.settled();
    await stop(); await start(); // memory gone, message with it
    bob = await Chat.open(fresh, { base });
    await bob.signIn('bob', bp);
    await until('resent', () => texts(bob, 'alice').at(-1) === '<survives');
    await until('delivered', () => last(alice, 'bob') === 'got');
    await stop(); await alice.say('bob', 'typed while down'); await start();
    await until('arrives', () => texts(bob, 'alice').at(-1) === '<typed while down');
    await sleep(1500);
    assert.equal(texts(bob, 'alice').filter(t => t === '<survives' || t === '<typed while down').length, 2);
  });
  await step('server restarts while a message is on its way: nobody is signed out', async () => {
    // Forces the order that once broke this: the refusal of an old request lands after the page has already signed in again.
    const real = fetch;
    globalThis.fetch = async (url, o) => {
      if (String(url).endsWith('/stream')) await sleep(300);
      const r = await real(url, o);
      if (String(url).endsWith('/sync') && r.status === 401) await sleep(900);
      return r;
    };
    try {
      await stop(); await alice.say('bob', 'mid-restart'); await start();
      await until('arrives', () => texts(bob, 'alice').at(-1) === '<mid-restart');
      await sleep(1500);
      assert.deepEqual([alice.status, bob.status], ['online', 'online']);
    } finally { globalThis.fetch = real; }
  });
  await step('second sign-in takes over, the first stops', async () => {
    const other = await Chat.open(fresh, { base });
    await other.signIn('bob', bp);
    await until('kicked', () => bob.status === 'elsewhere');
    await alice.say('bob', 'new tab');
    await until('arrives', () => texts(other, 'alice').at(-1) === '<new tab');
    bob = other;
  });
  await step('wrong passphrase, used invite, taken name, no account', async () => {
    const c = await Chat.open(fresh, { base });
    await assert.rejects(c.signIn('bob', newPassphrase()), /login/);
    await assert.rejects(c.signIn('nobody', newPassphrase()), /login/);
    const invite = await admin('invite');
    await assert.rejects(c.signUp(invite, 'bob', newPassphrase()), /taken/);
    await c.signUp(invite, 'carol', newPassphrase());
    await assert.rejects((await Chat.open(fresh, { base })).signUp(invite, 'dave', newPassphrase()), /invite/);
    await assert.rejects(c.add('nobody'), /nobody/);
    await c.add('bob'); await c.say('bob', 'bye'); await c.settled();
    await c.leave();
    assert.equal(await admin('list'), 'alice\nbob\nxavier');
  });
  await step('replaced account: warned, nothing sent until accepted, then it works', async () => {
    await admin('remove/bob');
    await until('bob told', () => bob.status === 'removed');
    [bob, bp] = await join_('bob');
    await bob.add('alice'); await bob.say('alice', 'new me');
    await until('warned', () => alice.peer('bob').changed);
    assert(!texts(alice, 'bob').includes('<new me'));
    assert.deepEqual(alice.code('bob'), bob.code('alice'), 'the warning shows the code for the new key');
    await assert.rejects(alice.say('bob', 'secret'), /changed/);
    await alice.trust('bob');
    await until('held message shown', () => texts(alice, 'bob').at(-1) === '<new me');
    await alice.say('bob', 'ok'); await until('works', () => texts(bob, 'alice').at(-1) === '<ok');
  });

  await step('requests with no or someone else\'s sign-in are refused', async () => {
    for (const call of ['who', 'claim', 'sync', 'logout', 'leave']) {
      assert.equal((await raw(call, { user: 'bob' })).status, 401);
      assert.equal((await raw(call, { user: 'bob' }, 'A'.repeat(43))).status, 401);
    }
    assert.equal((await fetch(`${base}/api/stream`)).status, 401);
    for (const call of ['__proto__', 'constructor', 'toString', 'invite', 'list', '../server.mjs']) assert((await raw(call, {})).status >= 400);
    for (const p of ['/server.mjs', '/../server.mjs', '/%2e%2e/server.mjs', '/chat.db', '/web/core.js', '/__proto__']) assert.equal((await fetch(base + p)).status, 404);
  });
  await step('broken and oversized requests do not stop the server', async () => {
    for (const body of ['', '{', 'null', '[]', '"x"', '{"user":{}}', '{"user":"a","login":1}', '{"user":"__proto__","login":"AAAA"}'])
      for (const call of ['login', 'signup']) assert.equal((await fetch(`${base}/api/${call}`, { method: 'POST', body })).status, 400);
    const big = await fetch(`${base}/api/login`, { method: 'POST', body: 'x'.repeat(2e6) }).then(r => r.status, () => 'cut off');
    assert([413, 'cut off'].includes(big));
    const { token, tag } = await (await raw('login', await stolen('alice', ap))).json();
    for (const b of [{}, { tag, next: 5 }, { tag: 'old', next: 'AAAA', vault: 'AAAA' }, { tag, next: 'AAAA', vault: '<x>' }, { tag, next: 'AAAA', vault: 'AAAA', send: [{ to: 'bob' }] }, { tag, next: 'AAAA', vault: 'AAAA', ack: 'x' }])
      assert((await raw('sync', b, token)).status >= 400);
    // alice's account must be untouched by all of that
    alice = await Chat.open(fresh, { base }); await alice.signIn('alice', ap);
    assert(texts(alice, 'bob').includes('>ok'));
  });

  await step('dishonest server: altered, swapped, repeated and misdirected messages', async () => {
    let mode = null, kept, mallory, mallorysKey, box;
    const evil = createServer(async (req, res) => {
      const parts = []; for await (const p of req) parts.push(p);
      const r = await fetch(base + req.url, { method: req.method, headers: req.headers.authorization ? { authorization: req.headers.authorization } : {}, body: req.method === 'POST' ? Buffer.concat(parts) : undefined });
      res.writeHead(r.status, { 'content-type': r.headers.get('content-type') });
      if (!req.url.endsWith('stream')) {
        let b = await r.json();
        if (mode === 'swap' && /who|claim/.test(req.url) && b.id?.user === 'bob') b = { ...b, id: { ...mallorysKey, user: 'bob' } };
        return res.end(JSON.stringify(b));
      }
      box = res;
      const text = new TextDecoder();
      for await (const p of r.body) for (const l of text.decode(p, { stream: true }).split('\n\n').filter(Boolean)) {
        if (!l.startsWith('data: ') || !mode) { res.write(`${l}\n\n`); if (l.includes('"message"')) kept = l; continue; }
        const e = JSON.parse(l.slice(6));
        if (mode === 'alter') { const b = Buffer.from(e.message.body, 'base64'); b[b.length - 30] ^= 1; e.message.body = b.toString('base64'); }
        if (mode === 'rename') e.message.from = 'bob';
        res.write(`data: ${JSON.stringify(e)}\n\n`);
      }
    }).listen(EVIL);
    await sleep(200);
    const [eve, evesPass] = await join_('eve'); await eve.signOut();
    const v = await Chat.open(fresh, { base: `http://127.0.0.1:${EVIL}` }); await v.signIn('eve', evesPass);
    await v.add('bob'); await v.say('bob', 'a'); await until('a', () => texts(bob, 'eve').at(-1) === '<a');
    await bob.say('eve', 'b'); await until('b', () => texts(v, 'bob').length === 2); await until('a delivered', () => last(v, 'bob') === 'got');

    const before = texts(v, 'bob').length;
    box.write(`${kept}\n\n`); await sleep(500);
    const again = JSON.parse(kept.slice(6)); again.message.id = 'AAAAAAAAAAAAAAAAAAAAAA==';
    box.write(`data: ${JSON.stringify(again)}\n\n`);
    await until('replay under a new id is unreadable', () => texts(v, 'bob').length === before + 1);
    assert.equal(texts(v, 'bob').at(-1), '<UNREADABLE');

    mode = 'alter'; await bob.say('eve', 'pay 10');
    await until('altered', () => texts(v, 'bob').length === before + 2);
    assert.equal(texts(v, 'bob').at(-1), '<UNREADABLE');
    [mallory] = await join_('mallory'); mallorysKey = mallory.state.id;
    mode = 'rename'; await mallory.add('eve'); await mallory.say('eve', 'it is bob');
    await until('renamed', () => texts(v, 'bob').length === before + 3);
    assert.equal(texts(v, 'bob').at(-1), '<UNREADABLE');
    mode = 'swap';
    await assert.rejects(v.add('bob'), /signature/);
    mode = null; await bob.say('eve', 'still fine');
    await until('recovers', () => texts(v, 'bob').at(-1) === '<still fine');
    await v.signOut(); evil.closeAllConnections(); evil.close();
  });

  await step('no invite: refused when closed, allowed when open, limited either way', async () => {
    const c = await Chat.open(fresh, { base });
    await assert.rejects(c.signUp('', 'walkin', newPassphrase()), /invite/);
    assert(!(await (await fetch(base)).text()).includes('data-open'));
    await stop(); open = '1'; await start();
    assert((await (await fetch(base)).text()).includes('<body data-open>'));
    await c.signUp('', 'walkin', newPassphrase());
    const r = n => randomBytes(n).toString('base64'), fake = n => ({ user: `fill-${n}`, login: r(32), id: { ed: r(32), curve: r(32), sig: r(64) }, fallback: { key: r(32), sig: r(64) }, otks: [], vault: r(300), tag: r(16) });
    const got = []; for (let i = 0; i < 32; i++) got.push((await raw('signup', fake(i))).status);
    assert.equal(got.filter(s => s === 200).length, 29); assert.equal(got.at(-1), 429);
    const late = await Chat.open(fresh, { base });
    await assert.rejects(late.signUp('', 'latecomer', newPassphrase()), /busy/);
    await late.signUp(await admin('invite'), 'latecomer', newPassphrase()); // an invite still works
    await late.leave(); await c.leave();
    for (let i = 0; i < 29; i++) await admin(`remove/fill-${i}`);
  });
  await step('a stranger gets ten messages and no receipts until answered, and a block holds', async () => {
    const [host] = await join_('host'), [pest] = await join_('pest');
    await pest.add('host');
    for (let i = 0; i < 14; i++) await pest.say('host', `n${i}`);
    await until('first ten', () => texts(host, 'pest').length === 10); await sleep(600);
    assert.equal(texts(host, 'pest').length, 10);
    assert(pest.state.log.every(m => m.st !== 'got'), 'a stranger must not learn that you are here');
    await host.say('pest', 'who is this?');
    await until('receipts', () => pest.state.log.filter(m => m.st === 'got').length === 10);
    host.block('pest'); await host.settled();
    assert.equal(texts(host, 'pest').length, 0);
    await pest.say('host', 'let me in'); await sleep(600);
    assert.equal(texts(host, 'pest').length, 0); assert(host.peer('pest').hidden);
    await host.add('pest'); await pest.say('host', 'thanks');
    await until('unblocked', () => texts(host, 'pest').at(-1) === '<thanks');
    assert(!texts(host, 'pest').includes('<UNREADABLE'));
    await host.leave(); await pest.leave();
  });
  await step('one person cannot fill the queue of someone who is away', async () => {
    const [away, awayPass] = await join_('away'), [keen] = await join_('keen'), [other] = await join_('other');
    await away.signOut();
    await keen.add('away'); await other.add('away');
    for (let i = 0; i < 130; i++) keen.say('away', `k${i}`);
    await keen.settled(); await other.say('away', 'mine'); await other.settled();
    assert.equal(keen.state.log.filter(m => m.st === 'sent').length, 100);
    assert.equal(last(other, 'away'), 'sent');
    const order = texts(keen, 'away').map(t => t.slice(1));
    const back = await Chat.open(fresh, { base }); await back.signIn('away', awayPass); await back.add('keen');
    await keen.say('away', 'k130'); order.push('k130');
    await until('the rest follow once there is room', () => texts(back, 'keen').length === 131);
    assert.deepEqual(texts(back, 'keen').map(t => t.slice(1)), order, 'all readable, in order');
    await back.signOut();
    await keen.leave(); await other.leave(); await admin('remove/away');
  });
  await step('300 messages with the connection dropping', async () => {
    const before = texts(bob, 'alice').length;
    for (let i = 0; i < 300; i++) { await alice.say('bob', `n${i}`); if (i === 100 || i === 200) { await stop(); await start(); } }
    await until('all', () => texts(bob, 'alice').length === before + 300);
    assert.deepEqual(texts(bob, 'alice').slice(-300), Array.from({ length: 300 }, (_, i) => `<n${i}`));
    await until('all delivered', () => alice.state.log.every(m => !m.me || m.st === 'got'));
  });

  await step('nothing readable on disk, nothing printed', async () => {
    await alice.say('bob', 'FINDME-plaintext'); await alice.settled(); await until('in', () => texts(bob, 'alice').at(-1).includes('FINDME'));
    await bob.settled();
    const file = readFileSync(DB, 'latin1');
    for (const s of ['FINDME', 'hi bob', ap, bp, '127.0.0.1', alice.state.id && JSON.stringify(alice.state.account).slice(0, 60)]) assert(!file.includes(s), `found ${s.slice(0, 12)} on disk`);
    assert.equal(out, '');
  });
  console.log('all passed');
} catch (e) { console.error('FAIL', e, out); process.exitCode = 1; }
finally { await stop(); await sleep(200); rmSync(dir, { recursive: true, force: true }); process.exit(); }

// What someone with alice's real passphrase would send.
async function stolen(user, passphrase) { return { user, login: (await fresh())('keys', { user, passphrase: cleanPassphrase(passphrase) }).login }; }
