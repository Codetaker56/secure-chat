// Everything except the screen: encryption calls, the account, and talking to the server.
// Nothing is stored on the device. The account lives on the server, locked with a key only the passphrase gives.
import words from './words.js';

export const NAME = /^[a-z0-9](?:[a-z0-9-]{1,22}[a-z0-9])$/;
export const MAX_TEXT = 4000;
const KEEP = 7 * 86_400_000, KEEP_COUNT = 500, KEEP_CHARS = 400_000, SEEN = 300, WAITING = 400_000, BATCH = 400_000;
// Anyone can write to anyone. People you haven't answered get room to say hello, not to push out your other chats.
const STRANGERS = 25, HELLO = 10;

export async function loadCrypto(wasm) {
  const module = await WebAssembly.compile(wasm);
  return async () => {
    let memory;
    const random = (ptr, len) => {
      for (let i = 0; i < len; i += 65536) crypto.getRandomValues(new Uint8Array(memory.buffer, (ptr >>> 0) + i, Math.min(65536, len - i)));
    };
    const { exports: x } = await WebAssembly.instantiate(module, { env: { random } });
    memory = x.memory;
    return (op, args) => {
      const input = new TextEncoder().encode(JSON.stringify({ [op]: args }));
      const at = x.alloc(input.length) >>> 0;
      new Uint8Array(memory.buffer, at, input.length).set(input);
      const out = x.call(at, input.length);
      x.free(at, input.length);
      const ptr = Number(BigInt.asUintN(64, out) >> 32n), len = Number(out & 0xffffffffn);
      const r = JSON.parse(new TextDecoder().decode(new Uint8Array(memory.buffer, ptr, len)));
      x.free(ptr, len);
      if (!r.ok) throw new Error(r.err);
      return r.ok;
    };
  };
}

const random = n => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(n))));
// Six words from 2048 is 66 bits, too many to guess even with a copy of the locked account.
export const newPassphrase = () => Array.from(crypto.getRandomValues(new Uint16Array(6)), n => words[n % 2048]).join(' ');
export const cleanPassphrase = s => s.toLowerCase().trim().split(/[\s-]+/).join(' ');
const sleep = ms => new Promise(r => setTimeout(r, ms));

export class ApiError extends Error { constructor(status, code) { super(code); this.status = status; } }
class Replaced extends Error {}

export class Chat {
  status = 'online'; // online, offline, elsewhere, removed, closed
  #base; #fresh; #c; #keys; #token; #tag; #changed; #abort;
  #ack = []; #send = []; #newKeys = null; #dirty = false; #flushing = null; #held = []; #work = Promise.resolve();
  #next; #loads = 0; #heard = 0;
  #full = new Map(); // people the server has no more room for -> { wait, timer }. Their messages hold back, in order, until it has.

  static async open(fresh, { base = '', changed = () => {} } = {}) {
    const chat = new Chat();
    chat.#base = base; chat.#fresh = fresh; chat.#changed = changed; chat.#c = await fresh();
    return chat;
  }

  // ---- account ----
  async #unlock(user, passphrase) {
    // Own instance, so the 64 MB this needs can be given back afterwards.
    this.#keys = (await this.#fresh())('keys', { user, passphrase: cleanPassphrase(passphrase) });
  }
  async signUp(invite, user, passphrase) {
    await this.#unlock(user, passphrase);
    const { account, ...id } = this.#c('new_account', { user });
    const k = this.#c('more_keys', { account, user, count: 50, fallback: true });
    this.state = { v: 1, account: k.account, id: { user, ...id }, peers: [], log: [] };
    this.#tag = random(16);
    const r = await this.#post('signup', { invite: invite || undefined, user, login: this.#keys.login, id, fallback: k.fallback, otks: k.otks, vault: this.#seal(), tag: this.#tag });
    this.#token = r.token;
    this.#stream();
  }
  async signIn(user, passphrase) {
    await this.#unlock(user, passphrase);
    this.#load(await this.#post('login', { user, login: this.#keys.login }), user);
    this.#stream();
  }
  #seal() { return this.#c('seal', { key: this.#keys.vault, user: this.state.id.user, text: JSON.stringify(this.state) }).sealed; }
  #load(r, user) {
    const state = JSON.parse(this.#c('open', { key: this.#keys.vault, user, sealed: r.vault }).text);
    if (state.v !== 1 || state.id.user !== user) throw new Error('not this account');
    this.state = state; this.#loads++; this.#full.clear();
    this.#token = r.token; this.#tag = r.tag;
    this.#ack = []; this.#send = []; this.#held = []; this.#newKeys = null; this.#dirty = false;
    this.#topUp(r);
    this.#prune();
  }
  #topUp({ otks, fallback }) {
    if (otks > 25 && !fallback) return;
    const k = this.#c('more_keys', { account: this.state.account, user: this.state.id.user, count: 50, fallback });
    this.state.account = k.account;
    this.#newKeys = { otks: k.otks, fallback: fallback ? k.fallback : undefined };
  }
  #prune() {
    const old = Date.now() - KEEP, { state } = this, drop = new Set();
    let count = 0, chars = 0;
    for (const m of state.log.toReversed()) if (m.kept < old || ++count > KEEP_COUNT || (chars += m.text?.length ?? 0) > KEEP_CHARS) drop.add(m.id);
    if (!drop.size) return;
    state.log = state.log.filter(m => !drop.has(m.id));
    for (const p of state.peers) p.out = p.out.filter(m => !drop.has(m.id));
    this.#dirty = true;
  }

  // ---- server ----
  async #post(call, body) {
    const r = await fetch(`${this.#base}/api/${call}`, {
      method: 'POST', body: JSON.stringify(body), cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer',
      headers: { 'content-type': 'application/json', ...(this.#token && { authorization: `Bearer ${this.#token}` }) },
      signal: AbortSignal.timeout(120_000),
    });
    const out = await r.json().catch(() => ({}));
    if (!r.ok) throw new ApiError(r.status, out.error ?? 'server');
    return out;
  }
  // Keeps trying through dropped connections and server restarts.
  async #call(call, body) {
    const loads = this.#loads;
    for (let wait = 1000; ; wait = Math.min(wait * 2, 15_000)) {
      if (this.#stopped || this.#loads !== loads) throw new Replaced();
      const used = this.#token;
      try { const r = await this.#post(call, body); this.#say('online'); return r; }
      catch (e) {
        const code = e instanceof ApiError ? e.message : 'network';
        if (code === 'token' || code === 'stale') { await this.#again(code === 'token' ? used : this.#token); continue; }
        if (e instanceof ApiError && e.status < 500) throw e;
        this.#say('offline');
        await sleep(wait);
      }
    }
  }
  #renewing = null;
  // `used` is the token that was refused. If it has been replaced since, trying again is enough: signing in twice would kick ourselves out.
  #again(used) {
    if (this.#token && this.#token !== used) return;
    return this.#renewing ??= (async () => {
      try {
        const token = this.#token;
        this.#token = undefined;
        let r;
        try { r = await this.#post('login', { user: this.state.id.user, login: this.#keys.login }); }
        catch (e) {
          this.#token = token;
          if (e instanceof ApiError && e.status === 401) { this.#stop('removed'); throw new Replaced(); }
          this.#say('offline'); await sleep(2000); return;
        }
        // Same version as ours, or the save we were waiting on: carry on. Otherwise it was used somewhere else since.
        if (r.tag === this.#tag || (this.#next && r.tag === this.#next)) { this.#token = r.token; this.#topUp(r); return; }
        this.#load(r, this.state.id.user);
        this.#changed();
        throw new Replaced();
      } finally { this.#renewing = null; }
    })();
  }
  get #stopped() { return ['elsewhere', 'removed', 'closed'].includes(this.status); }
  #say(status) { if (!this.#stopped && this.status !== status) { this.status = status; this.#changed(); } }
  #stop(status) { this.#say(status); this.#abort?.abort(); this.#keys = null; }

  async #stream() {
    for (let wait = 1000; !this.#stopped; wait = Math.min(wait * 2, 15_000)) {
      try {
        this.#abort = new AbortController();
        const used = this.#token;
        const r = await fetch(`${this.#base}/api/stream`, { headers: { authorization: `Bearer ${used}` }, cache: 'no-store', credentials: 'omit', signal: this.#abort.signal });
        if (r.status === 401) { await this.#again(used)?.catch(() => {}); continue; }
        if (!r.ok) throw new Error();
        this.#say('online');
        wait = 1000;
        this.#resend();
        const reader = r.body.pipeThrough(new TextDecoderStream()).getReader();
        let text = '', quiet;
        const alive = () => { this.#heard = Date.now(); clearTimeout(quiet); quiet = setTimeout(() => this.#abort.abort(), 60_000); };
        try {
          for (;;) {
            alive();
            const { done, value } = await reader.read();
            if (done) break;
            text += value;
            const lines = text.split('\n\n');
            text = lines.pop();
            const events = lines.filter(l => l.startsWith('data: ')).map(l => JSON.parse(l.slice(6)));
            if (events.some(e => e.elsewhere)) return this.#stop('elsewhere');
            const messages = events.map(e => e.message).filter(Boolean);
            if (messages.length) this.#do(() => this.#receive(messages));
          }
        } finally { clearTimeout(quiet); }
      } catch {}
      if (this.#stopped) return;
      this.#say('offline');
      await sleep(wait);
    }
  }
  // A phone can come back from sleep holding a dead connection.
  wake() { if (Date.now() - this.#heard > 30_000) this.#abort?.abort(); }

  // One job at a time, so no two ever work from the same encryption state.
  #do(job) {
    const run = this.#work.then(() => { if (this.#stopped) throw new Replaced(); return job(); });
    this.#work = run.catch(e => { if (!(e instanceof Replaced) && !(e instanceof ApiError)) console.error(e); });
    return run;
  }
  // Saves the locked account and sends what goes with it in one request.
  #flush() {
    this.#changed();
    return this.#flushing ??= (async () => {
      await null; // lets several changes made together go out together
      try {
        while (this.#dirty || this.#ack.length || this.#send.length || this.#newKeys) {
          let n = 0, size = 0;
          while (n < this.#send.length && n < 400 && (size += this.#send[n].body.length) < BATCH) n++;
          const body = { tag: this.#tag, next: random(16), vault: this.#seal(), ack: this.#ack.splice(0, 400), send: this.#send.splice(0, Math.max(n, 1)), ...this.#newKeys };
          this.#newKeys = null; this.#dirty = false;
          this.#next = body.next;
          const { sent } = await this.#call('sync', body);
          this.#tag = body.next;
          const full = new Set(), tried = new Set();
          for (const m of body.send) {
            const peer = this.peer(m.to), mine = this.state.log.find(x => x.id === m.id && x.me);
            if (sent[m.id] === 'ok' && mine?.st === 'wait') mine.st = 'sent';
            if (sent[m.id] === 'gone' && peer) peer.gone = true;
            if (sent[m.id] === 'full') full.add(m.to); else tried.add(m.to);
            if (sent[m.id] === 'changed' && peer && !peer.changed) this.#do(() => this.#recheck(peer)).catch(() => {});
          }
          for (const user of full) this.#later(user);
          for (const user of tried) if (!full.has(user) && this.#full.delete(user)) this.#resend(user);
          this.#changed();
        }
      } catch (e) { if (!(e instanceof Replaced)) console.error(e); }
      finally { this.#flushing = null; }
    })();
  }
  // Everything undelivered, oldest first. For one person: only what the server hasn't taken yet.
  #resend(only) {
    for (const p of this.state.peers) {
      if (p.changed || (only && p.user !== only)) continue;
      const out = only ? p.out.filter(m => this.state.log.find(x => x.id === m.id)?.st === 'wait') : p.out, ids = new Set(out.map(m => m.id));
      this.#send = [...this.#send.filter(m => !ids.has(m.id)), ...out.map(m => ({ ...m, to: p.user, ed: p.id.ed }))];
    }
    this.#flush();
  }
  #later(user) {
    const last = this.#full.get(user), wait = Math.min((last?.wait ?? 500) * 2, 300_000), loads = this.#loads;
    clearTimeout(last?.timer);
    this.#send = this.#send.filter(m => m.to !== user);
    this.#full.set(user, { wait, timer: setTimeout(() => { if (!this.#stopped && this.#loads === loads) this.#resend(user); }, wait) });
  }

  // ---- people ----
  peer(user) { return this.state.peers.find(p => p.user === user); }
  async #lookUp(user) {
    const { id } = await this.#call('who', { user });
    if (id.user !== user) throw new Error('wrong name');
    this.#c('check_peer', { peer: id });
    return id;
  }
  #pin(user, id) {
    const p = { user, id, known: false, blocked: false, checked: false, changed: null, gone: false, hidden: false, unread: 0, sessions: [], out: [], seen: [] };
    this.state.peers.push(p);
    return p;
  }
  add(user) {
    return this.#do(async () => {
      if (user === this.state.id.user) throw new ApiError(400, 'self');
      const id = await this.#lookUp(user), p = this.peer(user);
      if (!p) this.#pin(user, id).known = true;
      else { p.blocked = false; p.hidden = false; p.gone = false; if (id.ed !== p.id.ed || id.curve !== p.id.curve) p.changed = id; else await this.#greet(p); }
      this.#dirty = true; this.#flush();
    });
  }
  async #recheck(p) {
    const id = await this.#lookUp(p.user);
    p.gone = false;
    if (id.ed === p.id.ed && id.curve === p.id.curve) return false;
    p.changed = id; p.checked = false; this.#dirty = true; this.#flush();
    return true;
  }
  code(user) { const p = this.peer(user); return this.#c('safety_code', { a: this.state.id, b: p.changed ?? p.id }).code; }
  setChecked(user, yes) { const p = this.peer(user); p.checked = yes; this.#dirty = true; this.#flush(); }
  read(user) { const p = this.peer(user); if (p?.unread) { p.unread = 0; this.#dirty = true; } }
  // Keeps the person's key, so a swapped key is still noticed if they write again.
  clear(user) {
    const p = this.peer(user);
    this.state.log = this.state.log.filter(m => m.peer !== p.user);
    Object.assign(p, { hidden: true, unread: 0, out: [] });
    this.#dirty = true; this.#flush();
  }
  // Strangers get no receipts, because those would show them when you're here. Once you add or answer someone they get the ones they missed.
  async #greet(p) {
    if (p.known) return;
    p.known = true;
    const ids = this.state.log.filter(m => m.peer === p.user && !m.me && !m.bad).map(m => m.id);
    if (ids.length) await this.#encrypt(p, { k: 'r', ids });
  }
  // Happens here, not on the server, which never learns who blocked whom. Adding them again undoes it.
  block(user) { Object.assign(this.peer(user), { blocked: true, known: false }); this.clear(user); }
  trust(user) {
    return this.#do(async () => {
      const p = this.peer(user);
      if (!p?.changed) return;
      Object.assign(p, { id: p.changed, changed: null, checked: false, gone: false, sessions: [], out: [] });
      for (const m of this.state.log.filter(m => m.me && m.peer === p.user && m.st !== 'got')) await this.#encrypt(p, { k: 'm', text: m.text, t: m.at }, m.id);
      const held = this.#held.filter(m => m.from === p.user);
      this.#held = this.#held.filter(m => m.from !== p.user);
      this.#dirty = true;
      await this.#receive(held);
    });
  }

  // ---- messages ----
  async #encrypt(p, content, id = random(16)) {
    if (!p.sessions.length) {
      const r = await this.#call('claim', { user: p.user });
      if (r.id.ed !== p.id.ed || r.id.curve !== p.id.curve) { await this.#recheck(p); throw new ApiError(409, 'changed'); }
      p.sessions = [this.#c('start', { account: this.state.account, peer: p.id, otk: r.otk }).session];
    }
    const { id: me } = this.state;
    const text = JSON.stringify({ ...content, id, from: me.user, to: p.user, fromKey: me.ed, toKey: p.id.ed });
    const { session, kind, body } = this.#c('encrypt', { session: p.sessions[0], text });
    p.sessions[0] = session;
    if (content.k === 'm') p.out.push({ id, kind, body });
    if (!this.#full.has(p.user)) this.#send.push({ id, kind, body, to: p.user, ed: p.id.ed });
    this.#dirty = true;
  }
  say(user, text) {
    return this.#do(async () => {
      const p = this.peer(user);
      if (p.changed) throw new ApiError(409, 'changed');
      if (this.state.peers.flatMap(x => x.out).reduce((n, m) => n + m.body.length, 0) > WAITING) throw new ApiError(429, 'waiting');
      await this.#greet(p);
      const id = random(16), at = Date.now();
      await this.#encrypt(p, { k: 'm', text: text.slice(0, MAX_TEXT), t: at }, id);
      this.state.log.push({ id, peer: p.user, me: true, text: text.slice(0, MAX_TEXT), at, kept: at, st: 'wait' });
      this.#prune();
      this.#flush();
    });
  }
  async #receive(messages) {
    const receipts = new Map();
    const got = (p, id) => p.known && receipts.set(p, [...(receipts.get(p) ?? []), id]);
    for (const m of messages) {
      let p = this.peer(m.from);
      if (!p) {
        if (!NAME.test(m.from) || this.state.peers.filter(x => !x.known && !x.blocked && !x.hidden).length >= STRANGERS) { this.#ack.push(m.id); continue; }
        try { p = this.#pin(m.from, await this.#lookUp(m.from)); }
        catch (e) { if (e instanceof Replaced) throw e; this.#ack.push(m.id); continue; }
      }
      if (p.blocked) { this.#ack.push(m.id); continue; }
      if (p.seen.includes(m.id)) { this.#ack.push(m.id); if (!p.changed) got(p, m.id); continue; }
      if (!p.known && this.state.log.filter(x => x.peer === p.user).length >= HELLO) { this.#ack.push(m.id); continue; }
      if (p.changed) { this.#held.push(m); continue; }
      let inner;
      try {
        const r = this.#c('decrypt', { account: this.state.account, sessions: p.sessions, curve: p.id.curve, kind: m.kind, body: m.body });
        this.state.account = r.account; p.sessions = r.sessions; this.#dirty = true;
        inner = JSON.parse(r.text);
        // The encryption proves which key wrote this. These prove it was written to us, as this message.
        const { id: me } = this.state;
        if (inner.id !== m.id || inner.from !== p.user || inner.to !== me.user || inner.fromKey !== p.id.ed || inner.toKey !== me.ed) throw new Error('not meant for this chat');
      } catch {
        if (await this.#recheck(p).catch(e => { if (e instanceof Replaced) throw e; })) { this.#held.push(m); continue; }
        inner = { k: 'bad' };
      }
      this.#ack.push(m.id);
      p.seen = [...p.seen, m.id].slice(-SEEN);
      if (inner.k === 'r' && Array.isArray(inner.ids)) {
        p.out = p.out.filter(x => !inner.ids.includes(x.id));
        for (const x of this.state.log) if (x.me && x.peer === p.user && inner.ids.includes(x.id)) x.st = 'got';
      } else {
        const now = Date.now(), ok = inner.k === 'm' && typeof inner.text === 'string';
        this.state.log.push({ id: m.id, peer: p.user, me: false, ...(ok ? { text: inner.text.slice(0, MAX_TEXT) } : { bad: true }), at: Math.min(Number(inner.t) || now, now), kept: now });
        p.hidden = false; p.unread++;
        if (ok) got(p, m.id);
      }
    }
    for (const [p, ids] of receipts) await this.#encrypt(p, { k: 'r', ids }).catch(e => { if (e instanceof Replaced) throw e; });
    this.#prune();
    this.#flush();
  }

  // ---- leaving ----
  async settled() { await this.#work; await this.#flushing; }
  async signOut() {
    await Promise.race([this.settled(), sleep(5000)]);
    await this.#post('logout', {}).catch(() => {});
    this.#stop('closed');
    this.state = null;
  }
  async leave() { await this.#call('leave', {}); this.#stop('closed'); this.state = null; }
}
