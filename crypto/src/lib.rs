//! Thin JSON wrapper around vodozemac (Olm) and Argon2id for the chat page.
//! Every call is a pure function: state in, new state out. The page sends the new
//! state to the server locked, in the same request as the message it belongs to,
//! so a crash can never make it reuse a message key.

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use vodozemac::olm::{Account, AccountPickle, OlmMessage, Session, SessionConfig, SessionPickle};
use vodozemac::{Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature, base64_decode, base64_encode};

const MAX_SESSIONS: usize = 5;
type Res<T> = Result<T, String>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Call {
    NewAccount { user: String },
    MoreKeys { account: AccountPickle, user: String, count: usize, fallback: bool },
    CheckPeer { peer: Peer },
    SafetyCode { a: Peer, b: Peer },
    Start { account: AccountPickle, peer: Peer, otk: SignedKey },
    Encrypt { session: SessionPickle, text: String },
    Decrypt { account: AccountPickle, sessions: Vec<SessionPickle>, curve: String, kind: usize, body: String },
    Keys { user: String, passphrase: String },
    Seal { key: String, user: String, text: String },
    Open { key: String, user: String, sealed: String },
}

#[derive(Deserialize)]
struct Peer {
    user: String,
    ed: String,
    curve: String,
    sig: String,
}

#[derive(Serialize, Deserialize)]
struct SignedKey {
    key: String,
    sig: String,
}

// Every signature covers a different label, so one can't be passed off as another.
fn identity_text(user: &str, curve: &str) -> String {
    format!("secure-chat/identity/1|{user}|{curve}")
}
fn otk_text(user: &str, key: &str) -> String {
    format!("secure-chat/one-time-key/1|{user}|{key}")
}

fn verify(ed: &str, text: &str, sig: &str) -> Res<()> {
    let key = Ed25519PublicKey::from_base64(ed).map_err(err)?;
    let sig = Ed25519Signature::from_base64(sig).map_err(err)?;
    key.verify(text.as_bytes(), &sig).map_err(|_| "bad signature".into())
}

fn check_peer(p: &Peer) -> Res<Curve25519PublicKey> {
    verify(&p.ed, &identity_text(&p.user, &p.curve), &p.sig)?;
    Curve25519PublicKey::from_base64(&p.curve).map_err(err)
}

fn signed(account: &Account, user: &str, key: Curve25519PublicKey) -> SignedKey {
    let key = key.to_base64();
    let sig = account.sign(otk_text(user, &key)).to_base64();
    SignedKey { key, sig }
}

// Argon2id, 64 MiB, 3 passes. The salt is the username, so signing in from a new
// browser needs nothing from the server. Passphrases are always generated.
fn stretch(user: &str, passphrase: &str) -> Res<[u8; 32]> {
    let mut out = [0u8; 32];
    let params = argon2::Params::new(64 * 1024, 3, 1, Some(32)).map_err(err)?;
    let salt = Sha256::digest(format!("secure-chat/salt/1|{user}"));
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), &salt[..16], &mut out)
        .map_err(err)?;
    Ok(out)
}

fn cipher(key: &str) -> Res<XChaCha20Poly1305> {
    XChaCha20Poly1305::new_from_slice(&base64_decode(key).map_err(err)?).map_err(err)
}
fn vault_label(user: &str) -> String {
    format!("secure-chat/vault/1|{user}")
}

// Hide length: pad to `min` bytes, then to each doubling of that.
fn pad(text: &str, min: usize) -> Vec<u8> {
    let mut v = text.as_bytes().to_vec();
    v.push(0x80);
    let size = v.len().next_power_of_two().max(min);
    v.resize(size, 0);
    v
}
fn unpad(mut v: Vec<u8>) -> Res<String> {
    let end = v.iter().rposition(|b| *b != 0).filter(|i| v[*i] == 0x80).ok_or("bad padding")?;
    v.truncate(end);
    String::from_utf8(v).map_err(err)
}

fn run(call: Call) -> Res<Value> {
    Ok(match call {
        Call::NewAccount { user } => {
            let account = Account::new();
            let curve = account.curve25519_key().to_base64();
            json!({
                "ed": account.ed25519_key().to_base64(),
                "sig": account.sign(identity_text(&user, &curve)).to_base64(),
                "curve": curve,
                "account": account.pickle(),
            })
        }
        Call::MoreKeys { account, user, count, fallback } => {
            let mut account = Account::from_pickle(account);
            account.generate_one_time_keys(count.min(account.max_number_of_one_time_keys()));
            let otks: Vec<_> = account.one_time_keys().into_values().map(|k| signed(&account, &user, k)).collect();
            if fallback {
                account.generate_fallback_key();
            }
            let fallback = account.fallback_key().into_values().next().map(|k| signed(&account, &user, k));
            account.mark_keys_as_published();
            json!({ "account": account.pickle(), "otks": otks, "fallback": fallback })
        }
        Call::CheckPeer { peer } => {
            check_peer(&peer)?;
            json!({})
        }
        // 60 digits that only match if both people hold the same two sets of keys.
        Call::SafetyCode { a, b } => {
            let mut sides = [&a, &b].map(|p| format!("{}|{}|{}", p.user, p.ed, p.curve));
            sides.sort();
            let hash = Sha512::digest(format!("secure-chat/code/1|{}|{}", sides[0], sides[1]));
            let groups = hash.chunks_exact(5).take(12);
            let code = groups.map(|c| c.iter().fold(0u64, |n, b| n << 8 | u64::from(*b)) % 100_000);
            json!({ "code": code.map(|n| format!("{n:05}")).collect::<Vec<_>>() })
        }
        Call::Start { account, peer, otk } => {
            let curve = check_peer(&peer)?;
            verify(&peer.ed, &otk_text(&peer.user, &otk.key), &otk.sig)?;
            let otk = Curve25519PublicKey::from_base64(&otk.key).map_err(err)?;
            let session = Account::from_pickle(account)
                .create_outbound_session(SessionConfig::version_1(), curve, otk)
                .map_err(err)?;
            json!({ "session": session.pickle() })
        }
        Call::Encrypt { session, text } => {
            let mut session = Session::from_pickle(session);
            let (kind, body) = session.encrypt(pad(&text, 256)).map_err(err)?.to_parts();
            json!({ "session": session.pickle(), "kind": kind, "body": base64_encode(body) })
        }
        Call::Decrypt { account, sessions, curve, kind, body } => {
            let mut account = Account::from_pickle(account);
            let curve = Curve25519PublicKey::from_base64(&curve).map_err(err)?;
            let message = OlmMessage::from_parts(kind, &base64_decode(body).map_err(err)?).map_err(err)?;
            let mut sessions: Vec<Session> = sessions.into_iter().map(Session::from_pickle).collect();

            let known = match &message {
                OlmMessage::PreKey(m) => {
                    if m.identity_key() != curve {
                        return Err("message is from a different key".into());
                    }
                    sessions.iter().position(|s| s.session_keys() == m.session_keys())
                }
                OlmMessage::Normal(_) => None,
            };
            let (session, text) = match (&message, known) {
                (OlmMessage::PreKey(m), None) => {
                    let new = account.create_inbound_session(SessionConfig::version_1(), curve, m).map_err(err)?;
                    (new.session, new.plaintext)
                }
                (_, Some(i)) => {
                    let mut s = sessions.remove(i);
                    let text = s.decrypt(&message).map_err(err)?;
                    (s, text)
                }
                (_, None) => {
                    let (i, text) = sessions
                        .iter_mut()
                        .enumerate()
                        .find_map(|(i, s)| s.decrypt(&message).ok().map(|t| (i, t)))
                        .ok_or("no session could decrypt this")?;
                    (sessions.remove(i), text)
                }
            };
            // The session that worked last goes first: both sides settle on the same one.
            sessions.insert(0, session);
            sessions.truncate(MAX_SESSIONS);
            json!({
                "account": account.pickle(),
                "sessions": sessions.iter().map(Session::pickle).collect::<Vec<_>>(),
                "text": unpad(text)?,
            })
        }
        // Two unrelated keys: the server is sent `login` and can't work out `vault`.
        Call::Keys { user, passphrase } => {
            let master = hkdf::Hkdf::<Sha256>::new(None, &stretch(&user, &passphrase)?);
            let derive = |label: &[u8]| {
                let mut k = [0u8; 32];
                master.expand(label, &mut k).map(|()| base64_encode(k)).map_err(err)
            };
            json!({ "login": derive(b"secure-chat/login/1")?, "vault": derive(b"secure-chat/vault-key/1")? })
        }
        Call::Seal { key, user, text } => {
            let mut out = [0u8; 24].to_vec();
            getrandom::fill(&mut out).map_err(err)?;
            let nonce: [u8; 24] = out[..].try_into().map_err(err)?;
            let msg = pad(&text, 16 * 1024);
            let label = vault_label(&user);
            let payload = Payload { msg: &msg, aad: label.as_bytes() };
            out.extend(cipher(&key)?.encrypt(&nonce.into(), payload).map_err(err)?);
            json!({ "sealed": base64_encode(out) })
        }
        Call::Open { key, user, sealed } => {
            let sealed = base64_decode(sealed).map_err(err)?;
            let (nonce, msg) = sealed.split_first_chunk::<24>().ok_or("too short")?;
            let label = vault_label(&user);
            let payload = Payload { msg, aad: label.as_bytes() };
            json!({ "text": unpad(cipher(&key)?.decrypt(&(*nonce).into(), payload).map_err(err)?)? })
        }
    })
}

pub fn handle(input: &[u8]) -> Vec<u8> {
    let out = serde_json::from_slice(input).map_err(err).and_then(run);
    serde_json::to_vec(&match out {
        Ok(v) => json!({ "ok": v }),
        Err(e) => json!({ "err": e }),
    })
    .unwrap_or_default()
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    #[link(wasm_import_module = "env")]
    unsafe extern "C" {
        fn random(ptr: *mut u8, len: usize);
    }

    #[unsafe(no_mangle)]
    unsafe extern "Rust" fn __getrandom_v03_custom(dest: *mut u8, len: usize) -> Result<(), getrandom::Error> {
        unsafe { random(dest, len) };
        Ok(())
    }

    #[unsafe(no_mangle)]
    extern "C" fn alloc(len: usize) -> *mut u8 {
        Box::into_raw(vec![0u8; len].into_boxed_slice()).cast()
    }

    /// Frees a buffer from `alloc` or `call`, wiping it first: it may hold keys.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn free(ptr: *mut u8, len: usize) {
        let mut b = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
        b.fill(0);
        std::hint::black_box(&b);
    }

    /// Returns pointer in the high half, length in the low half.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn call(ptr: *const u8, len: usize) -> u64 {
        let out = super::handle(unsafe { std::slice::from_raw_parts(ptr, len) }).into_boxed_slice();
        let len = out.len() as u64;
        ((Box::into_raw(out).cast::<u8>() as usize as u64) << 32) | len
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(v: Value) -> Result<Value, String> {
        let out: Value = serde_json::from_slice(&handle(&serde_json::to_vec(&v).unwrap())).unwrap();
        out.get("ok").cloned().ok_or_else(|| out["err"].as_str().unwrap().to_owned())
    }
    fn person(user: &str) -> (Value, Value, Value) {
        let a = call(json!({"new_account":{"user":user}})).unwrap();
        let k = call(json!({"more_keys":{"account":a["account"],"user":user,"count":2,"fallback":true}})).unwrap();
        (k["account"].clone(), json!({"user":user,"ed":a["ed"],"curve":a["curve"],"sig":a["sig"]}), k)
    }
    fn enc(s: &mut Value, text: &str) -> Value {
        let m = call(json!({"encrypt":{"session":s,"text":text}})).unwrap();
        *s = m["session"].clone();
        m
    }
    fn dec(acc: &mut Value, ss: &mut Value, from: &Value, m: &Value) -> Result<String, String> {
        let r = call(json!({"decrypt":{"account":acc,"sessions":ss,"curve":from["curve"],"kind":m["kind"],"body":m["body"]}}))?;
        *acc = r["account"].clone();
        *ss = r["sessions"].clone();
        Ok(r["text"].as_str().unwrap().to_owned())
    }

    #[test]
    fn two_people_talk() {
        let (mut aa, a, _) = person("alice");
        let (mut ba, b, bk) = person("bob");
        let mut s = call(json!({"start":{"account":aa,"peer":b,"otk":bk["otks"][0]}})).unwrap()["session"].clone();
        let mut bs = json!([]);
        let (m1, m2) = (enc(&mut s, "hi"), enc(&mut s, "två 👋"));
        assert_eq!(m1["body"].as_str().unwrap().len(), m2["body"].as_str().unwrap().len(), "length is hidden");
        // out of order
        assert_eq!(dec(&mut ba, &mut bs, &a, &m2).unwrap(), "två 👋");
        assert_eq!(dec(&mut ba, &mut bs, &a, &m1).unwrap(), "hi");
        assert_eq!(bs.as_array().unwrap().len(), 1);
        // the same message again is refused
        assert!(dec(&mut ba, &mut bs, &a, &m1).is_err());
        // reply
        let mut b0 = bs[0].clone();
        let r = enc(&mut b0, "yo");
        let mut as_ = json!([s]);
        assert_eq!(dec(&mut aa, &mut as_, &b, &r).unwrap(), "yo");
        // one changed byte is refused
        let mut raw = base64_decode(enc(&mut b0, "pay 10")["body"].as_str().unwrap()).unwrap();
        let n = raw.len() - 20;
        raw[n] ^= 1;
        assert!(dec(&mut aa, &mut as_, &b, &json!({"kind":1,"body":base64_encode(raw)})).is_err());
    }

    #[test]
    fn swapped_keys_are_refused() {
        let (aa, _, _) = person("alice");
        let (mut ba, b, bk) = person("bob");
        let (ma, m, mk) = person("mallory");
        let start = |peer: &Value, otk: &Value| call(json!({"start":{"account":aa,"peer":peer,"otk":otk}}));
        assert!(start(&b, &mk["otks"][0]).is_err(), "someone else's one-time key");
        let mut forged = b.clone();
        forged["curve"] = m["curve"].clone();
        assert!(start(&forged, &bk["otks"][0]).is_err(), "someone else's identity key");
        let mut renamed = m.clone();
        renamed["user"] = json!("bob");
        assert!(start(&renamed, &mk["otks"][0]).is_err(), "mallory under bob's name");
        // mallory's message can't be passed off as alice's
        let mut s = call(json!({"start":{"account":ma,"peer":b,"otk":bk["otks"][0]}})).unwrap()["session"].clone();
        let x = enc(&mut s, "it's alice");
        assert!(dec(&mut ba, &mut json!([]), &json!({"curve": b["curve"]}), &x).is_err());
        // garbage never panics
        for body in ["", "AA", "!!", "AwAAAAAAAAAA"] {
            for kind in 0..3 {
                assert!(dec(&mut ba, &mut json!([]), &m, &json!({"kind":kind,"body":body})).is_err());
            }
        }
        assert!(handle(b"{}").starts_with(b"{\"err\""));
    }

    #[test]
    fn padding() {
        for t in ["", "a", &"x".repeat(255), &"x".repeat(256), "\0\0", "\u{80}"] {
            assert_eq!(unpad(pad(t, 256)).unwrap(), t);
        }
        assert!(unpad(vec![0; 256]).is_err());
    }

    #[test]
    fn argon2id_matches_reference() {
        // argon2-cffi: hash_secret_raw(b"correct horse", sha256(b"secure-chat/salt/1|bob")[:16], 3, 65536, 1, 32, ID)
        assert_eq!(base64_encode(stretch("bob", "correct horse").unwrap()), "L1ZorTdipF0q3+mig1RN3o8+rMG5bdwFi20a63Du8YE");
    }

    #[test]
    fn vault_and_code() {
        let keys = |u: &str, p: &str| call(json!({"keys":{"user":u,"passphrase":p}})).unwrap();
        let (k, other) = (keys("bob", "a b c"), keys("bob", "a b d"));
        assert_ne!(k["login"], k["vault"]);
        assert_ne!(k["vault"], other["vault"]);
        assert_ne!(k["vault"], keys("eve", "a b c")["vault"]);
        let open = |key: &Value, user: &str, sealed: &Value| call(json!({"open":{"key":key,"user":user,"sealed":sealed}}));
        let v = call(json!({"seal":{"key":k["vault"],"user":"bob","text":"state"}})).unwrap()["sealed"].clone();
        assert_eq!(open(&k["vault"], "bob", &v).unwrap()["text"], "state");
        assert!(open(&other["vault"], "bob", &v).is_err(), "wrong passphrase");
        assert!(open(&k["login"], "bob", &v).is_err(), "what the server knows");
        assert!(open(&k["vault"], "eve", &v).is_err(), "another account's vault");
        assert!(open(&k["vault"], "bob", &json!("AAAA")).is_err());

        let (_, a, _) = person("alice");
        let (_, b, _) = person("bob");
        let (_, m, _) = person("bob");
        let code = |a: &Value, b: &Value| call(json!({"safety_code":{"a":a,"b":b}})).unwrap()["code"].clone();
        assert_eq!(code(&a, &b), code(&b, &a));
        assert_ne!(code(&a, &b), code(&a, &m));
        assert_eq!(code(&a, &b).as_array().unwrap().len(), 12);
    }
}
