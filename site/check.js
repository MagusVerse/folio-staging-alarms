// The starter's check of a release (FOLIO-17 section C, piece B, 2026-12-02; design/plans/hosting-google.md section 1;
// arch/build-run-release.md, *Signed releases*). One file, the same for the starter's offline worker (worker.js) and the
// alarms (starter/alarms/alarms.js), so what a device checks and what the alarm checks are one check. It is
// infra/release.py's check over again, on the device, before anything of the release runs:
//   - the signature is minisign's prehashed ED (Ed25519 over the manifest's BLAKE2b-512); the legacy Ed is refused;
//   - the key and its id are the ones pinned in the starter's settings, never anything a release brings;
//   - both signatures hold: the manifest's, and the global one over it and the trusted comment;
//   - the trusted comment is "magusfolio <target> release <n> commit <commit> expires <day>", the manifest's own, and the
//     target is the one this starter is for: never a release made for another (the admin app's, a starter's);
//   - the manifest is in its one canonical form;
//   - the number never goes back: not below the highest this device has seen, and the same number only for the same
//     manifest;
//   - it has not expired, and expires no more than 90 days on (two days more for a clock running behind);
//   - each file it lists is of its size and its BLAKE2b-512, and its path is plain.
// The hash and the signature check are the checker's (checker.wasm: the vault's blake2 and ed25519-dalek), refused unless
// its SHA-256 is CHECKER_WASM_SHA256, which code/vault/build.py writes. No eval; nothing here reaches the network.
'use strict';
(function (root) {
  const CHECKER_WASM_SHA256 = '5f33e0ee21d286e78df0a73b347311bae9baa4a041ea2e59b4373c8ed14aac3c';
  const COMMENT = /^magusfolio ([a-z][a-z0-9-]{0,31}) release ([1-9][0-9]{0,15}) commit ([0-9a-f]{40}) expires ([0-9]{4}-[0-9]{2}-[0-9]{2})$/;
  const SAFE_PART = /^[A-Za-z0-9._@+-]+$/;
  const MAX_DAYS = 90, SKEW_DAYS = 2;
  const MAX_FILES = 20000;

  class Refused extends Error {}
  const refuse = why => { throw new Refused(why); };

  const hex = u8 => Array.from(u8, b => b.toString(16).padStart(2, '0')).join('');
  function b64(text) {
    if (typeof text !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(text) || text.length % 4) refuse('not base64');
    const bin = atob(text), out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  const utf8 = s => new TextEncoder().encode(s);
  const concat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };

  // The checker: refused unless it is the module this file was built with.
  async function checker(bytes) {
    const digest = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
    if (!CHECKER_WASM_SHA256 || digest !== CHECKER_WASM_SHA256) refuse('the checker is not the one this starter was built with');
    const {instance} = await WebAssembly.instantiate(bytes, {});
    const x = instance.exports;
    const call = (fn, parts) => {
      const held = parts.map(p => { const at = x.mv_alloc(Math.max(1, p.length)); new Uint8Array(x.memory.buffer, at, p.length).set(p); return [at, p.length]; });
      try {
        const code = x[fn](...held.flat());
        return {code, out: new Uint8Array(x.memory.buffer, x.mv_out_ptr(), x.mv_out_len()).slice()};
      } finally { held.forEach(([at, n]) => x.mv_free(at, Math.max(1, n))); }
    };
    return {
      blake2b: u8 => call('mv_blake2b', [u8]).out,
      verify: (pk, msg, sig) => { const {code} = call('mv_verify', [pk, msg, sig]); if (code === 0) return true; if (code === 2) return false; refuse('a key or signature of the wrong length'); },
    };
  }

  // A minisign public key: the file's text or its one base64 line - {kid, pk, id}; `id` as minisign shows it.
  function publicKey(text) {
    const lines = String(text || '').trim().split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    if (lines.length && lines[0].startsWith('untrusted comment:')) lines.shift();
    if (lines.length !== 1) refuse('the public key is one base64 line, after its comment');
    const raw = b64(lines[0]);
    if (raw.length !== 42 || raw[0] !== 0x45 || raw[1] !== 0x64) refuse('not a minisign Ed25519 public key');
    const kid = raw.slice(2, 10);
    return {kid, pk: raw.slice(10), id: hex(kid.slice().reverse()).toUpperCase()};
  }

  // A minisign signature file: {alg, kid, sig, trusted, glob}.
  function signature(text) {
    const lines = String(text).replace(/\r\n/g, '\n').split('\n');
    if (lines.length < 4 || !lines[0].startsWith('untrusted comment:') || !lines[2].startsWith('trusted comment: ')) refuse('not a minisign signature file');
    const sig = b64(lines[1].trim()), glob = b64(lines[3].trim());
    if (sig.length !== 74 || glob.length !== 64) refuse('a signature of the wrong length');
    return {alg: String.fromCharCode(sig[0], sig[1]), kid: sig.slice(2, 10), sig: sig.slice(10), trusted: lines[2].slice('trusted comment: '.length), glob};
  }

  // The one canonical form infra/release.py writes: keys sorted, no spaces, ASCII alone.
  function canonical(v) {
    if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
    if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
    return JSON.stringify(v);
  }
  const safe = rel => typeof rel === 'string' && rel !== '' && rel.split('/').every(p => p && p.replace(/\./g, '') && SAFE_PART.test(p));
  const dayOf = text => {
    if (typeof text !== 'string' || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(text)) return null;
    const d = new Date(text + 'T00:00:00Z');
    return isNaN(d) || d.toISOString().slice(0, 10) !== text ? null : d;
  };
  const todayUTC = () => new Date(new Date().toISOString().slice(0, 10) + 'T00:00:00Z');

  // The manifest checked: {release, commit, expires, files, digest} when every check holds, else Refused saying why.
  // `seen`: {highest, digest} - the highest release this device has run and its manifest's BLAKE2b, or nothing yet.
  function manifest(C, {body, sigText, keyText, keyId, seen, today, target}) {
    const key = publicKey(keyText);
    if (key.id !== String(keyId || '').trim().toUpperCase()) refuse('the public key is not the one key id set');
    const s = signature(sigText);
    if (s.alg === 'Ed') refuse('a legacy signature (algorithm Ed): only the prehashed ED is accepted');
    if (s.alg !== 'ED') refuse('an unknown signature algorithm');
    if (!same(s.kid, key.kid)) refuse('signed by another key');
    const digest = C.blake2b(body);
    if (!C.verify(key.pk, digest, s.sig)) refuse("the manifest's signature does not hold");
    if (!C.verify(key.pk, concat(s.sig, utf8(s.trusted)), s.glob)) refuse("the trusted comment's signature does not hold");
    if (body.some(b => b > 0x7e || (b < 0x20 && b !== 0x0a))) refuse('the manifest is not its JSON');
    let man;
    try { man = JSON.parse(new TextDecoder().decode(body)); } catch (e) { refuse('the manifest is not its JSON'); }
    if (!man || typeof man !== 'object' || Array.isArray(man) || Object.keys(man).sort().join() !== 'commit,expires,files,gated,release,target,v' || man.v !== 2) refuse('the manifest is not of this format');
    if (canonical(man) !== new TextDecoder().decode(body)) refuse('the manifest is not in its one canonical form');
    const m = COMMENT.exec(s.trusted);
    if (man.target !== (target || 'app')) refuse('a release made for ' + man.target + ', not ' + (target || 'app'));
    if (!m || m[1] !== man.target || +m[2] !== man.release || m[3] !== man.commit || m[4] !== man.expires) refuse("the trusted comment is not this release's target, number, commit and expiry");
    if (!Number.isSafeInteger(man.release) || man.release < 1) refuse("the manifest's number is malformed");
    const e = dayOf(man.expires), t = today || todayUTC();
    if (!e) refuse("the manifest's expiry is malformed");
    if (e < t) refuse('release ' + man.release + ' expired on ' + man.expires);
    if ((e - t) / 86400000 > MAX_DAYS + SKEW_DAYS) refuse('release ' + man.release + ' expires more than ' + MAX_DAYS + ' days on');
    const d = hex(digest);
    if (seen && seen.highest) {
      if (man.release < seen.highest) refuse('release ' + man.release + ' is older than release ' + seen.highest + ', already run here');
      if (man.release === seen.highest && seen.digest && seen.digest !== d) refuse('release ' + man.release + ' is not the one already run here');
    }
    const files = man.files;
    if (!files || typeof files !== 'object' || Array.isArray(files) || !Object.keys(files).length || Object.keys(files).length > MAX_FILES) refuse('the manifest lists no file, or too many');
    for (const [rel, f] of Object.entries(files)) {
      if (!safe(rel)) refuse('a path that leaves the release: ' + rel);
      if (!f || typeof f !== 'object' || Object.keys(f).sort().join() !== 'blake2b,size' || !Number.isSafeInteger(f.size) || f.size < 0 || !/^[0-9a-f]{128}$/.test(f.blake2b)) refuse("a file's entry is malformed: " + rel);
    }
    // Plan code (2.18): files the starter asks of the accounts API, for the account signed in, never of the code origin.
    const gated = man.gated;
    if (!Array.isArray(gated) || gated.some((g, i) => typeof g !== 'string' || !Object.prototype.hasOwnProperty.call(files, g) || (i && !(gated[i - 1] < g))))
      refuse('the gated list is not a sorted list of the release’s own files');
    return {target: man.target, release: man.release, commit: man.commit, expires: man.expires, files, gated, digest: d};
  }

  // One file's bytes against its entry.
  function file(C, rel, entry, bytes) {
    if (bytes.length !== entry.size || hex(C.blake2b(bytes)) !== entry.blake2b) refuse('a file is not the one signed: ' + rel);
    return true;
  }

  // A starter's settings-change statement (layer 3; MV Security's design, 2026-12-13): the one way a starter may change
  // the settings a device's installed starter runs on - its key, its key id, its API or code origin. A small text file in
  // the new bundle, of fixed lines:
  //   magusfolio-starter-settings-change v1
  //   target: app | admin
  //   old-key-id: <16 hex>
  //   new-key-id: <16 hex, the old one's when the key is unchanged>
  //   new-public-key: <the minisign public key's base64 line>
  //   api-host: <the API's https origin>
  //   code-host: <the code's https origin>
  //   date: <YYYY-MM-DD>
  // signed with minisign by the old key and, when the key changes, by the new one as well (proof it is held), each as a
  // release is: prehashed ED alone, both signatures, the trusted comment "settings-change <old> -> <new> <target> <date>".
  // Its first line is fixed, so a release manifest cannot pass as one; its old key id and target must be the installed
  // record's, and every other line exactly this starter's own settings. `record` and `mine`: {target, key_id, public_key,
  // api, code}. The parsed statement, or Refused saying why.
  const CHANGE_HEAD = 'magusfolio-starter-settings-change v1';
  const CHANGE_KEYS = ['target', 'old-key-id', 'new-key-id', 'new-public-key', 'api-host', 'code-host', 'date'];
  const keyLine = text => { const ls = String(text || '').trim().split(/\r?\n/).map(l => l.trim()).filter(Boolean); return ls[ls.length - 1] || ''; };
  function settingsChange(C, {text, sigOld, sigNew, record, mine}) {
    if (typeof text !== 'string' || !text) refuse("this starter's settings are not the ones installed here, and it brings no settings-change statement");
    const body = utf8(text);
    if (body.length > 2048 || body.some(b => b > 0x7e || (b < 0x20 && b !== 0x0a))) refuse('the settings-change statement is not plain text');
    if (!text.endsWith('\n')) refuse('the settings-change statement does not end its last line');
    const lines = text.slice(0, -1).split('\n');
    if (lines.length !== 1 + CHANGE_KEYS.length || lines[0] !== CHANGE_HEAD) refuse('not a settings-change statement of this version');
    const v = {};
    CHANGE_KEYS.forEach((k, i) => {
      const l = lines[i + 1];
      if (!l.startsWith(k + ': ')) refuse("the settings-change statement's line " + (i + 2) + ' is not ' + k);
      v[k] = l.slice(k.length + 2);
    });
    if (!/^[0-9A-F]{16}$/.test(v['old-key-id']) || !/^[0-9A-F]{16}$/.test(v['new-key-id']) || !dayOf(v.date)) refuse('the settings-change statement is malformed');
    if (!record || v.target !== record.target || v['old-key-id'] !== String(record.key_id).toUpperCase())
      refuse('the settings-change statement is not for the starter installed here');
    if (!mine || v.target !== mine.target || v['new-key-id'] !== String(mine.key_id).toUpperCase() || v['new-public-key'] !== keyLine(mine.public_key)
        || v['api-host'] !== mine.api || v['code-host'] !== mine.code)
      refuse("the settings-change statement does not name this starter's own settings");
    const trusted = 'settings-change ' + v['old-key-id'] + ' -> ' + v['new-key-id'] + ' ' + v.target + ' ' + v.date;
    const signedBy = (keyText, keyId, sigText, who) => {
      if (typeof sigText !== 'string' || !sigText) refuse('the settings-change statement is not signed by ' + who);
      const key = publicKey(keyText);
      if (key.id !== String(keyId).toUpperCase()) refuse('the key of ' + who + ' is not its key id');
      const s = signature(sigText);
      if (s.alg !== 'ED') refuse('only the prehashed ED is accepted for the settings-change statement');
      if (!same(s.kid, key.kid)) refuse('the settings-change statement is signed by another key than ' + who);
      if (!C.verify(key.pk, C.blake2b(body), s.sig)) refuse("the settings-change statement's signature by " + who + ' does not hold');
      if (!C.verify(key.pk, concat(s.sig, utf8(s.trusted)), s.glob)) refuse("the trusted comment's signature by " + who + ' does not hold');
      if (s.trusted !== trusted) refuse("the settings-change statement's trusted comment is not " + trusted);
    };
    signedBy(record.public_key, record.key_id, sigOld, 'the installed key');
    // The same key id names the same key: never another key slipped in under the old one's id.
    if (v['new-key-id'] === v['old-key-id'] && v['new-public-key'] !== keyLine(record.public_key))
      refuse('the settings-change statement keeps the key id but names another key');
    if (v['new-key-id'] !== v['old-key-id']) signedBy(mine.public_key, mine.key_id, sigNew, 'the new key');
    return v;
  }

  const api = {CHECKER_WASM_SHA256, MAX_DAYS, Refused, checker, publicKey, signature, canonical, safe, manifest, file, hex, b64,
    settingsChange, CHANGE_HEAD};
  root.MVCheck = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof self !== 'undefined' ? self : globalThis);
