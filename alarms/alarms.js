// The alarms outside Workspace (FOLIO-17 section C, piece B, 2026-12-02; design/plans/hosting-google.md section 1). Run in
// the public alarm repo's GitHub Actions and by Task Scheduler on the owner's computer:
//
//   node alarms/alarms.js alarms/settings.json
//
// Four checks, each asking free public sources about our own public names alone - never anyone's data (the owner's
// choice, 2026-12-02; arch/data-map.md):
//   code     each served release - the app's on its code origin, the starter's on its own domain - checked as a device
//            checks it (site/check.js and site/checker.wasm, the starter's own): the owner's signature by the pinned
//            whole public key, the number not below the settings' floor, the expiry, then every served file's BLAKE2b.
//            A file the host fails to serve - a 5xx, a network error or a body broken off, as GitHub Pages now and then
//            does - is asked again the same way, within 100 s a file and 8 minutes a release; a 404, a redirect, wrong
//            bytes or a bad signature is the alarm at once (the owner's choice, 2026-12-02, after staging's first runs)
//   certs    Certificate Transparency (crt.sh): a certificate for our names - the domain itself and every name under it -
//            logged lately (by when it was logged, not the day it claims to start) from an issuer not on the list. crt.sh
//            is slow and often turns GitHub's runners away, so each ask waits a minute and is tried three times, within
//            4 minutes for the check; if it still does not answer, or answers with no certificate at all, Cert Spotter
//            (SSLMate's public search, no account) is asked for the same domain, tried the same way within 3 minutes. It
//            gives no time of logging and lists only certificates still valid, so there every valid certificate from an
//            issuer off the list is an alarm (the owner's choice, 2026-12-02). Only when neither answers is it an alarm
//            that Certificate Transparency could not be read
//   dns      each record through two resolvers (Cloudflare's and Google's DNS-over-HTTPS), against what it should be and
//            against each other
//   domain   the registry's own record (RDAP, Verisign for .com): its locks, its nameservers, and an expiry not too near
// Prints one line a check, and a last dated line saying how the run ended - the run's proof (Build Standard section 12);
// any alarm, a source that cannot be reached, or settings without every check, ends with exit code 1, which GitHub's own
// failure email, or the computer's notice (run-alarms.ps1), brings to the owner. Every other ask waits at most 30 s, and
// each release has its 8 minutes, so a run ends, its dated line printed, well inside the job's 60 minutes (four releases
// at most: 32 minutes, with Certificate Transparency's 7, DNS and the domain). It keeps no state and holds no secret.
'use strict';
const fs = require('fs');
const path = require('path');

function loadCheck(siteDir) {
  const C = require(path.join(siteDir, 'check.js'));
  const wasm = new Uint8Array(fs.readFileSync(path.join(siteDir, 'checker.wasm')));
  return C.checker(wasm).then(K => ({C, K}));
}

const DAY = 86400000;
const norm = s => String(s).trim().toLowerCase().replace(/^"|"$/g, '').replace(/\.$/, '');
const TYPE = {A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, CAA: 257};

// Every ask has a time-out, so a run always ends - with its dated line - well inside the job's own limit (workflow.yml).
const ASK = 30000;
// A served file's bytes. A server error (5xx), a network failure or a body broken off is marked `retry`: a host's blip,
// worth asking again. Any other answer - a 404, a redirect, and later wrong bytes or a bad signature - is the alarm
// itself, never retried. (Node's fetch refuses a redirect as "fetch failed" with "unexpected redirect" as its cause.)
const REDIRECT = /redirect/i;
async function getBytes(fetch, url, ms) {
  let r;
  try {
    r = await fetch(url, {redirect: 'error', headers: {accept: '*/*'}, signal: AbortSignal.timeout(ms || ASK)});
  } catch (e) {
    const moved = REDIRECT.test(String(e && e.cause && e.cause.message || ''));
    throw Object.assign(new Error(url + (moved ? ' redirected elsewhere' : ': ' + why(e))), {retry: !moved});
  }
  if (!r.ok) throw Object.assign(new Error(url + ' answered ' + r.status), {retry: r.status >= 500});
  try {
    return new Uint8Array(await r.arrayBuffer());
  } catch (e) {
    throw Object.assign(new Error(url + ' broke off: ' + why(e)), {retry: true});
  }
}
async function getJSON(fetch, url, accept, ms) {
  const opt = {redirect: 'follow', headers: {accept: accept || 'application/json'}, signal: AbortSignal.timeout(ms || ASK)};
  const r = await fetch(url, opt);
  if (!r.ok) throw new Error(url + ' answered ' + r.status);
  return r.json();
}

// Why an ask failed: Node's fetch says only "fetch failed" and keeps the reason (a time-out, a refused connection) in
// its cause.
function why(e) {
  const c = e && e.cause;
  return (e && e.message || String(e)) + (c && (c.code || c.message) ? ' (' + (c.code || c.message) + ')' : '');
}

// A slow source asked again: each try waits up to a minute, with a pause before the second and the third, and never
// past the deadline its source has for the whole check (4 minutes for crt.sh, 3 for Cert Spotter, 100 s for each served
// file within 8 minutes a code target). With `worth`, only an error it says is worth it is tried again; any other is
// thrown at once.
const PAUSES = [0, 10000, 30000];
const PATIENCE = 60000;
const CRT_SH_TIME = 240000, CERT_SPOTTER_TIME = 180000, FILE_TIME = 100000, TARGET_TIME = 480000;
const clock = o => o.now || Date.now;
async function patiently(o, until, ask, worth) {
  const sleep = o.sleep || (ms => new Promise(r => setTimeout(r, ms)));
  const now = clock(o);
  let last = null;
  for (const pause of PAUSES) {
    if (pause) {
      if (now() + pause >= until) break;
      await sleep(pause);
    }
    const left = until - now();
    if (left <= 0) break;
    try { return await ask(Math.min(PATIENCE, left)); } catch (e) {
      if (worth && !worth(e)) throw e;
      last = e;
    }
  }
  throw last || new Error('no time left');
}

// Each served release: every file fetched with the host's blips tried again (getBytes) - each file its own 100 s for
// that, and the whole target 8 minutes, so a release of a few hundred files fits and a run still ends in time.
async function code(S, o) {
  const {today, CK} = o;
  const now = clock(o);
  const out = [];
  for (const t of S.code || []) {
    const end = now() + TARGET_TIME;
    const get = url => {
      if (now() >= end) throw new Error(url + ': the ' + TARGET_TIME / 60000 + ' minutes for this release ran out before it');
      return patiently(o, Math.min(now() + FILE_TIME, end), ms => getBytes(o.fetch, url, Math.min(ms, ASK)), e => e.retry === true);
    };
    try {
      const body = await get(t.manifest + '/release.json');
      const sigText = new TextDecoder().decode(await get(t.manifest + '/release.json.minisig'));
      const man = CK.C.manifest(CK.K, {body, sigText, keyText: S.public_key, keyId: S.key_id, target: t.target,
        seen: {highest: t.min_release || 1, digest: null}, today});
      // Plan code (2.18) is served by the accounts API to a signed-in account alone, never by the code origin: not asked.
      const gated = new Set(man.gated || []);
      const served = Object.entries(man.files).filter(([rel]) => !gated.has(rel));
      for (const [rel, f] of served) {
        const b = await get(t.files.replace('{n}', String(man.release)) + rel);
        CK.C.file(CK.K, rel, f, b);
      }
      out.push({ok: true, kind: 'code', what: t.name + ': release ' + man.release + ', ' + served.length + ' files as signed'
        + (gated.size ? ' (and ' + gated.size + ' of plan code, served by the API alone)' : '') + ', until ' + man.expires});
    } catch (e) {
      out.push({ok: false, kind: 'code', what: t.name + ': ' + (e && e.message || e)});
    }
  }
  return out;
}

const onList = (c, issuer) => (c.issuers || []).some(i => issuer.includes(i));
const once = (r, i, a) => a.findIndex(x => x.id === r.id) === i;

// A source that answers with no certificate at all has checked nothing: our names always have some, so that is no answer.
async function crtSh(o, c) {
  const until = clock(o)() + CRT_SH_TIME, rows = [];
  for (const q of c.queries) {
    const got = await patiently(o, until, ms => getJSON(o.fetch, 'https://crt.sh/?q=' + encodeURIComponent(q) + '&output=json', null, ms));
    if (!Array.isArray(got)) throw new Error('it answered something other than a list');
    rows.push(...got);
  }
  if (!rows.length) throw new Error('it answered no certificate at all');
  if (rows.some(r => !r || typeof r !== 'object')) throw new Error('it answered a list with something other than certificates in it');
  return rows;
}

// Cert Spotter, for each domain the crt.sh questions name ("%.example.com" is the domain's names under it): every
// certificate still valid for it and every name under it, a page at a time.
const CERT_SPOTTER = 'https://api.certspotter.com/v1/issuances';
const PAGES = 20;
async function certSpotter(o, c) {
  const until = clock(o)() + CERT_SPOTTER_TIME, rows = [];
  for (const d of [...new Set(c.queries.map(q => norm(q).replace(/^%\./, '')))]) {
    let after = null;
    for (let page = 0; ; page++) {
      if (page === PAGES) throw new Error('more than ' + PAGES + ' pages for ' + d);
      const url = CERT_SPOTTER + '?domain=' + encodeURIComponent(d) + '&include_subdomains=true&expand=dns_names&expand=issuer'
        + (after ? '&after=' + encodeURIComponent(after) : '');
      const got = await patiently(o, until, ms => getJSON(o.fetch, url, null, ms));
      if (!Array.isArray(got) || got.some(r => !r || typeof r !== 'object')) throw new Error('it answered something other than a list of certificates');
      if (!got.length) break;
      rows.push(...got);
      after = got[got.length - 1].id;
    }
  }
  if (!rows.length) throw new Error('it lists no valid certificate for our names');
  return rows.filter(once);
}

async function certs(S, o) {
  try {
    return await certsOf(S, o);
  } catch (e) {
    return [{ok: false, kind: 'certs', what: 'Certificate Transparency could not be read: ' + why(e)}];
  }
}

async function certsOf(S, o) {
  const c = S.certs;
  if (!c) return [];
  const days = c.window_days || 2;
  let rows = null, crtWhy = null;
  try { rows = await crtSh(o, c); } catch (e) { crtWhy = why(e); }
  if (rows) {
    const since = new Date(o.today.getTime() - days * DAY);
    const logged = r => new Date(String(r.entry_timestamp || r.not_before).slice(0, 10) + 'T00:00:00Z');
    const odd = rows.filter(r => logged(r) >= since && !onList(c, String(r.issuer_name || ''))).filter(once);
    if (odd.length) return odd.map(r => ({ok: false, kind: 'certs', what: 'a certificate for ' + String(r.name_value).replace(/\s+/g, ' ') + ' from ' + r.issuer_name + ' (crt.sh ' + r.id + ')'}));
    return [{ok: true, kind: 'certs', what: 'no certificate from an issuer off the list in ' + days + ' days'}];
  }
  let valid;
  try { valid = await certSpotter(o, c); } catch (e) {
    return [{ok: false, kind: 'certs', what: 'Certificate Transparency could not be read: crt.sh: ' + crtWhy + '; Cert Spotter: ' + why(e)}];
  }
  const issuer = r => [r.issuer && r.issuer.friendly_name, r.issuer && r.issuer.name].filter(Boolean).join(', ');
  const odd = valid.filter(r => !onList(c, issuer(r)));
  if (odd.length) return odd.map(r => ({ok: false, kind: 'certs', what: 'a certificate for ' + (r.dns_names || []).join(' ') + ' from ' + (issuer(r) || 'an issuer not named')
    + ' (Cert Spotter ' + r.id + ', valid until ' + String(r.not_after).slice(0, 10) + '; crt.sh did not answer: ' + crtWhy + ')'}));
  return [{ok: true, kind: 'certs', what: 'no valid certificate from an issuer off the list, of ' + valid.length + ' (Cert Spotter; crt.sh did not answer: ' + crtWhy + ')'}];
}

const RESOLVERS = [['Cloudflare', 'https://cloudflare-dns.com/dns-query'], ['Google', 'https://dns.google/resolve']];
async function dns(S, {fetch}) {
  const out = [];
  for (const rec of S.dns || []) {
    try {
      const seen = [];
      for (const [who, base] of RESOLVERS) {
        const j = await getJSON(fetch, base + '?name=' + encodeURIComponent(rec.name) + '&type=' + rec.type, 'application/dns-json');
        if (j.Status !== 0) throw new Error(who + ' answered status ' + j.Status + ' for ' + rec.name);
        seen.push([who, (j.Answer || []).filter(a => a.type === TYPE[rec.type]).map(a => norm(a.data)).sort()]);
      }
      const want = (rec.expect || []).map(norm).sort();
      const bad = seen.filter(([, got]) => got.join('|') !== want.join('|'));
      out.push(bad.length
        ? {ok: false, kind: 'dns', what: rec.name + ' ' + rec.type + ': ' + bad.map(([w, g]) => w + ' says ' + (g.join(', ') || 'nothing')).join('; ') + ' - it should be ' + (want.join(', ') || 'nothing')}
        : {ok: true, kind: 'dns', what: rec.name + ' ' + rec.type + ' as it should be, by both'});
    } catch (e) {
      out.push({ok: false, kind: 'dns', what: rec.name + ' ' + rec.type + ' could not be read: ' + (e && e.message || e)});
    }
  }
  return out;
}

async function domain(S, {fetch, today}) {
  const d = S.domain;
  if (!d) return [];
  try {
    const j = await getJSON(fetch, 'https://rdap.verisign.com/com/v1/domain/' + encodeURIComponent(d.name), 'application/rdap+json');
    const out = [], status = (j.status || []).map(norm);
    const missing = (d.status || []).map(norm).filter(s => !status.includes(s));
    if (missing.length) out.push({ok: false, kind: 'domain', what: d.name + ' lacks ' + missing.join(', ')});
    const exp = (j.events || []).find(e => e.eventAction === 'expiration');
    const days = exp ? Math.floor((new Date(exp.eventDate) - today) / DAY) : null;
    if (days == null || days < (d.min_days || 60)) out.push({ok: false, kind: 'domain', what: d.name + (days == null ? ' shows no expiry' : ' expires in ' + days + ' days')});
    const ns = (j.nameservers || []).map(n => norm(n.ldhName)).sort(), want = (d.nameservers || []).map(norm).sort();
    if (ns.join('|') !== want.join('|')) out.push({ok: false, kind: 'domain', what: d.name + "'s nameservers are " + (ns.join(', ') || 'none') + ', not ' + want.join(', ')});
    return out.length ? out : [{ok: true, kind: 'domain', what: d.name + ': locked, its nameservers, ' + days + ' days to its expiry'}];
  } catch (e) {
    return [{ok: false, kind: 'domain', what: 'the registry could not be read: ' + (e && e.message || e)}];
  }
}

// Settings without every check, or a check it cannot do, are an alarm themselves: a quiet run must mean all was checked.
function incomplete(S) {
  const bad = [];
  if (!S || typeof S !== 'object') return ['the settings are not an object'];
  if (!S.public_key || !S.key_id) bad.push('the public key or its key id is not set');
  if (!Array.isArray(S.code) || !S.code.length || S.code.some(t => !t.name || !t.manifest || !t.files || !t.target)) bad.push('no code check, or one without its name, addresses or target');
  if (!S.certs || !Array.isArray(S.certs.queries) || !S.certs.queries.length || !Array.isArray(S.certs.issuers)) bad.push('no certificate check');
  if (!Array.isArray(S.dns) || !S.dns.length || S.dns.some(r => !r.name || !TYPE[r.type] || !Array.isArray(r.expect))) bad.push('no DNS check, or one of a type it cannot read');
  if (!S.domain || !S.domain.name || !Array.isArray(S.domain.nameservers) || !S.domain.nameservers.length) bad.push('no domain check, or no nameservers to hold it to');
  return bad;
}

// Every check, its lines; `fetch` and `today` given in the tests.
async function run(S, opts) {
  const o = Object.assign({fetch: globalThis.fetch, today: new Date(new Date().toISOString().slice(0, 10) + 'T00:00:00Z')}, opts || {});
  o.CK = o.CK || await loadCheck(o.site || path.join(__dirname, '..', 'site'));
  const bad = incomplete(S);
  if (bad.length) return bad.map(what => ({ok: false, kind: 'settings', what}));
  const lines = [];
  for (const f of [code, certs, dns, domain]) lines.push(...await f(S, o));
  return lines;
}

module.exports = {run, code, certs, dns, domain, loadCheck, incomplete};

if (require.main === module) {
  const file = process.argv[2];
  if (!file) { console.error('usage: node alarms.js <settings.json>'); process.exit(2); }
  const S = JSON.parse(fs.readFileSync(file, 'utf8'));
  const stamp = () => new Date().toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
  run(S).then(lines => {
    for (const l of lines) console.log((l.ok ? 'ok     ' : 'ALARM  ') + l.kind + ': ' + l.what);
    const bad = lines.filter(l => !l.ok).length;
    console.log('ran    ' + stamp() + ': ' + (bad ? bad + ' alarm' + (bad === 1 ? '' : 's') : 'all ' + lines.length + ' checks quiet'));
    process.exit(bad ? 1 : 0);
  }, e => { console.log('ALARM  alarms: could not run: ' + (e && e.message || e)); console.log('ran    ' + stamp() + ': could not run'); process.exit(1); });
}
