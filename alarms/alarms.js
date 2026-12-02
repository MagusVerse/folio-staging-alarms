// The alarms outside Workspace (FOLIO-17 section C, piece B, 2026-12-02; design/plans/hosting-google.md section 1). Run in
// the public alarm repo's GitHub Actions and by Task Scheduler on the owner's computer:
//
//   node alarms/alarms.js alarms/settings.json
//
// Four checks, each asking free public sources about our own public names alone - never anyone's data (the owner's
// choice, 2026-12-02; arch/data-map.md):
//   code     each served release - the app's on its code origin, the starter's on its own domain - checked as a device
//            checks it (site/check.js and site/checker.wasm, the starter's own): the owner's signature by the pinned
//            whole public key, the number not below the settings' floor, the expiry, then every served file's BLAKE2b
//   certs    Certificate Transparency (crt.sh): a certificate for our names - the domain itself and every name under it -
//            logged lately (by when it was logged, not the day it claims to start) from an issuer not on the list
//   dns      each record through two resolvers (Cloudflare's and Google's DNS-over-HTTPS), against what it should be and
//            against each other
//   domain   the registry's own record (RDAP, Verisign for .com): its locks, its nameservers, and an expiry not too near
// Prints one line a check, and a last dated line saying how the run ended - the run's proof (Build Standard section 12);
// any alarm, a source that cannot be reached, or settings without every check, ends with exit code 1, which GitHub's own
// failure email, or the computer's notice (run-alarms.ps1), brings to the owner. It keeps no state and holds no secret.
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

async function getBytes(fetch, url) {
  const r = await fetch(url, {redirect: 'error', headers: {accept: '*/*'}});
  if (!r.ok) throw new Error(url + ' answered ' + r.status);
  return new Uint8Array(await r.arrayBuffer());
}
async function getJSON(fetch, url, accept) {
  const r = await fetch(url, {redirect: 'follow', headers: {accept: accept || 'application/json'}});
  if (!r.ok) throw new Error(url + ' answered ' + r.status);
  return r.json();
}

async function code(S, {fetch, today, CK}) {
  const out = [];
  for (const t of S.code || []) {
    try {
      const body = await getBytes(fetch, t.manifest + '/release.json');
      const sigText = new TextDecoder().decode(await getBytes(fetch, t.manifest + '/release.json.minisig'));
      const man = CK.C.manifest(CK.K, {body, sigText, keyText: S.public_key, keyId: S.key_id, target: t.target,
        seen: {highest: t.min_release || 1, digest: null}, today});
      for (const [rel, f] of Object.entries(man.files)) {
        const b = await getBytes(fetch, t.files.replace('{n}', String(man.release)) + rel);
        CK.C.file(CK.K, rel, f, b);
      }
      out.push({ok: true, kind: 'code', what: t.name + ': release ' + man.release + ', ' + Object.keys(man.files).length + ' files as signed, until ' + man.expires});
    } catch (e) {
      out.push({ok: false, kind: 'code', what: t.name + ': ' + (e && e.message || e)});
    }
  }
  return out;
}

async function certs(S, {fetch, today}) {
  const c = S.certs;
  if (!c) return [];
  try {
    const rows = [];
    for (const q of c.queries) rows.push(...await getJSON(fetch, 'https://crt.sh/?q=' + encodeURIComponent(q) + '&output=json'));
    const since = new Date(today.getTime() - (c.window_days || 2) * DAY);
    const logged = r => new Date(String(r.entry_timestamp || r.not_before).slice(0, 10) + 'T00:00:00Z');
    const odd = rows.filter(r => logged(r) >= since && !(c.issuers || []).some(i => String(r.issuer_name || '').includes(i)))
      .filter((r, i, a) => a.findIndex(x => x.id === r.id) === i);
    if (odd.length) return odd.map(r => ({ok: false, kind: 'certs', what: 'a certificate for ' + String(r.name_value).replace(/\s+/g, ' ') + ' from ' + r.issuer_name + ' (crt.sh ' + r.id + ')'}));
    return [{ok: true, kind: 'certs', what: 'no certificate from an issuer off the list in ' + (c.window_days || 2) + ' days'}];
  } catch (e) {
    return [{ok: false, kind: 'certs', what: 'Certificate Transparency could not be read: ' + (e && e.message || e)}];
  }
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
