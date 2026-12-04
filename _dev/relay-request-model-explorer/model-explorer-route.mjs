/* =====================================================================================
* MISMO LINK MODEL EXPLORER SUBSCRIPTIONS (Jonna, 4 Dec 2026)
* Four public routes on project mismo-link, no sign-in, from resources.mismo.org only:
*   POST /mismo-link/model-explorer/apply    the application form, resources.mismo.org/mismo-link/model-explorer/
*   POST /mismo-link/model-explorer/portal   what a company's portal shows (resources.mismo.org/mismo-link/portal/)
*   POST /mismo-link/model-explorer/invoice  the company's invoice PDF, for Download Invoice
*   POST /mismo-link/model-explorer/sign     the company signs the subscription agreement in its portal
* Records live in data/model-explorer.json of the PRIVATE mismo-link-data repository ({"docs":{"apps/MLME-00001":{...}}}),
* where MISMO Link HQ (Model Explorer) reads and works them. Staff attach the Aptify invoice in MISMO Link HQ; its PDF is
* kept in data/mefile<number>.json. The portal key is 32 random characters made here when the application comes in. It is
* kept only in the private repository; the portal page holds it after the # in its address (never sent to a server log)
* and sends it in the body of a POST. A wrong or archived key gets NOT_FOUND, and 20 wrong keys in an hour from one
* address are refused for the rest of the hour.
* It sends NO email: MISMO Link's own job in mismo-link-data (.github/workflows/model-explorer.yml) sends the notices
* from link@mismo.org once a record changes (new application to the invoicing team, portal link to the company, paid and
* signed to the person who sets up access).
* Against misuse, as for the help form: an Origin from the project's own site; the hidden field and at least 3 seconds
* on the page for apply and sign; Turnstile on apply and sign once the project has "turnstile": true; at most 5
* applications an hour from one address and 60 in all, 60 portal reads an hour from one address, 10 signatures an hour
* from one address; 32 kB at most; every field checked; the typed signature must match the signer's name. The IP address
* is kept with the application and the signature (the e-sign record), never shown in the portal.
* ===================================================================================== */
const ME_PROJECT = 'mismo-link', ME_PATH = 'data/model-explorer.json';
const ME_ROUTES = ['/model-explorer/apply', '/model-explorer/portal', '/model-explorer/invoice', '/model-explorer/sign'];
const ME_TURNSTILE = ['/model-explorer/apply', '/model-explorer/sign']; /* add these to TURNSTILE_ROUTES */
const ME_AGREEMENT = 'MISMO Link Model Explorer Subscription Agreement';
const ME_ACK = 'I understand that by submitting this application I will be sent a portal with my annual fee invoice and user agreement.';
const ME_MAX_BYTES = 32_000, ME_MIN_MS = 3000, ME_MAX_USERS = 50;
const ME_LIMITS = { apply: [5, 60], read: [60, 3000], sign: [10, 200], wrong: [20, 1000] };
const ME_VERSION = /^(Draft|\d{1,3}(\.\d{1,3}){0,3})( \(updated \d{2}\/\d{2}\/\d{4}\))?$/;
const meSeen = {};
function meAllowed(kind, ip, now) {
  const [perIp, all] = ME_LIMITS[kind], hour = now - 3_600_000, s = meSeen[kind] || (meSeen[kind] = { ip: new Map(), all: [] });
  s.all = s.all.filter(t => t > hour);
  for (const [k, v] of s.ip) { const keep = v.filter(t => t > hour); if (keep.length) s.ip.set(k, keep); else s.ip.delete(k); }
  const mine = s.ip.get(ip) || [];
  if (mine.length >= perIp || s.all.length >= all) return false;
  mine.push(now); s.ip.set(ip, mine); s.all.push(now); return true;
}
function meWrongCount(ip, now) { const s = meSeen.wrong; if (!s) return 0; return (s.ip.get(ip) || []).filter(t => t > now - 3_600_000).length; }
function meKey() {
  const b = new Uint8Array(24); globalThis.crypto.getRandomValues(b);
  return Buffer.from(b).toString('base64url'); /* 32 characters: A-Z a-z 0-9 - _ */
}
const meKeyOk = k => /^[A-Za-z0-9_-]{32}$/.test(String(k || ''));
function meText(v, max, one) {
  let t = [...String(v ?? '')].filter(ch => { const c = ch.charCodeAt(0); return c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 127); }).join('').replace(/\r\n?/g, '\n');
  if (one) t = t.replace(/\s+/g, ' ');
  t = t.trim(); return t.length > max ? null : t;
}
const meEmail = e => /^[^\s@]{1,64}@[^\s@]+\.[A-Za-z]{2,}$/.test(e);
function meCleanApply(b) {
  const problems = [];
  const f = (key, max, need, say) => { const t = meText(b[key], max, true); if (t === null) { problems.push(say + ' is too long.'); return ''; } if (t.length < need) problems.push(say + ' is needed.'); return t; };
  const s = {
    company: f('company', 200, 2, 'Company name'), name: f('name', 120, 2, 'Your name'), email: f('email', 200, 0, 'Your email').toLowerCase(),
    member: f('member', 20, 1, 'Whether you are a MISMO member'), previous: f('previous', 20, 1, 'Whether you used MISMO Link Model Explorer before'),
    pageUrl: f('pageUrl', 300, 0, 'The page'), userAgent: f('userAgent', 400, 0, 'The browser')
  };
  if (!meEmail(s.email)) problems.push('A work email address is needed.');
  if (s.member && ['Yes', 'No', 'Not sure'].indexOf(s.member) < 0) problems.push('Please say whether you are a MISMO member.');
  if (s.previous && ['Yes', 'No'].indexOf(s.previous) < 0) problems.push('Please say whether you used MISMO Link Model Explorer before.');
  const list = Array.isArray(b.users) ? b.users : [];
  if (!list.length) problems.push('Please list who from your organization needs access.');
  if (list.length > ME_MAX_USERS) problems.push('Please list at most ' + ME_MAX_USERS + ' people; email link@mismo.org for more.');
  s.users = list.slice(0, ME_MAX_USERS).map((u, i) => {
    const name = meText(u && u.name, 120, true), email = String(meText(u && u.email, 200, true) || '').toLowerCase();
    if (!name || name.length < 2) problems.push('Person ' + (i + 1) + ' needs a name.');
    if (!meEmail(email)) problems.push('Person ' + (i + 1) + ' needs a work email.');
    return { name: name || '', email };
  });
  if (b.ack !== true) problems.push('Please confirm that you understand you will be sent a portal with your invoice and agreement.');
  return { s, problems };
}
function meCheckBody(event, proj, headers) {
  if (headers['origin'] !== proj.origin) return { error: respond(403, { error: 'ORIGIN', message: 'This page only works from MISMO’s own site.' }) };
  if (String(event.body || '').length > ME_MAX_BYTES) return { error: respond(413, { error: 'TOO_LARGE', message: 'That is more than the form sends.' }) };
  const parsed = parseBody(event); if (parsed.error) return { error: parsed.error };
  return { b: parsed.body || {} };
}
function meFind(d, key) {
  const docs = (d && d.docs) || {};
  for (const k of Object.keys(docs)) { const a = docs[k]; if (k.startsWith('apps/') && a && a.key === key && !a.archived) return a; }
  return null;
}
/* the portal sees only this: no IP, no key, no staff notes, no other company */
function meView(a) {
  const inv = a.invoice && a.invoice.file ? a.invoice : null;
  return {
    reference: a.id, company: a.company, name: a.name, email: a.email,
    users: (a.users || []).map(u => ({ name: u.name, email: u.email })),
    invoice: inv ? { number: inv.number || inv.orderId || '', orderId: inv.orderId || '', amount: inv.amount, term: inv.term || null, issuedOn: inv.issuedOn || '', fileName: inv.fileName || 'Invoice.pdf' } : null,
    agreement: { title: ME_AGREEMENT, signed: a.signed ? { name: a.signed.name, title: a.signed.title, at: a.signed.at, version: a.signed.version } : null },
    paid: a.paid ? { on: a.paid.on || '' } : null,
    active: !!a.setup
  };
}

async function meApply(event, proj, headers) {
  const c = meCheckBody(event, proj, headers); if (c.error) return c.error;
  const b = c.b, now = Date.now(), started = Number(b.startedAt);
  if (String(b.website || '').trim() || !Number.isFinite(started) || now - started < ME_MIN_MS) return respond(200, { ok: true, reference: null }); /* a robot: as if accepted, kept nowhere */
  const ip = callerIp(event);
  const { s, problems } = meCleanApply(b);
  if (problems.length) return respond(400, { error: 'INVALID', problems });
  if (!meAllowed('apply', ip, now)) return respond(429, { error: 'TOO_MANY', message: 'A few applications have just come from here. Please try again in an hour, or email link@mismo.org.' });
  const at = new Date(now).toISOString(); let ref = null;
  const w = await updateRepoJson(proj.repo, proj.branch || 'main', ME_PATH, d => {
    d.docs = d.docs && typeof d.docs === 'object' ? d.docs : {};
    const n = Object.keys(d.docs).map(k => Number((k.match(/^apps\/MLME-(\d+)$/) || [])[1]) || 0).reduce((a, x) => Math.max(a, x), 0) + 1;
    ref = 'MLME-' + String(n).padStart(5, '0');
    d.docs['apps/' + ref] = { id: ref, at, source: 'Application form', ip, key: meKey(),
      company: s.company, name: s.name, email: s.email, member: s.member, previous: s.previous, users: s.users,
      ack: { at, text: ME_ACK }, pageUrl: s.pageUrl, userAgent: s.userAgent, log: [] };
    return d;
  }, 'Model Explorer application');
  if (w.error) return respond(502, { error: 'NOT_SAVED', message: 'Your application couldn’t be saved just now. Please try again in a minute, or email link@mismo.org.' });
  return respond(200, { ok: true, reference: ref });
}

async function meLookup(event, proj, headers, kind) {
  const c = meCheckBody(event, proj, headers); if (c.error) return c;
  const now = Date.now(), ip = callerIp(event), key = String(c.b.key || '');
  if (meWrongCount(ip, now) >= ME_LIMITS.wrong[0]) return { error: respond(429, { error: 'TOO_MANY', message: 'Too many tries from here. Please try again in an hour, or email link@mismo.org.' }) };
  if (!meAllowed(kind, ip, now)) return { error: respond(429, { error: 'TOO_MANY', message: 'Please try again in a few minutes.' }) };
  const wrong = () => { meAllowed('wrong', ip, now); return { error: respond(404, { error: 'NOT_FOUND', message: 'This portal link isn’t working. Please check it, or email link@mismo.org.' }) }; };
  if (!meKeyOk(key)) return wrong();
  const r = await readFile(proj.repo, proj.branch || 'main', ME_PATH);
  if (r.status !== 200 && r.status !== 404) return { error: respond(502, { error: 'NOT_READ', message: 'Your portal couldn’t be opened just now. Please try again in a minute.' }) };
  const a = meFind(r.data, key); if (!a) return wrong();
  return { a, b: c.b, ip, now, key };
}
async function mePortal(event, proj, headers) {
  const l = await meLookup(event, proj, headers, 'read'); if (l.error) return l.error;
  return respond(200, { ok: true, portal: meView(l.a) });
}
async function meInvoice(event, proj, headers) {
  const l = await meLookup(event, proj, headers, 'read'); if (l.error) return l.error;
  const inv = l.a.invoice; if (!inv || !inv.file) return respond(404, { error: 'NO_INVOICE', message: 'Your invoice isn’t ready yet.' });
  const r = await readFile(proj.repo, proj.branch || 'main', 'data/' + inv.file + '.json');
  const f = r.data && (r.data.data ? r.data : (r.data.docs && r.data.docs.file));
  if (!f || !/^data:application\/pdf;base64,/.test(String(f.data || ''))) return respond(404, { error: 'NO_INVOICE', message: 'Your invoice isn’t ready yet.' });
  return respond(200, { ok: true, name: inv.fileName || f.name || 'Invoice.pdf', type: 'application/pdf', data: f.data });
}
async function meSign(event, proj, headers) {
  const l = await meLookup(event, proj, headers, 'sign'); if (l.error) return l.error;
  const b = l.b, started = Number(b.startedAt);
  if (String(b.website || '').trim() || !Number.isFinite(started) || l.now - started < ME_MIN_MS) return respond(200, { ok: true, signedAt: null });
  const problems = [];
  const t = (k, max, need, say) => { const v = meText(b[k], max, true); if (v === null || v.length < need) { problems.push(say + ' is needed.'); return ''; } return v; };
  const s = { name: t('name', 120, 2, 'Your name'), title: t('title', 120, 2, 'Your title'), email: String(t('email', 200, 0, 'Your email')).toLowerCase(),
    signature: t('signature', 120, 2, 'Your typed signature'), version: t('version', 60, 1, 'The agreement version'), agreement: t('agreement', 200, 1, 'The agreement') };
  if (!meEmail(s.email)) problems.push('A work email address is needed.');
  const norm = x => String(x).toLowerCase().replace(/[^a-z]/g, '');
  if (s.signature && s.name && norm(s.signature) !== norm(s.name)) problems.push('Please type your name exactly as your signature.');
  if (s.agreement && s.agreement !== ME_AGREEMENT) problems.push('That agreement isn’t one this portal signs.');
  if (s.version && !ME_VERSION.test(s.version)) problems.push('That agreement version isn’t recognized.');
  if (b.accepted !== true) problems.push('Please tick the box to agree.');
  s.fingerprint = /^[a-f0-9]{64}$/.test(String(b.fingerprint || '')) ? String(b.fingerprint) : ''; /* SHA-256 of the agreement text they saw */
  if (problems.length) return respond(400, { error: 'INVALID', problems });
  if (l.a.signed) return respond(200, { ok: true, signedAt: l.a.signed.at, already: true });
  const at = new Date(l.now).toISOString(); let done = null;
  const w = await updateRepoJson(proj.repo, proj.branch || 'main', ME_PATH, d => {
    const a = meFind(d, l.key); if (!a) return d;
    if (!a.signed) {
      a.signed = Object.assign({ at, ip: l.ip, userAgent: meText(b.userAgent, 400, true) || '' }, s);
      a.log = (a.log || []).concat([{ kind: 'signed', at, by: s.name, text: 'Signed the ' + ME_AGREEMENT + ' (' + s.version + ') in the portal.' }]);
    }
    done = a.signed.at; return d;
  }, 'Model Explorer agreement signed');
  if (w.error || !done) return respond(502, { error: 'NOT_SAVED', message: 'Your signature couldn’t be saved just now. Please try again in a minute, or email link@mismo.org.' });
  return respond(200, { ok: true, signedAt: done });
}
