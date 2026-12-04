/* Checks for the Model Explorer routes. Run: node test-model-explorer.mjs
   Loads model-explorer-route.mjs on its own, with stand-ins for the relay's respond, parseBody, updateRepoJson,
   readFile and callerIp, so it runs without AWS or GitHub. Made-up records only. */
import fs from 'node:fs'; import vm from 'node:vm'; import path from 'node:path'; import { fileURLToPath } from 'node:url';
const here = path.dirname(fileURLToPath(import.meta.url));
const repo = {}; let ipNow = '1.1.1.1';
const ctx = {
  console, Date, Number, String, Math, Map, Object, Array, JSON, RegExp, Buffer, Uint8Array, globalThis: { crypto: globalThis.crypto },
  respond: (status, body) => ({ status, body }),
  parseBody: ev => { try { return { body: JSON.parse(ev.body || '{}') }; } catch { return { error: { status: 400, body: { error: 'BAD_JSON' } } }; } },
  updateRepoJson: async (r, branch, p, fn) => { repo[p] = fn(JSON.parse(JSON.stringify(repo[p] || {}))); return { ok: true }; },
  readFile: async (r, branch, p) => repo[p] ? { status: 200, data: JSON.parse(JSON.stringify(repo[p])), sha: 's' } : { status: 404, data: null, sha: null },
  callerIp: () => ipNow
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(here, 'model-explorer-route.mjs'), 'utf8') + '\nthis.r = {meApply, mePortal, meInvoice, meSign, ME_AGREEMENT, ME_TURNSTILE, ME_ROUTES};', ctx);
const R = ctx.r, proj = { key: 'mismo-link', repo: 'GitMISMO/mismo-link-data', origin: 'https://resources.mismo.org' }, H = { origin: 'https://resources.mismo.org' };
let n = 0, bad = 0; const ok = (c, what) => { n++; if (!c) { bad++; console.log('FAIL', what); } };
const ev = b => ({ body: JSON.stringify(b) });
const app = () => ({ startedAt: Date.now() - 10000, website: '', company: 'Alpha Lending', name: 'Pat Tester', email: 'Pat@Alpha.example', member: 'Yes', previous: 'Yes',
  users: [{ name: 'Pat Tester', email: 'pat@alpha.example' }, { name: 'Lee Tester', email: 'lee@alpha.example' }], ack: true });

let r = await R.meApply(ev(app()), proj, { origin: 'https://evil.example' }); ok(r.status === 403, 'other origin refused');
r = await R.meApply(ev({ ...app(), website: 'x' }), proj, H); ok(r.status === 200 && r.body.reference === null && !repo['data/model-explorer.json'], 'robot kept nowhere');
r = await R.meApply(ev({ ...app(), ack: false }), proj, H); ok(r.status === 400, 'no acknowledgment refused');
r = await R.meApply(ev({ ...app(), users: [] }), proj, H); ok(r.status === 400, 'no people refused');
r = await R.meApply(ev({ ...app(), users: [{ name: 'X', email: 'bad' }] }), proj, H); ok(r.status === 400 && r.body.problems.length >= 2, 'bad person refused');
r = await R.meApply(ev({ ...app(), member: 'Maybe' }), proj, H); ok(r.status === 400, 'odd member answer refused');
r = await R.meApply(ev(app()), proj, H); ok(r.status === 200 && r.body.reference === 'MLME-00001', 'first application numbered');
const a1 = repo['data/model-explorer.json'].docs['apps/MLME-00001'];
ok(a1 && /^[A-Za-z0-9_-]{32}$/.test(a1.key) && a1.email === 'pat@alpha.example' && a1.users.length === 2 && a1.ack.text, 'saved with a key, email lower-cased');
ipNow = '2.2.2.2'; r = await R.meApply(ev(app()), proj, H); ok(r.body.reference === 'MLME-00002' && repo['data/model-explorer.json'].docs['apps/MLME-00002'].key !== a1.key, 'second gets its own key');
/* portal */
r = await R.mePortal(ev({ key: 'x'.repeat(32) }), proj, H); ok(r.status === 404, 'unknown key not found');
r = await R.mePortal(ev({ key: a1.key }), proj, H); const v = r.body.portal;
ok(r.status === 200 && v.company === 'Alpha Lending' && v.invoice === null && !('key' in v) && !JSON.stringify(v).includes('2.2.2.2') && !JSON.stringify(v).includes(a1.ip), 'portal view has no key or IP');
r = await R.meInvoice(ev({ key: a1.key }), proj, H); ok(r.status === 404, 'no invoice yet');
/* staff attach an invoice (MISMO Link HQ does this) */
repo['data/model-explorer.json'].docs['apps/MLME-00001'].invoice = { orderId: '123456', amount: 4800, term: { start: '2027-01-01', end: '2027-12-31' }, file: 'mefile00001', fileName: 'Invoice 123456.pdf', issuedOn: '2026-12-05' };
repo['data/mefile00001.json'] = { name: 'Invoice 123456.pdf', type: 'application/pdf', data: 'data:application/pdf;base64,JVBERi0=' };
r = await R.mePortal(ev({ key: a1.key }), proj, H); ok(r.body.portal.invoice && r.body.portal.invoice.amount === 4800 && r.body.portal.invoice.orderId === '123456', 'portal shows the invoice');
r = await R.meInvoice(ev({ key: a1.key }), proj, H); ok(r.status === 200 && r.body.data.startsWith('data:application/pdf') && r.body.name === 'Invoice 123456.pdf', 'invoice downloads');
/* signing */
const sig = () => ({ key: a1.key, startedAt: Date.now() - 10000, website: '', name: 'Pat Tester', title: 'CTO', email: 'pat@alpha.example', signature: 'pat tester', version: 'Draft', agreement: R.ME_AGREEMENT, accepted: true, fingerprint: 'a'.repeat(64) });
r = await R.meSign(ev({ ...sig(), signature: 'Someone Else' }), proj, H); ok(r.status === 400, 'signature must match the name');
r = await R.meSign(ev({ ...sig(), agreement: 'Other' }), proj, H); ok(r.status === 400, 'unknown agreement refused');
r = await R.meSign(ev({ ...sig(), accepted: false }), proj, H); ok(r.status === 400, 'must tick agree');
r = await R.meSign(ev(sig()), proj, H); ok(r.status === 200 && r.body.signedAt, 'signs');
const s1 = repo['data/model-explorer.json'].docs['apps/MLME-00001'].signed;
ok(s1 && s1.ip === '2.2.2.2' && s1.title === 'CTO' && s1.fingerprint === 'a'.repeat(64) && repo['data/model-explorer.json'].docs['apps/MLME-00001'].log.length === 1, 'signature kept with IP and logged');
r = await R.meSign(ev({ ...sig(), name: 'Other Person', signature: 'Other Person' }), proj, H); ok(r.body.already && repo['data/model-explorer.json'].docs['apps/MLME-00001'].signed.name === 'Pat Tester', 'a second signature does not replace the first');
r = await R.mePortal(ev({ key: a1.key }), proj, H); ok(r.body.portal.agreement.signed && r.body.portal.agreement.signed.name === 'Pat Tester', 'portal shows signed');
/* archived records close the portal */
repo['data/model-explorer.json'].docs['apps/MLME-00002'].archived = { at: 'x' };
r = await R.mePortal(ev({ key: repo['data/model-explorer.json'].docs['apps/MLME-00002'].key }), proj, H); ok(r.status === 404, 'archived portal closed');
/* wrong keys are limited */
ipNow = '9.9.9.9'; for (let i = 0; i < 20; i++) await R.mePortal(ev({ key: 'y'.repeat(32) }), proj, H);
r = await R.mePortal(ev({ key: a1.key }), proj, H); ok(r.status === 429, 'twenty wrong keys stop that address');
r = await R.meApply({ body: 'x'.repeat(40000) }, proj, H); ok(r.status === 413, 'oversized refused');
ok(R.ME_TURNSTILE.length === 2 && R.ME_ROUTES.length === 4, 'route lists');
console.log((n - bad) + ' of ' + n + ' checks passed'); process.exit(bad ? 1 : 0);
