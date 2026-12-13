// MISMO Link HQ checks. Run with:  npm test   (or: node tests/run.js "back")
// Every check opens the page against a pretend relay with made-up data, so nothing real is
// read or changed. The run fails (exit code 1) if any check fails.
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { chromium } = require('playwright');
const { open, ROOT } = require('./harness');

const results = [];
const only = process.argv.slice(2);
async function check(name, fn) {
  if (only.length && !only.some(o => name.toLowerCase().includes(o.toLowerCase()))) return;
  try { await fn(); results.push({ name, ok: true }); console.log('  PASS  ' + name); }
  catch (e) { results.push({ name, ok: false }); console.log('  FAIL  ' + name + '\n        ' + String(e.message).split('\n').join('\n        ')); }
}
function expect(cond, msg) { if (!cond) throw new Error(msg); }
const noErrors = errs => expect(!errs.length, 'Page errors:\n' + errs.join('\n'));
const htmlFiles = () => ['index.html'].concat(fs.readdirSync(ROOT, { withFileTypes: true })
  .filter(d => d.isDirectory() && fs.existsSync(path.join(ROOT, d.name, 'index.html')))
  .map(d => d.name + '/index.html'));

(async () => {
  const browser = await chromium.launch();
  const opts = o => Object.assign({ browser }, o || {});

  /* 1. Every script on every page reads as valid JavaScript */
  await check('Every page script parses', async () => {
    const bad = [];
    for (const f of htmlFiles()) {
      const html = fs.readFileSync(path.join(ROOT, f), 'utf8');
      const re = /<script(?![^>]*\bsrc=)([^>]*)>([\s\S]*?)<\/script>/g; let m, i = 0;
      while ((m = re.exec(html))) {
        i++; if (/type=["'](?!text\/javascript|module)/.test(m[1])) continue;
        try { new vm.Script(m[2], { filename: f + ' script ' + i }); } catch (e) { bad.push(f + ' script ' + i + ': ' + e.message); }
      }
    }
    expect(!bad.length, bad.join('\n'));
  });

  /* 2. back.js is loaded from the shared copy, never copied in, and nothing else changes the history */
  await check('Back helper: loaded from /assets/back.js, never copied in', async () => {
    const bad = [];
    for (const f of htmlFiles()) {
      const html = fs.readFileSync(path.join(ROOT, f), 'utf8');
      if (/MismoBack\s*=\s*\{/.test(html)) bad.push(f + ' has its own copy of back.js');
      if (/history\.pushState/.test(html)) bad.push(f + ' calls history.pushState');
      if (/nav[^>]*>[\s\S]*data-hq=/.test(html)) {
        const s = html.indexOf('/assets/session.js"></script>'), b = html.indexOf('<script src="/assets/back.js"></script>');
        if (b < 0 || b < s || b > html.indexOf('</head>')) bad.push(f + ' has a left menu but no back.js line in <head> after session.js');
      }
    }
    expect(!bad.length, bad.join('\n'));
  });

  /* 3. The page opens on Overview with no errors */
  await check('Opens on Overview with no page errors', async () => {
    const s = await open(opts());
    const tab = await s.page.evaluate(() => (document.querySelector('.hq nav button[data-hq][aria-current]') || {}).dataset?.hq);
    expect(tab === 'overview', 'opened on ' + tab);
    noErrors(s.errs); expect(!s.puts.length, 'opening the page saved: ' + s.puts.join(', ')); await s.close();
  });

  /* 4. The browser's Back button: it closes what is open, then goes to the last page you were on (CN-033, Nov 25) */
  await check('Back button: closes the panel, then returns to the last page', async () => {
    const s = await open(opts());
    const state = () => s.page.evaluate(() => ({
      tab: (document.querySelector('.hq nav button[data-hq][aria-current]') || {}).dataset?.hq || '',
      pane: document.getElementById('rpane').classList.contains('open'), helper: !!window.MismoBack }));
    expect((await state()).helper, 'the shared Back helper (/assets/back.js) did not load');
    const go = async tab => { await s.page.click('.hq nav button[data-hq="' + tab + '"]'); await s.page.waitForTimeout(800); };
    const back = async () => { await s.page.evaluate(() => history.back()); await s.page.waitForTimeout(900); };
    const start = (await state()).tab;
    await go('agreement'); await go('access'); await go('help');
    let st = await state(); expect(st.tab === 'help', 'Help did not open: ' + JSON.stringify(st));
    await back(); st = await state(); expect(st.tab === 'access', 'Back from Help should land on Testers and Access: ' + JSON.stringify(st));
    await back(); st = await state(); expect(st.tab === 'agreement', 'Back again should land on Beta Agreement: ' + JSON.stringify(st));
    await s.page.evaluate(() => history.forward()); await s.page.waitForTimeout(900);
    st = await state(); expect(st.tab === 'access', 'Forward should go again to Testers and Access: ' + JSON.stringify(st));
    await back(); await back(); st = await state(); expect(st.tab === start, 'Back to where the page opened (' + start + '): ' + JSON.stringify(st));
    /* a record's panel: Back closes it first and stays on the page */
    await go('feedback');
    const row = await s.page.$('#app-feedback [data-fbo]');
    expect(row, 'Feedback has no rows to open');
    await row.click(); await s.page.waitForTimeout(800);
    expect((await state()).pane, 'a feedback record did not open in the right-hand panel');
    await back(); st = await state();
    expect(!st.pane && st.tab === 'feedback', 'Back should close the panel and stay on Feedback: ' + JSON.stringify(st));
    await back(); st = await state(); expect(st.tab === start, 'Back after the panel should go to the page before Feedback: ' + JSON.stringify(st));
    /* closing the panel with its X doesn't leave a step behind */
    await go('feedback'); await (await s.page.$('#app-feedback [data-fbo]')).click(); await s.page.waitForTimeout(800);
    expect((await state()).pane, 'the feedback record did not open again');
    await s.page.click('#rp-x'); await s.page.waitForTimeout(800);
    expect(!(await state()).pane, 'the Close button did not close the panel');
    await back(); st = await state(); expect(st.tab === start, 'after closing the panel with Close, Back should go straight to the page before: ' + JSON.stringify(st));
    noErrors(s.errs); expect(!s.puts.length, 'the Back check saved: ' + s.puts.join(', ')); await s.close();
  });

  /* 5. December (CN-052, Nov 26): the shared hat sits on the O of the masthead logo and nothing else moves.
        The public pages (help, sign, user, email) never load session.js or holiday.js, so never get it. */
  await check('December hat: on the masthead logo, nothing moves, never on public pages', async () => {
    const bad = [];
    for (const f of htmlFiles().filter(f => f !== 'index.html')) {
      const html = fs.readFileSync(path.join(ROOT, f), 'utf8');
      if (/\/assets\/(session|holiday)\.js/.test(html)) bad.push(f + ' is a public page but loads session.js or holiday.js');
    }
    const hq = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
    if (/data-season|class="santa"/.test(hq)) bad.push('index.html still carries the retired December hat (.santa / data-season)');
    expect(!bad.length, bad.join('\n'));
    const s = await open(opts({ query: '?holiday=preview' }));
    const box = () => s.page.evaluate(() => ['.hqtop', '.logoplate .wordmark', '.hqname', '#rail', '#rs-account'].map(q => {
      const r = document.querySelector(q).getBoundingClientRect(); return q + ' ' + [r.x, r.y, r.width, r.height].map(Math.round).join(','); }));
    const before = await box();
    /* the real session.js adds this for a signed-in MISMO or MBA address */
    await s.page.addScriptTag({ url: 'http://hq.test/assets/holiday.js' }); await s.page.waitForTimeout(1500);
    const st = await s.page.evaluate(() => {
      const h = document.querySelector('.mismo-hat'), logo = document.querySelector('header.hqtop .logoplate .wordmark');
      if (!h) return { on: !!(window.MismoHoliday || {}).on };
      const a = h.getBoundingClientRect(), b = logo.getBoundingClientRect();
      return { on: true, inHeader: !!h.closest('header.hqtop'), shown: getComputedStyle(h).display !== 'none' && a.width > 0,
        overLogo: a.left >= b.left && a.right <= b.right + a.width && a.bottom > b.top && a.top < b.bottom };
    });
    expect(st.on, 'holiday.js did not switch on with ?holiday=preview (could it be fetched?)');
    expect(st.inHeader && st.shown, 'no hat in the masthead: ' + JSON.stringify(st));
    expect(st.overLogo, 'the hat is not over the logo: ' + JSON.stringify(st));
    const after = await box();
    expect(JSON.stringify(after) === JSON.stringify(before), 'the page moved when the hat went on:\n' + before.join('\n') + '\n->\n' + after.join('\n'));
    noErrors(s.errs); expect(!s.puts.length, 'the hat check saved: ' + s.puts.join(', ')); await s.close();
  });

  /* 6. Masthead matches Certification Management's to the pixel (CN-053), and what sits under it lines up */
  await check('Masthead: Certification Management measurements, nothing overlaps or gaps', async () => {
    const want = {
      wide:  { w: 1440, h: 900, bar: 68, plate: [22, 13, 183, 42], logoH: 24, rule: [1, 42], name: '16px' },
      phone: { w: 390,  h: 844, bar: 62, plate: [16, 14.5, 144.5, 33], logoH: 19, rule: [1, 40], name: '13px' },
    };
    for (const [k, t] of Object.entries(want)) {
      const s = await open(opts({ w: t.w, h: t.h }));
      const m = await s.page.evaluate(() => {
        const r = q => { const e = document.querySelector(q); if (!e) return null; const b = e.getBoundingClientRect(); return [b.x, b.y, b.width, b.height].map(v => Math.round(v * 10) / 10); };
        const cs = q => getComputedStyle(document.querySelector(q));
        return { bar: r('header.hqtop'), plate: r('.logoplate'), logo: r('.logoplate .wordmark'), rule: r('.hqtop .mastrule'),
          rail: r('#rail'), pane: getComputedStyle(document.querySelector('#rpane') || document.body).top,
          plateRadius: cs('.logoplate').borderTopLeftRadius, plateShadow: cs('.logoplate').boxShadow,
          barBg: cs('header.hqtop').backgroundColor, barShadow: cs('header.hqtop').boxShadow,
          name: [cs('.hqname').fontSize, cs('.hqname').fontWeight, cs('.hqname').color],
          ruleBg: cs('.hqtop .mastrule').backgroundColor, hat: !!document.querySelector('.santa,#mismo-hat') || document.documentElement.hasAttribute('data-season') };
      });
      const tag = k + ': ' + JSON.stringify(m);
      expect(m.bar[1] === 0 && m.bar[3] === t.bar, 'bar should be ' + t.bar + 'px tall at the top. ' + tag);
      expect(m.barBg === 'rgb(13, 49, 76)' && /rgba\(80, 164, 219, 0\.28\) 0px 1px 0px/.test(m.barShadow), 'bar colour or foot line wrong. ' + tag);
      expect(m.plate[0] === t.plate[0] && m.plate[1] === t.plate[1] && Math.abs(m.plate[2] - t.plate[2]) <= 1 && m.plate[3] === t.plate[3], 'logo box not at ' + t.plate.join(',') + '. ' + tag);
      expect(m.plateRadius === '5px' && /rgba\(80, 164, 219, 0\.35\) 0px 1px 0px/.test(m.plateShadow), 'logo box corners or sky line wrong. ' + tag);
      expect(m.logo[3] === t.logoH, 'logo should be ' + t.logoH + 'px tall. ' + tag);
      expect(m.rule[2] === t.rule[0] && m.rule[3] === t.rule[1] && m.ruleBg === 'rgba(80, 164, 219, 0.4)', 'divider wrong. ' + tag);
      expect(m.rule[0] - (m.plate[0] + m.plate[2]) === (k === 'wide' ? 14 : 11), 'gap from logo box to divider wrong. ' + tag);
      expect(m.name[0] === t.name && m.name[1] === '500' && m.name[2] === 'rgb(148, 200, 233)', 'tool name style wrong. ' + tag);
      expect(m.rail && m.rail[1] === t.bar, 'left menu should start right under the bar (' + t.bar + 'px). ' + tag);
      expect(m.pane === t.bar + 'px', 'right-hand panel should start at ' + t.bar + 'px. ' + tag);
      expect(!m.hat, 'the retired December hat code is still on the page. ' + tag);
      noErrors(s.errs); await s.close();
    }
  });

  /* 7. GitHub's hourly limit (CN-117, Nov 29): a save that hits a 429 is kept and sent after the pause;
        the Help Desk re-reads every 2 minutes (3 idle), mail-in every 15, nothing while the tab is hidden */
  await check("GitHub's hourly limit: a forced 429 keeps the change and saves it after; read timings", async () => {
    const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
    expect(!/\bfetch\(RELAY/.test(html), 'a relay call skips MLRelay.send (fetch(RELAY ...)');
    let limit = 0;
    const s = await open(opts({ clock: true, relay: (m, name) => {
      if (m === 'PUT' && limit > 0) { limit--; return { status: 429, body: { error: 'RATE_LIMITED', message: 'API rate limit exceeded' } }; }
    } }));
    const go = async tab => { await s.page.click('.hq nav button[data-hq="' + tab + '"]'); await s.page.waitForTimeout(800); };
    /* the save: the Pilot Email's subject line */
    await go('email');
    limit = 1;
    await s.page.fill('#em-subj', 'Rate limit test subject');
    await s.page.click('#em-save'); await s.page.waitForTimeout(1200);
    const mid = await s.page.evaluate(() => ({ line: (document.getElementById('ml-ratewait') || {}).hidden === false ? document.getElementById('ml-ratewait').textContent : '',
      subj: document.getElementById('em-subj').value, waiting: MLRelay.waiting(), paused: MLRelay.paused() }));
    expect(mid.subj === 'Rate limit test subject', 'the change was taken back: ' + JSON.stringify(mid));
    expect(mid.paused && mid.waiting === 1, 'the relay did not pause with the save waiting: ' + JSON.stringify(mid));
    expect(/will save shortly/.test(mid.line), 'no quiet line saying it will save shortly: ' + JSON.stringify(mid));
    expect(!s.puts.includes('emails'), 'the save went through during the pause');
    /* nothing is read while paused */
    const g0 = s.gets.length;
    await s.page.clock.fastForward('04:00'); await s.page.waitForTimeout(800);
    expect(s.gets.length === g0, 'read during the pause: ' + s.gets.slice(g0).join(', '));
    await s.page.clock.fastForward('01:30'); await s.page.waitForTimeout(1500);
    const after = await s.page.evaluate(() => ({ line: !(document.getElementById('ml-ratewait') || { hidden: true }).hidden, waiting: MLRelay.waiting(),
      subj: document.getElementById('em-subj').value, state: document.getElementById('em-state').textContent }));
    expect(s.puts.includes('emails'), 'the waiting save was never sent after the pause');
    expect(!after.line && after.waiting === 0 && after.subj === 'Rate limit test subject' && /Saved/.test(after.state), 'after the pause: ' + JSON.stringify(after));
    /* Help Desk timings */
    const t = await s.page.evaluate(() => window.__mlHelpdeskTimings);
    expect(t && t.busy === 120000 && t.idle === 180000 && t.other === 900000, 'Help Desk read timings: ' + JSON.stringify(t));
    await go('helpdesk');
    const count = n => s.gets.filter(x => x === n).length;
    let h = count('helpdesk');
    await s.page.clock.fastForward('01:00'); await s.page.waitForTimeout(600);
    expect(count('helpdesk') === h, 'Help Desk re-read sooner than 2 minutes');
    await s.page.clock.fastForward('01:10'); await s.page.waitForTimeout(600);
    expect(count('helpdesk') === h + 1, 'Help Desk did not re-read after 2 minutes (' + (count('helpdesk') - h) + ')');
    /* hidden: nothing, then one catch-up read */
    await s.page.evaluate(() => { Object.defineProperty(document, 'hidden', { configurable: true, get: () => true }); document.dispatchEvent(new Event('visibilitychange')); });
    h = count('helpdesk'); const m0 = count('mailin');
    await s.page.clock.fastForward('20:00'); await s.page.waitForTimeout(800);
    expect(count('helpdesk') === h && count('mailin') === m0, 'read while the tab was hidden');
    await s.page.evaluate(() => { Object.defineProperty(document, 'hidden', { configurable: true, get: () => false }); document.dispatchEvent(new Event('visibilitychange')); });
    await s.page.waitForTimeout(800);
    expect(count('helpdesk') === h + 1, 'no single catch-up read when the tab showed again (' + (count('helpdesk') - h) + ')');
    expect(count('mailin') === m0 + 1, 'mail-in was not re-read after 15 minutes');
    await s.page.evaluate(() => document.dispatchEvent(new Event('visibilitychange'))); await s.page.waitForTimeout(500);
    expect(count('helpdesk') === h + 1, 'showing the tab again straight away read again');
    noErrors(s.errs); await s.close();
  });

  /* 8. Background problems go on System Health, not pop-ups (CN-120, Nov 30): with the relay down for the Pilot Email,
        the linksupport@ mail-in unreadable, and GitHub's hourly limit, staff see no toast or banner naming the relay,
        GitHub or a flow, and the System Health line shows only for Jonna, with each Problem or Warning */
  await check('Background problems show on System Health, only for Jonna, never as pop-ups', async () => {
    for (const who of ['tester@example.org', 'jcritchley@mismo.org']) {
      let limit = 1;
      const s = await open(opts({ email: who, relay: (m, name) => {
        if (name === 'emails') return { status: 503, body: { error: 'DOWN' } };
        if (name === 'mailin') return { status: 500, body: { error: 'BROKEN' } };
        if (m === 'PUT' && name === 'feedback' && limit > 0) { limit--; return { status: 429, body: { error: 'RATE_LIMITED' } }; }
      } }));
      const go = async tab => { await s.page.click('.hq nav button[data-hq="' + tab + '"]'); await s.page.waitForTimeout(900); };
      await go('email'); await go('helpdesk');
      await s.page.evaluate(() => { window.MLRelay.send('https://rgvdi67cg27o5kcmiytcqbqnrm0hmztx.lambda-url.us-east-1.on.aws/mismo-link/data/feedback', { method: 'PUT', body: '{}' }); });
      await s.page.waitForTimeout(400);
      const seen = await s.page.evaluate(() => {
        const vis = el => el && !el.hidden && getComputedStyle(el).display !== 'none' && el.offsetParent !== null;
        const words = ['#pt-toast.on', '#em-note', '#ml-ratewait', '.hd-note'].map(q => document.querySelector(q)).filter(vis).map(el => el.textContent).join(' | ');
        const h = document.getElementById('ml-health');
        return { words, health: h && !h.hidden ? h.textContent : '', items: MLHealth.list().map(x => x.level + ' ' + x.key) };
      });
      const tag = who + ': ' + JSON.stringify(seen);
      expect(!/relay|GitHub|hourly limit|flow|feed|mail-in|ticket number/i.test(seen.words), 'a background problem is on a staff screen. ' + tag);
      expect(seen.items.includes('Problem relay-email') && seen.items.includes('Problem mailin') && seen.items.includes('Warning ratelimit'), 'System Health is missing a line. ' + tag);
      if (who === 'tester@example.org') expect(!seen.health, 'System Health shows for staff other than Jonna. ' + tag);
      else expect(/System Health: 2 Problems, 1 Warning/.test(seen.health) && /Since /.test(seen.health) && /What fixes it/.test(seen.health), 'System Health line for Jonna is wrong. ' + tag);
      noErrors(s.errs); await s.close();
    }
  });

  /* 8b. Storage watch (CN-287): a file read or saved through the relay at or over 716,800 bytes (70% of 1 MB, as saved
         with two-space indents) is a Problem on System Health; under it is not; screenshot files are not weighed. */
  await check('Storage watch: a data file near the 1 MB limit shows on System Health', async () => {
    const big = { docs: { fb1: { id: 'fb1', company: 'Alpha Lending', name: 'Pat Tester', text: 'x'.repeat(716800), status: 'New', at: '2026-11-20T15:00:00Z' } } };
    const s = await open(opts({ email: 'jcritchley@mismo.org', relay: (m, name) => {
      if (m === 'GET' && name === 'feedback') return { body: { data: big, sha: 's0' } };
      if (m === 'GET' && name === 'hdfile00099') return { body: { data: big, sha: 's0' } };
    } }));
    const R = 'https://rgvdi67cg27o5kcmiytcqbqnrm0hmztx.lambda-url.us-east-1.on.aws/mismo-link/data/';
    await s.page.evaluate(R => Promise.all([MLRelay.send(R + 'feedback', { method: 'GET' }), MLRelay.send(R + 'hdfile00099', { method: 'GET' }),
      MLRelay.send(R + 'partners', { method: 'GET' })]), R);
    await s.page.waitForTimeout(400);
    let items = await s.page.evaluate(() => MLHealth.list().map(x => x.level + ' ' + x.key + ' ' + x.what));
    const tag = JSON.stringify(items);
    expect(items.some(x => /^Problem storage-feedback data\/feedback .* is 7\d\d,\d{3} bytes/.test(x)), 'a big file is not on System Health: ' + tag);
    expect(!items.some(x => /storage-(hdfile|partners)/.test(x)), 'a screenshot or a small file was flagged: ' + tag);
    /* saving it smaller clears it */
    await s.page.evaluate(R => MLRelay.send(R + 'feedback', { method: 'PUT', body: JSON.stringify({ content: { docs: {} }, sha: 's0' }) }), R);
    await s.page.waitForTimeout(400);
    items = await s.page.evaluate(() => MLHealth.list().map(x => x.key));
    expect(!items.includes('storage-feedback'), 'saving the file smaller did not clear it: ' + JSON.stringify(items));
    noErrors(s.errs); await s.close();
  });

  /* 8c. Page errors go to the health report (link-errs, Dec 12, 2026): a script error or unhandled failed promise on the
         signed-in page is saved to data/page-errors (no name or email), the same error once, handled sign-in answers never. */
  await check('Page errors: a script error is saved to data/page-errors for the health report', async () => {
    const s = await open(opts({ email: 'jcritchley@mismo.org', relay: (m, name) => {
      if (m === 'GET' && name === 'page-errors') return { status: 404, body: { error: 'NOT_FOUND' } };
    } }));
    const puts = []; s.page.on('request', r => { if (r.method() === 'PUT' && /\/data\/page-errors/.test(r.url())) puts.push(JSON.parse(r.postData() || '{}')); });
    await s.page.evaluate(() => {
      MLErrors.report('Boom one', 'https://resources.mismo.org/mismo-link/index.html?x=1', 10, 2);
      MLErrors.report('Boom one', 'https://resources.mismo.org/mismo-link/index.html?x=1', 10, 2);
      window.dispatchEvent(new PromiseRejectionEvent('unhandledrejection', { promise: Promise.resolve(), reason: Object.assign(new Error('x'), { status: 401 }) }));
      MLErrors.report('Script error.', '', 0, 0);
    });
    await s.page.waitForTimeout(600);
    expect(puts.length === 1, 'expected one saved error, got ' + puts.length + ': ' + JSON.stringify(puts));
    const e = puts[0].content.errors[0], txt = JSON.stringify(puts[0]);
    expect(e.message === 'Boom one' && e.file === 'https://resources.mismo.org/mismo-link/index.html' && e.line === 10 && e.at, 'record is wrong: ' + txt);
    expect(!/jcritchley|@/.test(txt), 'a person\'s email is in the record: ' + txt);
    await s.close();
  });

  /* 9. The "I'm not a robot" check on the public forms (CN-161, Dec 3): help/, sign/ and user/ load Turnstile with
        MISMO's site key and send its token in X-Turnstile-Token. Today's relay doesn't accept that header (the browser
        refuses the send), so the form sends again without it and still goes through. CHECK_NEEDED, CHECK_FAILED and
        CHECK_UNAVAILABLE show in plain words, reset the box, keep the form, and the next send goes through. */
  await check('Public forms: Turnstile token sent, works with today\'s relay, check answers in plain words', async () => {
    const KEY = '0x4AAAAAAGZ04dm-MXsV7nnC';
    /* a pretend Turnstile: hands out a fresh token after each reset */
    const FAKE = `window.__ts={renders:0,resets:0,n:1};window.turnstile={render:function(el,o){__ts.renders++;__ts.key=o.sitekey;__ts.cb=o.callback;
      var d=document.querySelector(el);if(d)d.textContent='[check box]';return 'w1';},getResponse:function(){return 'tok'+__ts.n;},
      reset:function(){__ts.resets++;__ts.n++;}};if(window.mlTurnstileReady)window.mlTurnstileReady();`;
    for (const f of ['help', 'sign', 'user']) {
      const html = fs.readFileSync(path.join(ROOT, f, 'index.html'), 'utf8');
      expect(/<script src="https:\/\/challenges\.cloudflare\.com\/turnstile\/v0\/api\.js[^"]*"/.test(html), f + ': no Turnstile script');
      expect(html.includes(KEY), f + ': not MISMO\'s site key');
      const csp = (html.match(/http-equiv="Content-Security-Policy"[^>]*content="([^"]*)"/i) || [])[1];
      if (csp) for (const d of ['script-src', 'frame-src']) expect(new RegExp(d + '[^;]*challenges\\.cloudflare\\.com').test(csp), f + ': CSP ' + d + ' lacks challenges.cloudflare.com');
    }
    async function form(dir, relay) {
      const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
      const errs = [], sent = [];
      page.on('pageerror', e => errs.push(e.message));
      page.on('dialog', d => d.dismiss());
      await page.route('**/*', async r => {
        const u = r.request().url();
        if (u === 'http://hq.test/mismo-link/' + dir + '/') return r.fulfill({ body: fs.readFileSync(path.join(ROOT, dir, 'index.html')), contentType: 'text/html' });
        if (u.startsWith('https://challenges.cloudflare.com/turnstile/v0/api.js')) return r.fulfill({ contentType: 'application/javascript', body: FAKE });
        if (u.includes('lambda-url') && r.request().method() === 'POST') {
          const h = r.request().headers(), tok = h['x-turnstile-token'] || '';
          sent.push(tok);
          const a = relay(tok, sent.length);
          if (a === 'refuse') return r.abort('failed'); /* what the browser does when the relay doesn't allow the header */
          return r.fulfill({ status: a.status || 200, contentType: 'application/json', headers: { 'Access-Control-Allow-Origin': '*' }, body: JSON.stringify(a.body || {}) });
        }
        if (u.startsWith('mailto:')) return r.abort();
        return r.abort();
      });
      await page.goto('http://hq.test/mismo-link/' + dir + '/');
      await page.waitForTimeout(600);
      if (dir === 'help') {
        await page.fill('#f-name', 'Pat Tester'); await page.fill('#f-email', 'pat@example.org'); await page.fill('#f-co', 'Alpha Lending');
        await page.check('input[name="type"][value="Question"]'); await page.fill('#f-text', 'A test request, nothing real.');
      } else {
        await page.fill('#f-name', 'Pat Tester'); await page.fill('#f-title', 'Tester'); await page.fill('#f-org', 'Alpha Lending'); await page.fill('#f-email', 'pat@example.org');
        await page.click('#jumpend'); await page.waitForTimeout(700);
        await page.check('#f-accept'); await page.fill('#f-sig', 'Pat Tester'); await page.waitForTimeout(200);
      }
      const send = async () => { await page.click(dir === 'help' ? '#go' : '#dosign'); await page.waitForTimeout(900); };
      const state = () => page.evaluate(d => {
        const msg = d === 'help' ? document.getElementById('msg') : document.getElementById('ts-msg');
        const shown = d === 'help' ? !msg.hidden && msg.textContent : msg.classList.contains('on') && msg.textContent;
        const done = d === 'help' ? !document.getElementById('done').hidden && document.getElementById('done').textContent
          : (document.querySelector('#outcome h3') || {}).textContent || '';
        return { msg: shown || '', done, ts: window.__ts && { renders: __ts.renders, resets: __ts.resets, key: __ts.key },
          box: (document.getElementById('ts') || {}).textContent, again: !!document.querySelector(d === 'help' ? '#go:not([disabled])' : '#dosign:not([disabled])') };
      }, dir);
      return { page, errs, sent, send, state };
    }
    const sentOK = (dir, st) => dir === 'help' ? /TEST-1/.test(st.done) : /Signed and Sent to MISMO/.test(st.done);
    for (const dir of ['help', 'sign', 'user']) {
      /* today's relay: the header is refused, so it goes again without it, once */
      let s = await form(dir, tok => tok ? 'refuse' : { body: { reference: 'TEST-1' } });
      let st = await s.state();
      expect(st.ts && st.ts.renders === 1 && st.ts.key === KEY && st.box === '[check box]', dir + ': the check box was not shown: ' + JSON.stringify(st));
      await s.send(); st = await s.state();
      expect(JSON.stringify(s.sent) === '["tok1",""]', dir + ': with today\'s relay it should send with the token, then once without: ' + JSON.stringify(s.sent));
      expect(sentOK(dir, st), dir + ': with today\'s relay the form did not go through: ' + JSON.stringify(st));
      noErrors(s.errs); await s.page.close();
      /* the waiting relay, check not switched on yet: one send, token in the header */
      s = await form(dir, () => ({ body: { reference: 'TEST-1' } }));
      await s.send(); st = await s.state();
      expect(JSON.stringify(s.sent) === '["tok1"]' && sentOK(dir, st), dir + ': with the token accepted: ' + JSON.stringify({ sent: s.sent, st }));
      noErrors(s.errs); await s.page.close();
      /* the relay's three answers about the check */
      const SAY = { CHECK_NEEDED: [403, /finish the quick check/i], CHECK_FAILED: [403, /didn.t go through.*do it again/i], CHECK_UNAVAILABLE: [503, /try again in a minute/i] };
      for (const code of Object.keys(SAY)) {
        s = await form(dir, (tok, n) => n === 1 ? { status: SAY[code][0], body: { error: code, message: 'relay words' } } : { body: { reference: 'TEST-1' } });
        await s.send(); st = await s.state();
        const tag = dir + ' ' + code + ': ' + JSON.stringify(st);
        expect(SAY[code][1].test(st.msg) && !/relay|token|turnstile|cloudflare/i.test(st.msg), 'not said in plain words. ' + tag);
        expect(st.ts.resets === 1, 'the check box was not reset after the failed send. ' + tag);
        expect(st.again && !sentOK(dir, st) && !/One Step Left/.test(st.done), 'the form did not stay ready to send again. ' + tag);
        await s.send(); st = await s.state();
        expect(JSON.stringify(s.sent) === '["tok1","tok2"]', 'the second send did not carry the new token: ' + JSON.stringify(s.sent) + ' ' + tag);
        expect(sentOK(dir, st) && !st.msg, 'the second send did not go through. ' + tag);
        noErrors(s.errs); await s.page.close();
      }
    }
  });

  /* 10. Page safety list (CN-239): every page has a Content-Security-Policy before anything loads, it is strict where it
     matters (no eval, no wildcard places, no plugins, no <base> swap), every outside place the page names is on it, and the
     page breaks none of it when it opens. Adding a new place (a script, font, picture or relay) means adding it to the list. */
  await check('Page safety list: every page has one, it is strict, and the page keeps to it', async () => {
    const bad = [];
    const policy = csp => Object.fromEntries(csp.split(';').map(x => x.trim().split(/\s+/)).filter(x => x[0]).map(x => [x[0], x.slice(1)]));
    const allows = (p, dir, origin) => { const l = p[dir] || p['default-src'] || []; return l.includes(origin); };
    for (const f of htmlFiles()) {
      const html = fs.readFileSync(path.join(ROOT, f), 'utf8');
      const m = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/);
      if (!m) { bad.push(f + ': no page safety list (Content-Security-Policy)'); continue; }
      const head = html.slice(0, html.indexOf('</head>'));
      const first = head.search(/<script|<link rel="stylesheet"|<style/);
      if (m.index > html.indexOf('</head>') || (first >= 0 && first < m.index)) bad.push(f + ': the safety list must come before any script or style in <head>');
      const p = policy(m[1]);
      if (!p['default-src']) bad.push(f + ': no default-src');
      for (const d of ['object-src', 'base-uri', 'form-action']) if (!p[d] && !(d === 'object-src' && (p['default-src'] || []).includes("'none'"))) bad.push(f + ': no ' + d);
      if (p['object-src'] && !p['object-src'].includes("'none'")) bad.push(f + ': object-src must be \'none\'');
      for (const [d, l] of Object.entries(p)) for (const v of l)
        if (v === '*' || v === 'https:' || v === 'http:' || /\*/.test(v) || v === "'unsafe-eval'") bad.push(f + ': ' + d + ' allows ' + v);
      /* every outside place the page loads from or sends to is on the list */
      const want = [];
      for (const r of html.matchAll(/<script[^>]*\bsrc="(https?:\/\/[^"/]+)/g)) want.push(['script-src', r[1]]);
      for (const r of html.matchAll(/<link rel="stylesheet" href="(https?:\/\/[^"/]+)/g)) want.push(['style-src', r[1]]);
      for (const r of html.matchAll(/<img[^>]*\bsrc="(https?:\/\/[^"/]+)/g)) want.push(['img-src', r[1]]);
      for (const r of html.matchAll(/(https:\/\/[a-z0-9]+\.lambda-url\.[a-z0-9-]+\.on\.aws)/g)) want.push(['connect-src', r[1]]);
      if (/fonts\.googleapis\.com/.test(html)) want.push(['font-src', 'https://fonts.gstatic.com']);
      if (/challenges\.cloudflare\.com/.test(html)) want.push(['frame-src', 'https://challenges.cloudflare.com']);
      for (const [d, o] of want) if (!allows(p, d, o)) bad.push(f + ': ' + d + ' does not list ' + o);
    }
    /* in the browser: nothing the page does when it opens is refused by its own list */
    const watch = page => page.addInitScript(() => { window.__csp = []; document.addEventListener('securitypolicyviolation', e => window.__csp.push(e.violatedDirective + ' ' + e.blockedURI)); });
    const hq = await open(Object.assign(opts(), { before: watch }));
    await hq.page.click('.hq nav button[data-hq="helpdesk"]'); await hq.page.waitForTimeout(600);
    (await hq.page.evaluate(() => window.__csp)).forEach(v => bad.push('index.html refused: ' + v));
    noErrors(hq.errs); await hq.close();
    for (const dir of htmlFiles().filter(f => f !== 'index.html' && f !== 'email/index.html').map(f => f.split('/')[0])) {
      const page = await browser.newPage(); const errs = [];
      page.on('pageerror', e => errs.push(dir + ': ' + e.message));
      await watch(page);
      await page.route('**/*', r => {
        const u = r.request().url();
        if (u.startsWith('http://hq.test/mismo-link/' + dir + '/')) return r.fulfill({ body: fs.readFileSync(path.join(ROOT, dir, 'index.html')), contentType: 'text/html' });
        if (u.startsWith('https://challenges.cloudflare.com/turnstile/v0/api.js')) return r.fulfill({ contentType: 'application/javascript', body: 'window.turnstile={render:function(){return "w";},reset:function(){},getResponse:function(){return "";}};if(window.mlTurnstileReady)mlTurnstileReady();' });
        if (u.includes('lambda-url')) return r.fulfill({ contentType: 'application/json', headers: { 'Access-Control-Allow-Origin': '*' }, body: '{}' });
        return r.abort();
      });
      await page.goto('http://hq.test/mismo-link/' + dir + '/'); await page.waitForTimeout(800);
      (await page.evaluate(() => window.__csp)).forEach(v => bad.push(dir + '/index.html refused: ' + v));
      bad.push(...errs); await page.close();
    }
    expect(!bad.length, bad.join('\n'));
  });

  /* Sign for MISMO (Dec 7, 2026): only MISMO's signer (Brian) can sign or hold; his sign-in is the signature; everyone
     else sees where each stands and can look at his screen with buttons that do nothing. */
  await check('Sign for MISMO', async () => {
    const store = () => {
      const now = Date.now(), iso = d => new Date(now - d * 86400000).toISOString();
      return Object.assign({
        feedback: { docs: {} }, partners: { docs: {} }, progress: { docs: {} }, settings: { docs: {} }, helpdesk: { docs: {} }, mailin: { docs: {} },
        signatures: { docs: { 'signatures/SIG-0001': { id: 'SIG-0001', kind: 'subscriber', agreementTitle: 'MISMO Link AI SaaS Subscriber Agreement', organization: 'Alpha Lending', signerName: 'Pat Tester', signerEmail: 'pat@alpha.example', typedSignature: 'Pat Tester', submittedAt: iso(2) } } },
        countersign: { docs: {
          'SIG-0001': { ref: 'SIG-0001', kind: 'subscriber', company: 'Alpha Lending', agreement: 'MISMO Link AI SaaS Subscriber Agreement', signer: 'Pat Tester', signerEmail: 'pat@alpha.example', companySignedAt: iso(2), status: 'ready', readyAt: iso(1), notifiedAt: iso(1), review: { file: 'csfile00001', fileName: 'a.pdf', at: iso(1) } },
          'SIG-0009': { ref: 'SIG-0009', kind: 'subscriber', company: 'Beta Bank', agreement: 'MISMO Link AI SaaS Subscriber Agreement', signer: 'Lee Tester', companySignedAt: iso(9), status: 'countersigned', mismo: { name: 'Brian Vieaux', title: 'President', email: 'bvieaux@mismo.org', at: iso(8) }, file: 'csfile00002', fileName: 'b.pdf', sentAt: iso(8), sentTo: 'lee@beta.example', review: { file: 'csfile00003' } } } },
        csfile00001: { name: 'a.pdf', data: 'data:application/pdf;base64,JVBERg==', html: '<h2>1. Terms</h2><p>The agreed words.</p>' }
      }, {});
    };
    /* Brian */
    const b = await open(opts({ email: 'bvieaux@mismo.org', store: store() }));
    const bodies = []; b.page.on('request', r => { if (r.method() === 'PUT' && r.url().includes('/data/countersign')) bodies.push(JSON.parse(r.postData() || '{}')); });
    await b.page.click('.hq nav button[data-hq="mismosign"]'); await b.page.waitForTimeout(400);
    const pane = await b.page.textContent('#app-mismosign');
    expect(/Awaiting Your Signature/.test(pane) && /Alpha Lending/.test(pane) && /Already Signed/.test(pane) && /Beta Bank/.test(pane), 'Brian sees what is waiting and what is signed');
    expect(/1/.test(await b.page.textContent('.hq nav button[data-hq="mismosign"] .navn')), 'the left menu shows how many are waiting');
    await b.page.click('#app-mismosign [data-cso="SIG-0001"]'); await b.page.waitForTimeout(400);
    expect(/The agreed words/.test(await b.page.textContent('#rp-body')), 'the agreement shows in full');
    await b.page.click('[data-cshold="SIG-0001"]'); await b.page.waitForTimeout(300);
    expect(!bodies.length, 'a hold with no reason is not saved');
    await b.page.click('[data-cssign="SIG-0001"]'); await b.page.waitForTimeout(500);
    const d = bodies[0] && bodies[0].content && bodies[0].content.docs['SIG-0001'];
    expect(d && d.status === 'signed' && d.mismo && d.mismo.email === 'bvieaux@mismo.org' && d.mismo.title === 'President' && bodies[0].content.docs['SIG-0009'].status === 'countersigned', 'signing saves his signature and leaves the others alone');
    noErrors(b.errs); await b.close();
    /* anyone else */
    const j = await open(opts({ email: 'jcritchley@mismo.org', store: store() }));
    const puts = []; j.page.on('request', r => { if (r.method() === 'PUT') puts.push(r.url()); });
    await j.page.click('.hq nav button[data-hq="mismosign"]'); await j.page.waitForTimeout(400);
    expect(/Waiting for Brian Vieaux/.test(await j.page.textContent('#app-mismosign')), 'others see it waiting for Brian');
    await j.page.click('#app-mismosign [data-cso="SIG-0001"]'); await j.page.waitForTimeout(400);
    expect(!(await j.page.$('[data-cssign]')), 'only Brian has Sign for MISMO');
    await j.page.click('#rp-x'); await j.page.waitForTimeout(200);
    await j.page.click('[data-cspreview]'); await j.page.waitForTimeout(300);
    await j.page.click('#app-mismosign [data-cso="SIG-0001"]'); await j.page.waitForTimeout(300);
    expect(await j.page.$eval('[data-cssign]', e => e.disabled), 'See What Brian Sees: the button shows but does nothing');
    expect(!puts.length, 'nothing saved for anyone else');
    noErrors(j.errs); await j.close();
  });

  /* Signed on a PDF (Dec 10, 2026): recording it saves their PDF and a signature, and Brian reads their PDF in Sign for MISMO. */
  await check('Record a signed PDF', async () => {
    const now = Date.now(), iso = d => new Date(now - d * 86400000).toISOString();
    const store = { feedback: { docs: {} }, progress: { docs: {} }, settings: { docs: {} }, helpdesk: { docs: {} }, mailin: { docs: {} },
      partners: { docs: { 'partners/anza-pat': { company: 'Anza Mortgage Insurance', name: 'Pat Anza', title: 'CTO', email: 'pat@anza.example' } } },
      signatures: { docs: { 'signatures/SIG-0009': { id: 'SIG-0009', kind: 'user', agreementTitle: 'MISMO Link AI User SaaS Agreement', organization: 'Other Co', signerName: 'X', signerEmail: 'x@other.example', typedSignature: 'X', submittedAt: iso(3) } } },
      countersign: { docs: { 'SIG-0010': { ref: 'SIG-0010', company: 'Zeta Co', agreement: 'MISMO Link AI SaaS Subscriber Agreement', signer: 'Zed', companySignedAt: iso(2), status: 'ready', source: 'pdf', review: { file: 'sgfile00001', fileName: 'z.pdf', pdf: true, at: iso(1) } } } } };
    const o = await open(opts({ email: 'jcritchley@mismo.org', store }));
    const puts = []; o.page.on('request', r => { if (r.method() === 'PUT') puts.push({ url: r.url(), body: JSON.parse(r.postData() || '{}') }); });
    await o.page.evaluate(() => window.__show('access')); await o.page.waitForTimeout(300);
    await o.page.evaluate(() => document.querySelector('#app-access [data-co]').click()); await o.page.waitForTimeout(400);
    await o.page.click('[data-recopen]'); await o.page.waitForTimeout(300);
    await o.page.click('[data-recgo]'); await o.page.waitForTimeout(200);
    expect(/Who signed it/.test(await o.page.textContent('#rec-msg')) && !puts.length, 'nothing saves until it is filled in');
    await o.page.fill('#rec-name', 'Pat Anza'); await o.page.fill('#rec-title', 'CTO'); await o.page.fill('#rec-email', 'pat@anza.example');
    await o.page.setInputFiles('#rec-file', { name: 'Anza signed.pdf', mimeType: 'application/pdf', buffer: Buffer.from('%PDF-1.4 signed') });
    await o.page.click('[data-recgo]'); await o.page.waitForTimeout(900);
    const f = puts.find(p => /\/data\/sgfile00001/.test(p.url)), s = puts.find(p => /\/data\/signatures/.test(p.url));
    expect(f && /^data:application\/pdf;base64,/.test(f.body.content.data), 'their PDF is saved as sgfile00001');
    const d = s && s.body.content.docs['signatures/SIG-0010'];
    expect(d && d.kind === 'subscriber' && d.via === 'pdf' && d.file === 'sgfile00001' && d.organization === 'Anza Mortgage Insurance' && d.signerEmail === 'pat@anza.example' && s.body.content.docs['signatures/SIG-0009'], 'the signature is added as the next number, the others kept');
    /* Sign for MISMO: their PDF to open, no text */
    await o.page.evaluate(() => window.__show('mismosign')); await o.page.waitForTimeout(300);
    await o.page.evaluate(() => document.querySelector('#app-mismosign [data-cso="SIG-0010"]').click()); await o.page.waitForTimeout(400);
    expect(await o.page.$('[data-csopen="sgfile00001"]') && /Signed on a PDF/.test(await o.page.textContent('#rp-body')), 'Brian opens their signed PDF');
    noErrors(o.errs); await o.close();
  });

  /* Model Explorer (Dec 10, 2026): the Order Form is confirmed with the invoice; only Jonna approves an announcement. */
  await check('Model Explorer: Order Form and announcements', async () => {
    const at = new Date().toISOString(), A = String.fromCharCode(64);
    const store = { feedback: { docs: {} }, progress: { docs: {} }, settings: { docs: {} }, helpdesk: { docs: {} }, mailin: { docs: {} }, partners: { docs: {} }, signatures: { docs: {} }, countersign: { docs: {} },
      'model-explorer': { docs: { 'apps/MLME-00001': { id: 'MLME-00001', at, key: 'K'.repeat(32), company: 'Example Lending Co.', name: 'Pat Example', email: 'pat' + A + 'example.com', member: 'Yes', users: [], log: [] } } },
      announce: { docs: { 'campaigns/t': { subject: 'A test announcement', html: '<p>Hello</p>', recipients: [{ name: 'One', email: 'one' + A + 'example.com' }], log: [] } } } };
    for (const who of ['kstoll' + A + 'mismo.org', 'jcritchley' + A + 'mismo.org']) {
      const o = await open(opts({ email: who, store }));
      const puts = []; o.page.on('request', r => { if (r.method() === 'PUT') puts.push({ url: r.url(), body: JSON.parse(r.postData() || '{}') }); });
      await o.page.evaluate(() => window.__show('modelexplorer')); await o.page.waitForTimeout(300);
      expect(/A test announcement/.test(await o.page.textContent('#app-modelexplorer .me-ann')), 'the announcement box shows (' + who + ')');
      await o.page.evaluate(() => document.querySelector('[data-meo="MLME-00001"]').click()); await o.page.waitForTimeout(300);
      expect(await o.page.inputValue('#me-ol') === 'Example Lending Co.' && await o.page.$('#me-oa') && await o.page.$('#me-acn'), 'Order Form fields and access notes on the application');
      /* the invoice drop box: a PDF is taken, anything else is turned away, and a .pdf that is not a PDF is never attached */
      const drop = (txt, name, type) => o.page.evaluate(([t, nm, ty]) => { const dt = new DataTransfer(); dt.items.add(new File([t], nm, { type: ty }));
        document.getElementById('me-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true })); }, [txt, name, type]);
      await drop('hello', 'notes.txt', 'text/plain');
      expect(/isn't a PDF/.test(await o.page.textContent('#me-imsg')), 'the invoice box turns away a file that is not a PDF');
      await drop('not a pdf', 'fake.pdf', 'application/pdf');
      expect(/Ready to attach: fake\.pdf/.test(await o.page.textContent('#me-dn')), 'a dropped PDF shows ready to attach');
      await o.page.fill('#me-io', '6290001'); await o.page.fill('#me-oa', '1 Main St, Austin, TX');
      await o.page.evaluate(() => document.querySelector('[data-meinvgo]').click()); await o.page.waitForTimeout(400);
      expect(/isn't a readable PDF/.test(await o.page.textContent('#me-imsg')) && !puts.some(p => /mefile/.test(p.url)), 'a file named .pdf that is not a PDF is never attached');
      await o.page.evaluate(() => document.querySelector('[data-meann]').click()); await o.page.waitForTimeout(300);
      const boss = /^jcritchley/.test(who), ask = await o.page.$('[data-meannask]');
      expect(boss ? !!ask : !ask, boss ? 'Jonna can approve sending' : 'only Jonna can approve sending');
      if (boss) {
        await ask.click(); await o.page.waitForTimeout(150); expect(!puts.length, 'approving asks first');
        await o.page.click('[data-meanngo]'); await o.page.waitForTimeout(600);
        const c = puts.length && puts[puts.length - 1].body.content.docs['campaigns/t'];
        expect(c && c.approved && c.approved.list.join() === 'one' + A + 'example.com', 'approved: the person on the list, by Jonna');
      }
      noErrors(o.errs); await o.close();
    }
    /* Preview the Portal: made-up details, nothing read or sent */
    const pg = await browser.newPage({ viewport: { width: 1280, height: 900 } }), perr = [], calls = [];
    pg.on('pageerror', e => perr.push(e.message));
    await pg.route('**/*', r => { const u = r.request().url();
      if (u.startsWith('https://hq.test/mismo-link/portal/')) return r.fulfill({ body: fs.readFileSync(path.join(ROOT, 'portal', 'index.html')), contentType: 'text/html' });
      if (u.includes('lambda-url')) calls.push(u); return r.abort(); });
    await pg.goto('https://hq.test/mismo-link/portal/#preview'); await pg.waitForTimeout(500);
    const of = await pg.evaluate(() => Object.fromEntries([...document.querySelectorAll('#agreement-text .of')].map(x => [x.dataset.of, x.textContent])));
    expect(/Preview\./.test(await pg.textContent('#pv-note')) && of.legalName === 'Example Lending Company, LLC' && of.fee === '$4,800.00', 'Preview the Portal shows the portal with made-up details and the Order Form filled in');
    await pg.evaluate(() => { const s = document.getElementById('docscroll'); s.scrollTop = s.scrollHeight; s.dispatchEvent(new Event('scroll')); }); await pg.waitForTimeout(150);
    await pg.fill('#s-title', 'CTO'); await pg.fill('#s-sig', 'Pat Example'); await pg.check('#s-ok'); await pg.click('#sign-go'); await pg.waitForTimeout(300);
    expect(!calls.length && /signing is switched off/.test(await pg.textContent('#msg')), 'the preview reads and sends nothing, and cannot sign');
    noErrors(perr); await pg.close();
  });

  /* Model Explorer (Dec 11, 2026): a non-member is on hold, not invoiced, until Jonathan decides; only he can */
  await check('Model Explorer: the invoice fills in from the Aptify PDF', async () => {
    const { aptifyFixture } = require('./aptify-fixture');
    const at = new Date().toISOString(), A = String.fromCharCode(64);
    const app = { id: 'MLME-00001', at, key: 'K'.repeat(32), company: 'Example Lending Co.', name: 'Pat Example', email: 'pat' + A + 'example.com', member: 'Yes', users: [], log: [] };
    const store = { feedback: { docs: {} }, progress: { docs: {} }, settings: { docs: {} }, helpdesk: { docs: {} }, mailin: { docs: {} }, partners: { docs: {} }, signatures: { docs: {} }, countersign: { docs: {} },
      'model-explorer': { docs: { 'apps/MLME-00001': app } } };
    const o = await open(opts({ email: 'vrios' + A + 'mismo.org', store }));
    const puts = [], saved = {};
    await o.page.route(/lambda-url/, async r => { const u = r.request().url(), name = decodeURIComponent((u.split('/data/')[1] || '').split('?')[0]), m = r.request().method();
      if (m === 'PUT') { const b = JSON.parse(r.request().postData()); puts.push({ url: u, body: b }); saved[name] = b.content; return r.fulfill({ contentType: 'application/json', body: JSON.stringify({ sha: 's' + Date.now() }) }); }
      const d = saved[name] || store[name]; return r.fulfill({ contentType: 'application/json', body: JSON.stringify(d ? { data: d, sha: 's0' } : { data: null }) }); });
    await o.page.evaluate(() => window.__show('modelexplorer')); await o.page.waitForTimeout(300);
    await o.page.evaluate(() => document.querySelector('[data-meo="MLME-00001"]').click()); await o.page.waitForTimeout(300);
    const drop = (bytes, name) => o.page.evaluate(([b, nm]) => { const dt = new DataTransfer(); dt.items.add(new File([new Uint8Array(b)], nm, { type: 'application/pdf' }));
      document.getElementById('me-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true })); }, [Array.from(bytes), name]);
    const vals = () => o.page.evaluate(() => Object.fromEntries(['me-io', 'me-ia', 'me-iu', 'me-oa', 'me-oid', 'me-ol'].map(id => [id, document.getElementById(id).value])));
    await drop(aptifyFixture(), 'Invoice.pdf'); await o.page.waitForTimeout(500);
    let v = await vals(), msg = await o.page.textContent('#me-iread');
    expect(v['me-io'] === '6301234' && Number(v['me-ia']) === 4800 && v['me-iu'] === '2026-12-14', 'order number, amount and date read from the invoice: ' + JSON.stringify(v));
    expect(v['me-oa'] === '12 Sample Way Suite 300, Austin, TX 78701' && v['me-oid'] === '9800123', 'Bill To address and Customer ID # read from the invoice (not MISMO\'s own address): ' + JSON.stringify(v));
    expect(/Filled in from the invoice/.test(msg) && !/deal/i.test(msg) && !/billed to/.test(msg) && await o.page.$('#me-oa.me-auto'), 'it says what it filled in, outlined: ' + msg);
    /* typed by hand first: kept, with what the invoice says; a different total asks for the deal; a different Bill To name is pointed out */
    await o.page.fill('#me-oid', '555'); await o.page.fill('#me-ol', 'Example Lending Company, LLC');
    await drop(aptifyFixture({ order: '6301299', total: '$3,000.00', customer: '9800777', street: ['9', ' Other Road '], city: 'Dallas,TX,', zip: '75201' }), 'Invoice2.pdf'); await o.page.waitForTimeout(500);
    v = await vals(); msg = await o.page.textContent('#me-iread');
    expect(v['me-io'] === '6301299' && Number(v['me-ia']) === 3000 && v['me-oa'] === '9 Other Road, Dallas, TX 75201', 'a new invoice replaces what an earlier one filled in: ' + JSON.stringify(v));
    expect(v['me-oid'] === '555' && /kept what was entered; the invoice says Customer ID # 9800777/.test(msg), 'what was typed by hand is kept, and the invoice\'s value is shown: ' + msg);
    expect(/say what the deal is/.test(msg) && /billed to Example Lending Co\./.test(msg), 'a total that isn\'t the yearly price asks for the deal; a different Bill To name is pointed out: ' + msg);
    /* a PDF that isn't an Aptify invoice can still be attached, typed by hand */
    await drop(Buffer.from('%PDF-1.4\n%%EOF\n'), 'scan.pdf'); await o.page.waitForTimeout(400);
    expect(/couldn.t be read|Nothing could be read/.test(await o.page.textContent('#me-iread')), 'a PDF with no readable details says to type them in');
    /* attach the invoice: the Order Form keeps the address and account ID */
    await o.page.fill('#me-oid', '9800777'); await drop(aptifyFixture({ order: '6301299', total: '$3,000.00', customer: '9800777', street: ['9', ' Other Road '], city: 'Dallas,TX,', zip: '75201' }), 'Invoice2.pdf');
    await o.page.waitForTimeout(500); await o.page.fill('#me-id', 'Agreed by Jonathan'); await o.page.fill('#me-ol', 'Example Lending Co.');
    await o.page.evaluate(() => document.querySelector('[data-meinvgo]').click()); await o.page.waitForTimeout(900);
    const last = puts.filter(p => /model-explorer/.test(p.url)).pop(), a2 = last && last.body.content.docs['apps/MLME-00001'], of = a2 && a2.invoice.term.orderForm;
    expect(a2 && a2.invoice.orderId === '6301299' && a2.invoice.amount === 3000 && of && of.address === '9 Other Road, Dallas, TX 75201' && of.accountId === '9800777', 'attached with the details from the invoice: ' + JSON.stringify(a2 && a2.invoice));
    noErrors(o.errs); await o.close();
  });

  await check('Model Explorer: non-members on hold until Jonathan decides', async () => {
    const at = new Date().toISOString(), A = String.fromCharCode(64);
    const app = (id, co, member) => ({ id, at, key: 'K'.repeat(32), company: co, name: 'Pat', email: 'pat' + A + 'example.com', member, users: [], log: [] });
    const store = { feedback: { docs: {} }, progress: { docs: {} }, settings: { docs: {} }, helpdesk: { docs: {} }, mailin: { docs: {} }, partners: { docs: {} }, signatures: { docs: {} }, countersign: { docs: {} },
      'model-explorer': { docs: { 'apps/MLME-00001': app('MLME-00001', 'Member Bank', 'Yes'), 'apps/MLME-00002': app('MLME-00002', 'Outside Co', 'No'), 'apps/MLME-00003': app('MLME-00003', 'Unsure Co', 'Not sure') } } };
    for (const who of ['vrios' + A + 'mismo.org', 'jkearns' + A + 'mismo.org']) {
      const o = await open(opts({ email: who, store }));
      const puts = []; o.page.on('request', r => { if (r.method() === 'PUT') puts.push(JSON.parse(r.postData() || '{}')); });
      await o.page.evaluate(() => window.__show('modelexplorer')); await o.page.waitForTimeout(300);
      expect(/2\s*On Hold: Non-Members/.test(await o.page.textContent('#app-modelexplorer .tiles')), 'two non-members on hold (' + who + ')');
      await o.page.evaluate(() => document.querySelector('[data-meo="MLME-00002"]').click()); await o.page.waitForTimeout(300);
      expect(/On hold: not a MISMO member/.test(await o.page.textContent('#rp-body')) && !(await o.page.$('#me-io')), 'held: no invoice form (' + who + ')');
      const boss = /^jkearns/.test(who), go = await o.page.$('[data-mego]');
      expect(boss ? !!go : !go, boss ? 'Jonathan can decide' : 'only Jonathan can decide');
      if (boss) { await go.click(); await o.page.waitForTimeout(500); const d = puts.length && puts[puts.length - 1].content.docs['apps/MLME-00002'].decision;
        expect(d && d.go && d.email === 'jkearns' + A + 'mismo.org' && await o.page.$('#me-io'), 'Go Ahead and Invoice: saved, and it can be invoiced'); }
      noErrors(o.errs); await o.close();
    }
  });

  /* 11. Accessibility scan (CN-485, link-a11y): axe-core scans every page for labels, contrast, keyboard use and the
     other WCAG 2.1 A and AA rules, and the check fails on any problem. HQ is scanned on every view; the public pages
     are opened from the files with everything outside blocked (the redirect-only email/ page has nothing to scan). */
  const AXE = fs.readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8');
  const AXE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];
  const scan = async page => {
    await page.evaluate(AXE);
    const r = await page.evaluate(tags => axe.run(document, { runOnly: tags }), AXE_TAGS);
    return r.violations.map(v => v.id + ' (' + v.nodes.length + '): ' + v.help + ' - e.g. ' + v.nodes[0].target.join(' '));
  };
  await check('Accessibility: MISMO Link HQ views have no axe problems', async () => {
    const o = await open(opts()), bad = [];
    for (const v of ['overview', 'feedback', 'agreement', 'helpdesk', 'modelexplorer', 'mismosign', 'access', 'email', 'help']) {
      await o.page.evaluate(n => window.__show && window.__show(n), v); await o.page.waitForTimeout(300);
      (await scan(o.page)).forEach(m => bad.push(v + ': ' + m));
    }
    await o.close(); expect(!bad.length, bad.join('\n'));
  });
  await check('Accessibility: public pages have no axe problems', async () => {
    const bad = [];
    for (const f of htmlFiles().filter(x => x !== 'index.html' && !x.startsWith('email/'))) {
      const p = await browser.newPage({ viewport: { width: 1280, height: 900 } });
      await p.route('**/*', r => r.request().url().startsWith('file:') ? r.continue() : r.abort());
      await p.goto('file://' + path.join(ROOT, f)); await p.waitForTimeout(500);
      (await scan(p)).forEach(m => bad.push(f + ': ' + m)); await p.close();
    }
    expect(!bad.length, bad.join('\n'));
  });

  await browser.close();
  const failed = results.filter(r => !r.ok);
  console.log('\n' + (results.length - failed.length) + ' of ' + results.length + ' checks passed.');
  process.exit(failed.length ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
