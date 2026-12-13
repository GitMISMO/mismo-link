# Developing MISMO Link

- `index.html` is MISMO Link HQ (the team's app, behind the shared sign-in). `help/`, `sign/`, `user/` and
  `email/` are public one-screen pages with no left menu.
- **Checks:** `npm install`, `npx playwright install chromium`, then `npm test` (see `tests/README.md`).
  They also run on GitHub on every upload (`.github/workflows/checks.yml`, "Checks and Publish").
- **Going live (CN-239):** run `npm test`, then push to main. "Checks and Publish" runs every check first and publishes to
  resources.mismo.org/mismo-link/ only if all of them pass; a failed check publishes nothing and the live pages stay as
  they were. **Not switched on yet (Dec 6, 2026):** that needs GitHub Pages' source set to "GitHub Actions" (Settings >
  Pages > Source), a repository admin's setting the automation key can't change. Until then GitHub still publishes main
  by itself, the publish jobs say so in a warning and skip, and running `npm test` before pushing is the only gate.
  Once switched, to publish again without a change: `gh workflow run checks.yml -R GitMISMO/mismo-link`.
- **Page safety list (CN-239):** every page (`index.html` and each folder's `index.html`) has a
  `<meta http-equiv="Content-Security-Policy">` as the first thing after `<meta charset>`, naming the only places it may
  load from and send to: itself, Google Fonts, the save relay, resources.mismo.org, and on the public pages the MISMO logo
  (higherlogicdownload.s3.amazonaws.com) and Turnstile (challenges.cloudflare.com). Inline scripts and styles are allowed
  (the pages are built that way); `eval`, wildcards and plugins are not. A new page gets one, and a new outside place
  (script, font, picture, relay) is added to the list in the same change. Check 10 in `tests/run.js` fails if a page has
  none, if it is loose, if a place the page names isn't on it, or if the page breaks it when it opens.
- **Back button (CN-033):** `index.html` loads the shared `/assets/back.js` right after `session.js`
  (never copy it here, never call `history.pushState`). The left menu marks the page showing with
  `aria-current`; the phone menu drawer and the right-hand panel (`#rpane`) are registered with
  `MismoBack.layer` at the end of `index.html`. A new panel or pop-up gets its own `MismoBack.layer`
  line, and check 4 in `tests/run.js` covers Back.
- **December hat (CN-052):** the santa hat on the O of the masthead logo comes from the shared
  `/assets/holiday.js`, which `session.js` loads on `index.html` (never copy it here, and don't bring back
  the old `.santa` / `data-season` hat). It finds the logo by `header use[href="#mismo-logo"]`; if the
  masthead changes and it stops finding it, add `data-mismo-logo` to the logo's `<svg>`. The public pages
  (`help/`, `sign/`, `user/`, `email/`) never load session.js or holiday.js. Preview with `?holiday=preview`;
  check 5 in `tests/run.js` covers it.
- **Masthead (CN-053):** `header.hqtop` is Certification Management's masthead to the pixel (68px bar,
  padding 13px 22px; white logo box 9px 13px, 5px corners, sky line under it; logo 24px; 1px divider 42px tall;
  name 16px/500/#94c8e9). At 560px and under it takes CMS's phone step (62px bar, logo 19px). Everything
  under it (left menu, `#rpane`, toasts, the Help side menu) offsets from `--hq-h`, never a fixed pixel value.
  Check 6 in `tests/run.js` measures it.
- **GitHub's hourly limit (CN-117):** every relay call goes through `MLRelay.send` (the script right after the
  sign-in gate in `index.html`); never call `fetch` on the relay directly. A 429, error `RATE_LIMITED` or
  "rate limit exceeded" pauses all relay calls for 5 minutes (or to the reset time it gives); saves wait and
  are sent after, never dropped, with a quiet line (`#ml-ratewait`) and a leave-the-page warning meanwhile. Pass
  `{onHold}` on a save to keep the change showing while it waits, and `{background:true}` on timed re-reads so
  they give up instead of queueing. Timed re-reads: only the Help Desk has them, `helpdesk` every 2 minutes
  (3 when idle), `mailin` every 15 minutes, nothing while the tab is hidden, one catch-up read when it shows.
  Everything else reads once when the page opens. Check 7 in `tests/run.js` forces a 429 on a save.
- **Background problems go on System Health (CN-120):** never a toast, banner or note for staff about something
  they didn't just do (the relay not answering, GitHub's hourly limit, the linksupport@ mail-in, team emails with
  no ticket number). Call `MLHealth.set(key, {level:"Problem"|"Warning", what, fix})` (and `MLHealth.clear(key)`
  when it's fixed); it keeps when it started. There's no System Health page yet, so `#ml-health` is one quiet line
  at the foot of the page, shown only when Jonna (jcritchley@mismo.org / @mba.org) is signed in. Messages about
  the person's own action stay, calmly worded, never naming the relay, GitHub, flows, jobs or feeds (the
  `#ml-ratewait` line just says the change will save shortly). Check 8 in `tests/run.js` covers it.
- **Health report for the Failure Watcher (CN-180):** MISMO Link never emails Jonna or opens a GitHub issue for her about
  its own health; the Failure Watcher in GitMISMO/mismo-connections decides that. The "Health report" workflow in
  mismo-link-data (`.github/workflows/health.yml`, `.github/scripts/health.mjs`, checks in `health.test.mjs`; every 6
  hours and after the mail-in and Model Explorer jobs) writes `data/health-report.json` in the README format, listing only
  what isn't fine: `mailin` (emails to linksupport@ not filed after an hour) and `model-explorer` (emails due over two
  hours). The relay and hourly-limit lines happen only in a browser, so they stay on the page line. A new background
  problem that the data can show gets a key in `health.mjs` as well as an `MLHealth.set` line.
- **"I'm not a robot" check on the public forms (CN-161):** `help/`, `sign/` and `user/` show Cloudflare Turnstile
  (site key `0x4AAAAAAGZ04dm-MXsV7nnC`, public; IT limited it to resources.mismo.org, so the box only works there).
  `api.js` loads at the end of the page (`render=explicit`, `onload=mlTurnstileReady`) and renders into `#ts`. Every
  send to the relay goes through `tsSend`, which puts the token in the `X-Turnstile-Token` header. A token works once
  and lasts 5 minutes: any send that doesn't go through calls `tsReset`. The relay's `CHECK_NEEDED`, `CHECK_FAILED`
  and `CHECK_UNAVAILABLE` answers show in plain words (`TS_SAY`) and the form stays ready to send again; they never
  fall back to email or the downloaded file. The relay before relay request 14 (live Dec 7, 2026, be81a3fd) didn't
  list that header for the browser, which refused such a send before it left, so `tsSend` sends once more without it;
  that retry can stay. The relay checks the token since Dec 7, 2026 (mismo-link has `"turnstile": true` in
  projects.json, CN-163), so a send without one gets `CHECK_NEEDED`. Since then the help form and the Model Explorer
  application save through the relay and open the person's own email only if a send fails (CN-348). Their
  Content-Security-Policy (CN-239) must allow `challenges.cloudflare.com` in `script-src` and `frame-src` (check 9 in
  `tests/run.js` looks for it, and covers the rest).
- **Storage watch (CN-287):** the save relay can't save a file over 1 MB, so every data file is weighed against 70% of it
  (716,800 bytes). On the page, `MLRelay.send` weighs each file it reads or saves (as saved, two-space indented) and puts
  one over it on System Health (`storage-<file>`); in mismo-link-data the Health report job weighs every `data/*.json`,
  writes a `storage` problem into `data/health-report.json` and fails, naming the file and its size, so the Failure
  Watcher picks it up. Screenshot and invoice files (`hdfile...`, `mefile...`) are one-off uploads capped by their form and
  aren't weighed. Logs that only grow roll into one file a month: the mail-in's six-hourly tidy moves emails filed in an
  earlier month (with their `mailin/handled` lines) into `data/mailin-YYYY-MM.json`, kept, never deleted. Check 8b covers
  the page; `health.test.mjs` and `mailin.test.mjs` cover the data repository.
- **Page errors go to the health report (link-errs, Dec 12, 2026):** `index.html` has `MLErrors` (right after `MLRelay`): a
  script error or unhandled failed promise on the signed-in page is saved quietly through the relay to
  `data/page-errors.json` in mismo-link-data (`{errors:[{at,page,message,file,line,col}]}`, newest first, 50 kept; no
  names or emails; 3 different errors per visit; cross-site "Script error.", 401/429 and sign-in answers are skipped; a
  failed report is ignored). The Health report job reads it and reports an amber `page-errors` problem for anything in
  the last 24 hours, so the Failure Watcher sees it. The public pages (`help/`, `sign/`, `user/`, `email/`, `portal/`)
  have no signed-in relay access, so they don't report. Check 8c in `tests/run.js` and `health.test.mjs` cover it.
- **Date-proof checks (CN-287):** no check may assume today's date, month or year. Build sample dates from the check's own
  clock or fix the clock inside it. Prove it before going live with a change to dates:
  `MISMO_TEST_NOW=2027-02-28T23:30:00Z npm test` and `MISMO_TEST_NOW=2026-12-31T23:59:00Z npm test` (the harness runs the
  page as if it were that moment). The data repository's checks take a clock the same way through a preload that sets
  `Date` (see its README).
- **GitHub keys (CN-287):** every job in mismo-link and mismo-link-data uses its repository's own key (GITHUB_TOKEN). The
  mail-in flow's own key and the relay's key are the only other keys that save there. Keep it so unless a job must touch
  another repository or start another job with its save.
- **Accessibility scan (CN-485):** check 11 in `tests/run.js` runs axe-core (WCAG 2.1 A and AA: labels, contrast, names,
  keyboard use) on every HQ view (`overview`, `feedback`, `agreement`, `helpdesk`, `modelexplorer`, `mismosign`, `access`,
  `email`, `help`) and on every public page (`help/`, `sign/`, `user/`, `portal/`, `model-explorer/`; `email/` only
  forwards), and fails on any problem. A new view or page is added to those lists. Text blue is `#1366a8` on the public
  pages and the page's `--ink-2` / `--ink-3` on HQ; the closed right-hand panel (`#rpane`) is `visibility:hidden` so
  keyboard focus can't reach it. The scan can't see a browser-only state such as an open pop-up, so check those by hand.
- **Data inventory (CN-485):** `DATA-INVENTORY.md` lists the personal data kept in mismo-link-data, per
  `DATA-RETENTION.md` in GitMISMO/mismo-connections. Update it when a data file or field with personal details is added.
