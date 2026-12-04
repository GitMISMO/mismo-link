# Relay request: MISMO Link Model Explorer subscriptions (Jonna, 4 Dec 2026)

**For the Monday IT request.** Four new public routes on the save relay, built exactly like the
help desk route (relay request 12) and the agreements route (relay request 11). Nothing else on the
relay changes, and no new AWS settings or environment variables are needed. It sends **no email**.

## What it does

Members who use MISMO Link Model Explorer for free today must apply to keep their access. The
subscription is $400 a month, billed annually ($4,800), with deals possible. These routes run the
application form and each company's own portal, where they download their invoice and sign the
subscription agreement.

All four are `POST`, no sign-in, from `resources.mismo.org` only, on project `mismo-link`:

| Route | Called by | What it does |
| --- | --- | --- |
| `/mismo-link/model-explorer/apply` | `resources.mismo.org/mismo-link/model-explorer/` | Saves the application as `apps/MLME-00001` and so on in `data/model-explorer.json`, with a random 32-character portal key. Returns the reference number. |
| `/mismo-link/model-explorer/portal` | `resources.mismo.org/mismo-link/portal/` | Given a portal key, returns what that company's portal shows: their details, invoice details, and whether they've signed and paid. Never the key, the IP address or staff notes. |
| `/mismo-link/model-explorer/invoice` | the portal's Download Invoice | Given a portal key, returns that company's invoice PDF from `data/mefile<number>.json`. |
| `/mismo-link/model-explorer/sign` | the portal's agreement | Given a portal key, saves the signature (name, title, email, typed signature, agreement version, time, IP address) on the application. A second signature never replaces the first. |

Staff attach the Aptify invoice and send the portal link from MISMO Link HQ → Model Explorer, which
already saves through the relay's normal signed-in routes. The emails (new application, portal link,
signed and paid) are sent by MISMO Link's own GitHub job in `mismo-link-data`, not by the relay.

Misuse checks are the same as for the help form:

- the Origin must be the site
- the hidden field must be empty, and at least 3 seconds on the page, for apply and sign
- Turnstile on apply and sign, checked once relay request 13 is live and project mismo-link has `"turnstile": true` (CN-163); until then the pages show the check and the routes accept requests without it, as the help form does today
- 5 applications an hour per address and 60 in all; 60 portal reads an hour per address; 10 signatures an hour per address
- a wrong or archived portal key gets `NOT_FOUND`, and 20 wrong keys in an hour stop that address for the rest of the hour
- 32 kB at most per request; every field checked; the typed signature must match the signer's name

Until the routes are live, the application form gets a 404 and falls back to opening the person's own
email program with the application addressed to link@mismo.org, so nothing is lost in the meantime.

## The change

The base is the relay's current `initiative-hub` `_dev/aws/index.mjs`.

1. Paste `model-explorer-route.mjs` into `index.mjs`, just above the `MISMO LINK HELP DESK` block.
2. Add `'/model-explorer/apply', '/model-explorer/sign'` to `TURNSTILE_ROUTES`.
3. Add these dispatch lines directly above the `/helpdesk/submit` one:

```js
if (method === 'POST' && ME_ROUTES.indexOf(subPath) >= 0) { /* MISMO Link Model Explorer subscriptions, no sign-in */
  if (!proj || proj.key !== ME_PROJECT) return respond(404, { error: 'NOT_FOUND' });
  if (subPath === '/model-explorer/apply') return meApply(event, proj, headers);
  if (subPath === '/model-explorer/portal') return mePortal(event, proj, headers);
  if (subPath === '/model-explorer/invoice') return meInvoice(event, proj, headers);
  return meSign(event, proj, headers);
}
```

4. CORS: the same as `/helpdesk/submit` (origin `https://resources.mismo.org`, header `x-turnstile-token`).
5. Add `test-model-explorer.mjs` to `_dev/aws/` next to it. `node test-model-explorer.mjs` runs 25 checks on
   the routes on their own (stand-ins for `respond`, `parseBody`, `readFile`, `updateRepoJson` and `callerIp`),
   all passing.
6. Deploy as usual.

## Already in place

- `mismo-link` in `_internal/projects.json` → `GitMISMO/mismo-link-data`, writable `data/`
- `data/model-explorer.json` is created by the first application (`updateRepoJson` starts from `{}`)
- Invoice PDFs are kept under 700 kB by MISMO Link HQ, so `readFile` (the contents API, 1 MB) reads them
