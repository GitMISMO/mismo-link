# MISMO Link: Data Inventory (CN-485, link-inventory)

Written Dec 12, 2026 under `DATA-RETENTION.md` in GitMISMO/mismo-connections (5 years without activity; 2 years for
email-only contacts). This page changes no data and clears nothing. The data lives in GitMISMO/mismo-link-data
(`data/`); this repository (mismo-link) holds only pages and no personal data.

## What it holds

| File (mismo-link-data/data) | Personal data | Activity here |
|---|---|---|
| `helpdesk.json`, `hdfile<n>.json` | Name, email, company, ticket text, optional screenshot, of each help request | Sending a request, or staff updating the ticket |
| `mailin.json`, `mailin-YYYY-MM.json` | Sender, recipients and cc addresses, subject and body of emails to linksupport@ | Sending an email, or staff filing it |
| `signatures.json`, `sgfile<n>.json` | Signer name, title, email, phone, typed signature, IP address, browser, of each signed MISMO Link agreement | Signing (legal record: outside the rule) |
| `countersign.json`, `csfile<n>.json` | Signer name and email, signed agreement PDFs | Signing, countersigning (legal record: outside the rule) |
| `model-explorer.json`, `mefile<n>.json` | Applicant company, name, email, IP address, the people who need access (name, email), invoice PDFs | Applying, staff updating the application |
| `mismo-money-paid.json` | Order numbers and amounts only (MISMO Money's copy, no names) | None (money record: outside the rule) |
| `partners.json` | Beta partner company, contact name, email, team members, questionnaire answers | Submitting a beta form, or staff updating it |
| `announce.json` | Recipient name, email and company for the 2027 subscription announcement, who added them and when, send results | Being added or emailed by staff |
| `progress.json` | Email, company and who sent or set up each onboarding step | A step being sent or set up |
| `feedback.json` | Name, company and feedback text | Giving feedback, or staff updating it |
| `settings.json` | Names and emails of staff who are notified | Staff changing the setting |
| `emails.json`, `health-report.json`, `page-errors.json` | Email wording and health status only, no personal data | None |

## How long it keeps it today

Everything is kept with no end date. No clean-up job exists. Archived and canceled items are marked, never deleted.

## How many people the rule would clear now

The oldest record in any file is dated Jun 12, 2026, less than 6 months ago, so no one has gone 2 or 5 years without
activity.

- **Cleared by the 5-year rule: 0 people.**
- **Cleared by the 2-year email-only rule: 0 people.** (About 348 people are on the 2027 announcement list, all added Dec 11, 2026.)
- Not covered by the rule whatever their age: signed agreements and their PDFs (`signatures`, `countersign`, the
  `sgfile`/`csfile` files) and money records (`mismo-money-paid.json`, invoice PDFs).
