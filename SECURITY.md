# Security Policy

## Supported versions

Sentinel is early-stage (0.x). Only the latest release on `main` receives
security fixes.

| Version | Supported |
| ------- | --------- |
| 0.1.x   | ✅        |
| < 0.1   | ❌        |

## Reporting a vulnerability

Please report privately — do not open a public issue for a security flaw.

**Preferred:** GitHub private vulnerability reporting for this repository
(Security tab → "Report a vulnerability"). It is enabled on this repo.

If you cannot use GitHub's private reporting, open a regular issue asking for
a private contact channel *without* including vulnerability details, and the
maintainer will arrange one.

## What counts as a security issue here

Sentinel is a triage gate, so its security surface includes more than classic
code flaws:

- **Scoring manipulation** — crafted report text that reliably inflates a
  trivial finding to Critical, or deflates a genuine critical finding to Low.
- **Suppression paths** — inputs that make a real finding disappear from the
  ranked queue or be mislabelled as a duplicate.
- **Injection** — report text that escapes into JQL, labels, or issue comments
  in a way that alters queries or misleads readers.
- **Scope/permission issues** — the Forge app requesting or using more than
  its declared `read:jira-work` / `write:jira-work` scopes.
- Classic dependency or code vulnerabilities in this repository.

## What to expect

- Acknowledgement within 7 days (single maintainer; please be patient).
- A fix or a written explanation of why the behaviour is intended.
- Credit in the release notes if you want it; anonymity if you prefer.

Please do not test against Jira sites you do not own. A local reproduction
against `src/triage.js` (`npm test`, or a small script calling `scoreIssue`)
is ideal evidence.
