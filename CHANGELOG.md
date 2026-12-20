# Changelog

## v0.1.0 — 2026-12-20

First tagged release. Honest scope: an early-stage, single-maintainer project
with no external users yet.

### Included
- Deterministic scoring engine (`src/triage.js`): 12 vulnerability classes,
  6 exposure signals, priority/age/label weighting, every point explained.
- Duplicate detection by text similarity; JQL escaping for search terms.
- Atlassian Forge app: 4 actions (triage-issue, find-duplicates,
  queue-report, apply-triage) + Rovo agent prompt, Jira scopes
  `read:jira-work` / `write:jira-work` only.
- 38 unit tests (`npm test`).

### Project posture added in this release
- README reframed around the verification-gate purpose, with blast radius
  stated plainly and no adoption claims.
- SECURITY.md (private vulnerability reporting enabled), GOVERNANCE.md,
  CONTRIBUTING.md, CODE_OF_CONDUCT.md.
- Dependabot alerts + security updates, secret scanning + push protection,
  and CodeQL default setup enabled on the repository.
- CI workflow running the test suite on push and pull request.

### Known limitations
- Scoring is pattern-based English text matching; it ranks and explains, it
  does not verify that a reported bug actually reproduces.
- Not published to npm yet; use from source.
- Forge deployment requires the maintainer's Atlassian site/credentials.
