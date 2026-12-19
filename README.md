# Sentinel — AI Security Triage Agent for Jira

**Codegeist 2026 entry** · Category: Apps for Software Teams · Bonus: Best Agents (Rovo)

Security teams drown in vulnerability reports that arrive with wildly inconsistent severity claims. Sentinel is a Rovo agent that turns a raw Jira security report into a defensible fix order in one chat message — with zero configuration and zero external API keys.

![Sentinel triage report in Rovo Chat](docs/triage.png)

## What it does

Ask Sentinel in Rovo Chat:

- **"Triage SEC-123"** → deterministic risk score (0–100), severity band, recommended SLA, vulnerability classes detected (RCE, auth bypass, IDOR, SQLi, SSRF, XSS, data exposure, payment integrity, CSRF, DoS, crypto, unsafe upload), the exact signals behind the score, suggested labels, and a remediation checklist for the detected class.
- **"Is SEC-123 a duplicate?"** → searches the same project and ranks likely duplicate reports by text similarity, with a verdict.
- **"What do we fix first in SEC?"** → ranks the whole open security queue by risk, with severity counts and a top-10 fix order.
- **"Apply triage to SEC-123"** → writes severity/class labels and posts the full triage report as an issue comment — an audit trail where the work happens.

![Ranked security queue](docs/queue.png)

## Why deterministic scoring under an LLM agent?

The LLM (Rovo, built into Atlassian) handles conversation; Sentinel's Forge actions handle judgment. Scores come from transparent, testable rules over the issue's real fields — same issue, same score, every time, with every point explained. No hallucinated severities, no external model keys for judges or customers to configure. A human still owns the final severity call; Sentinel makes that call fast and consistent.

![Labels and audit comment written back to the issue](docs/audit-trail.png)

## Architecture

```
Rovo Chat ──► rovo:agent (prompt + conversation starters)
                  │ invokes
                  ▼
        4 Forge actions (deterministic, unit-tested)
        ├─ triage-issue    risk score 0–100 + signals + checklist
        ├─ find-duplicates similarity-ranked duplicate candidates
        ├─ queue-report    whole security queue, ranked fix order
        └─ apply-triage    labels + audit comment written to Jira
                  │
                  ▼
        Jira REST API (read:jira-work / write:jira-work only)
        Runs on Atlassian — no external servers, no API keys,
        no data leaves Atlassian.
```

## How it works

- `rovo:agent` module with a focused triage prompt and conversation starters.
- Four Forge `action` modules (`triage-issue`, `find-duplicates`, `queue-report`, `apply-triage`) implemented as Forge functions calling the Jira REST API as the app (`read:jira-work`, `write:jira-work` scopes only).
- Scoring engine in `src/triage.js`: 12 vulnerability classes, 6 exposure signals, priority/age/label weighting — pure functions with unit tests (`npm test`, 38/38 passing).

## Try it (judges)

1. Install Sentinel from the installation link on our Devpost submission (admin consent for the two Jira scopes above).
2. Make sure Rovo is activated on your site, then open Rovo Chat and pick **Sentinel Security Triage**.
3. Create or pick a security-flavoured issue (e.g. summary: *"Unauthenticated remote code execution in upload endpoint"*, label: `security`).
4. Ask: *"Triage \<ISSUE-KEY\>"*, *"Is \<ISSUE-KEY\> a duplicate?"*, *"What should we fix first in \<PROJECT\>?"*, then *"Apply triage to \<ISSUE-KEY\>"* and open the issue to see the labels + comment.

No configuration, no API keys, no external services.

## Develop

```bash
npm install
npm test
forge deploy
forge install --demo-site   # or: forge install
```

## License

MIT
