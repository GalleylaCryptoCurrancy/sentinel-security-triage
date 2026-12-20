# Sentinel — a verification gate for AI-agent security findings

AI agents now file security reports faster than humans can read them. Some are
real. Some are hallucinated severity, invented endpoints, or duplicates dressed
up as criticals. Maintainers pay for both mistakes: chase a fake report and you
burn triage hours; dismiss a real one buried in noise and the bug ships.

Sentinel is a small, deterministic triage layer that sits **between an
AI-agent security finding and the maintainer who has to act on it**. It scores
a report from transparent, testable rules — vulnerability class, exposure
signals, proof-of-concept presence, priority, age — and explains every point.
Same report in, same score out, every time. No model decides severity; a human
still owns the final call, Sentinel makes that call fast and consistent.

> **Status, honestly:** early-stage project (v0.1.0), maintained by one person.
> It has no external users yet and makes no adoption claims. The scoring engine
> is unit-tested (38 tests) and the Jira integration runs on Atlassian Forge.
> If you try it and something breaks, an issue is genuinely welcome.

![Sentinel triage report](docs/triage.png)

## Why a gate, and why deterministic?

An LLM is good at conversation and bad at being a severity oracle: ask twice,
get two answers, neither auditable. Sentinel splits the job:

- **Conversation** (optional): an Atlassian Rovo agent in Jira chat, or any
  caller that can hand Sentinel a report.
- **Judgment**: pure functions in [`src/triage.js`](src/triage.js) — 12
  vulnerability classes (RCE, auth bypass, IDOR/access control, SQLi, SSRF,
  XSS, data exposure, payment integrity, CSRF, DoS, crypto, unsafe upload),
  6 exposure signals (unauthenticated reachability, actively exploited,
  working PoC attached, mass impact, …), priority/age/label weighting.
  Every point in the 0–100 score is listed with the signal that earned it.

A finding with no matched class is not dropped — it is scored low and flagged
"needs human classification". The gate ranks and explains; it never silently
discards.

## Blast radius, stated plainly

A triage gate is itself a security surface, in both directions:

- **Gate leaks** → maintainers drown in inflated or duplicate agent reports,
  real bugs sink in the noise, and reporters learn that volume beats accuracy.
- **Gate is compromised or systematically wrong** → genuine findings get
  scored down and suppressed before a human ever sees them.

That is why the scoring is deterministic and inspectable rather than a model
call: a maintainer can read exactly why a report scored 82, disagree with a
specific rule, and change it. See [SECURITY.md](SECURITY.md) for how to report
a flaw in Sentinel itself, including scoring manipulation.

## What it does today

In Jira (Forge + Rovo agent, scopes `read:jira-work` / `write:jira-work` only,
no external servers, no API keys, no data leaves Atlassian):

- **"Triage SEC-123"** → risk score 0–100, severity band, recommended SLA,
  classes detected, the exact signals behind the score, suggested labels, and
  a remediation checklist for the detected class.
- **"Is SEC-123 a duplicate?"** → ranks likely duplicates in the same project
  by text similarity, with a verdict.
- **"What do we fix first in SEC?"** → ranks the open security queue by risk,
  with severity counts and a top-10 fix order.
- **"Apply triage to SEC-123"** → writes severity/class labels and posts the
  full report as an issue comment — an audit trail where the work happens.

![Ranked security queue](docs/queue.png)

As a library, the engine has no Forge dependency:

```js
import { scoreIssue, similarity } from './src/triage.js';

const result = scoreIssue({
  summary: 'Unauthenticated remote code execution in upload endpoint',
  description: 'Anyone can upload a shell. Proof of concept: curl ...',
  priority: 'Highest',
  labels: ['security'],
});
// result.score, result.band, result.slaHours,
// result.classes, result.signals (every point explained),
// result.suggestedLabels, result.remediation
```

## Where the rules came from

The class weights, exposure signals, and "explain every point" discipline come
from hands-on bug-bounty triage practice: reproduction first, severity claims
checked against evidence, duplicates killed early, and a negative control —
a report that cannot say how it was verified does not get filed as critical.
Sentinel encodes that discipline so an agent's finding has to earn its band.

## Architecture

```
Report (agent / human / Jira issue)
        │
        ▼
  src/triage.js — deterministic scoring, duplicate similarity (pure, tested)
        │
        ├──► Forge actions (triage-issue, find-duplicates,
        │    queue-report, apply-triage) ──► Jira REST API
        └──► Rovo agent prompt (conversation only, no judgment)
```

## Develop

```bash
npm install
npm test          # 38 unit tests, node:test, no network
forge deploy      # Jira/Forge deployment (optional)
```

## Project documents

- [SECURITY.md](SECURITY.md) — reporting a vulnerability in Sentinel
- [GOVERNANCE.md](GOVERNANCE.md) — who decides what
- [CONTRIBUTING.md](CONTRIBUTING.md) — how to help
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- [PRIVACY.md](PRIVACY.md) — data handling for the Jira app
- [CHANGELOG.md](CHANGELOG.md)

## License

MIT — see [LICENSE](LICENSE).
