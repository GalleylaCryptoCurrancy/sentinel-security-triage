# Contributing

Thanks for looking. Sentinel is small and early; the most useful contributions
right now are concrete ones.

## Good first contributions

- A report text that Sentinel scores obviously wrong (too high or too low) —
  open an issue with the text and the score you expected, and why.
- A missing vulnerability class or exposure signal, with example phrasing.
- Test cases for `src/triage.js` covering phrasing real reporters use.
- Documentation fixes.

## Ground rules

- **Deterministic or it doesn't merge.** Scoring must stay pure functions of
  the report: no model calls, no network, no randomness in `src/triage.js`.
- **Every point explained.** New scoring signals must appear in the `signals`
  list with their points, like the existing ones.
- **Tests required.** `npm test` must pass; new behaviour needs new tests.
- **No silent weight changes.** Changing a class weight or band threshold
  needs a rationale and before/after examples in the pull request
  (see GOVERNANCE.md).
- **Security flaws go private first** — see SECURITY.md, not a public issue.

## Development

```bash
npm install
npm test
```

Node's built-in test runner is used; there is no build step. The Forge/Jira
parts (`src/index.js`, `manifest.yml`) need the Atlassian Forge CLI to deploy,
but the scoring engine and its tests run anywhere Node does.

## Pull requests

Keep them focused: one change, tests included, description explaining the
behaviour before and after. The maintainer reviews everything; response time
may be a few days.
