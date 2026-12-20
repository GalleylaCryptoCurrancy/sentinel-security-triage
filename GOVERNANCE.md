# Governance

Sentinel is a small open-source project with a single maintainer.

## Roles

- **Maintainer** — one person (the repository owner), assisted by an AI agent
  for research, drafting, and routine maintenance. Final decisions on scope,
  scoring rules, releases, and security responses rest with the maintainer.
- **Contributors** — anyone who opens an issue or pull request. Contributions
  are reviewed by the maintainer; there is no separate committee.

## Decision-making

- Day-to-day changes (bug fixes, docs, tests) are merged by the maintainer
  after review.
- Changes to scoring weights, vulnerability classes, or severity bands must
  include a rationale in the pull request and updated tests showing the
  before/after effect on representative reports. Scoring behaviour is the
  product; it does not change silently.
- Larger direction changes are discussed in a public issue before work starts.

## Releases

Releases are tagged (`vX.Y.Z`) with honest release notes, including known
limitations. Version numbers follow semantic versioning; while the project is
0.x, minor versions may contain breaking changes, called out in the changelog.

## Security

Security reports follow [SECURITY.md](SECURITY.md) (private reporting first).
The maintainer is the security contact.

## Sustainability

The project currently has no funding and no external users; it is maintained
in the open so its posture (tests, CI, code scanning, dependency updates) can
be inspected by anyone considering relying on it. If that changes, this
document will be updated to say so plainly.
