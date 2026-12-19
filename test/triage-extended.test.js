import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scoreIssue, similarity, tokens, searchTerms, escapeJql, adfToText, VULN_CLASSES } from '../src/triage.js';

// One detection test per vulnerability class (12 classes).
const CLASS_CASES = [
  ['rce', 'Command injection in report exporter'],
  ['auth-bypass', 'Login bypass via token forgery'],
  ['priv-esc', 'IDOR: access another user account records'],
  ['sqli', 'SQL injection in search filter, union select works'],
  ['ssrf', 'SSRF reaches cloud metadata endpoint 169.254.169.254'],
  ['xss', 'Reflected XSS in search results page'],
  ['data-exposure', 'API keys exposed in client bundle'],
  ['payment', 'Coupon stacking enables free checkout'],
  ['csrf', 'CSRF on email change form'],
  ['dos', 'Unbounded upload causes resource exhaustion'],
  ['crypto', 'Passwords hashed with MD5, predictable token generation'],
  ['upload', 'Path traversal in file upload filename'],
];
for (const [id, summary] of CLASS_CASES) {
  test(`detects class ${id}`, () => {
    const t = scoreIssue({ summary, priority: 'Medium' });
    assert.ok(t.classes.some(c => c.id === id), JSON.stringify(t.classes));
    assert.ok(t.suggestedLabels.includes(`vuln-${id}`));
    assert.ok(t.remediation.length >= 3);
  });
}

test('catalogue has 12 classes each with remediation and SLA', () => {
  assert.equal(VULN_CLASSES.length, 12);
  for (const c of VULN_CLASSES) {
    assert.ok(c.weight > 0 && c.slaHours > 0 && c.remediation.length >= 3, c.id);
  }
});

test('score is capped at 100', () => {
  const t = scoreIssue({
    summary: 'Unauthenticated RCE, SQL injection, auth bypass, all users, admin panel',
    description: 'Production, actively exploited, proof of concept: curl payload. Anyone can get root access, entire database.',
    priority: 'Highest', labels: ['security'],
    created: new Date(Date.now() - 90 * 86400000).toISOString(),
  });
  assert.equal(t.score, 100);
  assert.equal(t.band, 'Critical');
});

test('deterministic: same input, same output', () => {
  const input = { summary: 'Stored XSS in profile bio', description: 'Script injection', priority: 'High', labels: ['security'] };
  assert.deepEqual(scoreIssue(input), scoreIssue(input));
});

test('SLA follows the strictest matched class', () => {
  const t = scoreIssue({ summary: 'CSRF and SQL injection in admin panel', priority: 'High' });
  assert.equal(t.slaHours, 24); // sqli 24h beats csrf 120h
});

test('unclassified SLA scales with band', () => {
  const t = scoreIssue({ summary: 'Odd behaviour in settings', priority: 'Lowest' });
  assert.equal(t.band, 'Low');
  assert.equal(t.slaHours, 720);
});

test('exposure signals stack and are explained', () => {
  const t = scoreIssue({ summary: 'SSRF in webhook tester', description: 'Unauthenticated, production, proof of concept attached', priority: 'High' });
  const names = t.signals.map(s => s.signal).join(' | ');
  assert.match(names, /without authentication/);
  assert.match(names, /Internet-facing/);
  assert.match(names, /proof of concept/i);
  const explained = t.signals.reduce((a, s) => a + s.points, 0);
  assert.ok(explained >= t.score); // cap may trim, never invent
});

test('priority weighting is monotonic', () => {
  const base = { summary: 'Stored XSS in comments' };
  const scores = ['Lowest', 'Low', 'Medium', 'High', 'Highest'].map(p => scoreIssue({ ...base, priority: p }).score);
  for (let i = 1; i < scores.length; i++) assert.ok(scores[i] > scores[i - 1], scores.join(','));
});

test('unknown priority falls back safely', () => {
  const t = scoreIssue({ summary: 'Stored XSS in comments', priority: 'Banana' });
  assert.ok(t.score > 0 && t.score <= 100);
});

test('security label adds points, other labels do not', () => {
  const a = scoreIssue({ summary: 'IDOR in invoices', priority: 'High', labels: [] });
  const b = scoreIssue({ summary: 'IDOR in invoices', priority: 'High', labels: ['security'] });
  const c = scoreIssue({ summary: 'IDOR in invoices', priority: 'High', labels: ['frontend'] });
  assert.equal(b.score, a.score + 4);
  assert.equal(c.score, a.score);
});

test('age tiers: 7d and 30d thresholds', () => {
  const mk = d => scoreIssue({ summary: 'IDOR in invoices', priority: 'High', created: new Date(Date.now() - d * 86400000).toISOString() });
  assert.equal(mk(6).score, mk(0).score);
  assert.equal(mk(7).score, mk(0).score + 3);
  assert.equal(mk(30).score, mk(0).score + 6);
});

test('future created date does not go negative', () => {
  const t = scoreIssue({ summary: 'IDOR in invoices', created: new Date(Date.now() + 86400000).toISOString() });
  assert.equal(t.ageDays, 0);
});

test('empty input does not throw', () => {
  const t = scoreIssue();
  assert.ok(t.score >= 0 && t.band === 'Low');
  assert.equal(t.classes.length, 0);
});

test('similarity is symmetric and bounded', () => {
  const a = 'SQL injection in login endpoint allows auth bypass';
  const b = 'SQL injection in login form bypasses authentication';
  assert.equal(similarity(a, b), similarity(b, a));
  assert.ok(similarity(a, b) > 0.1 && similarity(a, b) <= 1);
  assert.equal(similarity(a, a), 1);
  assert.equal(similarity('', a), 0);
});

test('tokens drop stopwords and punctuation', () => {
  const t = tokens('The user can access the page!');
  assert.ok(!t.has('the') && !t.has('user') && t.has('access'));
});

test('searchTerms caps at max and keeps order', () => {
  const terms = searchTerms('alpha bravo charlie delta echo foxtrot golf hotel');
  assert.equal(terms.length, 6);
  assert.equal(terms[0], 'alpha');
});

test('escapeJql strips quotes and backslashes', () => {
  assert.equal(escapeJql('SEC"OPS\\165'), 'SEC OPS 165');
  assert.equal(escapeJql(), '');
});

test('adfToText handles strings and deep nesting', () => {
  assert.equal(adfToText('plain'), 'plain');
  const adf = { content: [{ content: [{ type: 'text', text: 'deep' }] }] };
  assert.match(adfToText(adf), /deep/);
  assert.equal(adfToText(undefined), '');
});

test('remediation is deduplicated across classes', () => {
  const t = scoreIssue({ summary: 'SQL injection and auth bypass in login', priority: 'Highest' });
  assert.equal(new Set(t.remediation).size, t.remediation.length);
});

test('suggested labels always include sentinel-triaged + severity', () => {
  const t = scoreIssue({ summary: 'Something odd', priority: 'Low' });
  assert.ok(t.suggestedLabels.includes('sentinel-triaged'));
  assert.ok(t.suggestedLabels.some(l => l.startsWith('severity-')));
});
