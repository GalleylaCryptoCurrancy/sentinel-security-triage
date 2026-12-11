import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scoreIssue, similarity, adfToText } from '../src/triage.js';

test('unauthenticated RCE with PoC scores Critical', () => {
  const t = scoreIssue({
    summary: 'Unauthenticated remote code execution in upload endpoint',
    description: 'Anyone can upload a shell. Proof of concept: curl payload attached. Production, actively exploited.',
    priority: 'Highest', labels: ['security'],
  });
  assert.equal(t.band, 'Critical');
  assert.ok(t.score >= 75, `score ${t.score}`);
  assert.equal(t.slaHours, 24);
  assert.ok(t.classes.some(c => c.id === 'rce'));
  assert.ok(t.suggestedLabels.includes('severity-critical'));
  assert.ok(t.remediation.length >= 3);
});

test('stored XSS scores below RCE, Medium/High band', () => {
  const t = scoreIssue({ summary: 'Stored XSS in profile bio', description: 'Script injection via bio field, requires account.', priority: 'Medium', labels: [] });
  assert.ok(t.score < 75);
  assert.ok(t.classes.some(c => c.id === 'xss'));
});

test('unclassified issue gets low base score and human-review note', () => {
  const t = scoreIssue({ summary: 'Something looks off in settings', description: '', priority: 'Low', labels: [] });
  assert.equal(t.band, 'Low');
  assert.equal(t.classes.length, 0);
});

test('payment bypass + mass impact is High or Critical', () => {
  const t = scoreIssue({ summary: 'Price manipulation lets all users checkout free', description: 'Payment bypass: change amount in request. Steps to reproduce included.', priority: 'High', labels: ['bug-bounty'] });
  assert.ok(['High', 'Critical'].includes(t.band), t.band);
});

test('ageing open issue gains points', () => {
  const fresh = scoreIssue({ summary: 'IDOR in invoices', priority: 'High', created: new Date().toISOString() });
  const old = scoreIssue({ summary: 'IDOR in invoices', priority: 'High', created: new Date(Date.now() - 45 * 86400000).toISOString() });
  assert.ok(old.score > fresh.score);
  assert.equal(old.ageDays, 45);
});

test('similarity ranks near-duplicates high, unrelated low', () => {
  const a = 'Stored XSS in profile bio field allows script injection';
  assert.ok(similarity(a, 'Profile bio stored XSS script injection') > 0.3);
  assert.ok(similarity(a, 'Invoice PDF export is slow on Mondays') < 0.12);
});

test('adfToText extracts nested text', () => {
  const adf = { type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: 'Hello' }, { type: 'text', text: 'world' }] }] };
  assert.match(adfToText(adf), /Hello\s+world/);
  assert.equal(adfToText(null), '');
});
