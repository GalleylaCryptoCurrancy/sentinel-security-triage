import api, { route } from '@forge/api';
import { adfToText, scoreIssue, similarity, searchTerms, escapeJql } from './triage.js';

const FIELDS = 'summary,description,priority,labels,status,created,issuetype,project,reporter,assignee,components';

async function getIssue(issueKey) {
  const res = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}?fields=${FIELDS}`);
  if (!res.ok) throw new Error(`Jira returned ${res.status} for issue ${issueKey}. Check the key and that Sentinel is installed on this site.`);
  return res.json();
}

function issueText(issue) {
  return {
    summary: issue.fields?.summary || '',
    description: adfToText(issue.fields?.description),
    priority: issue.fields?.priority?.name || '',
    labels: issue.fields?.labels || [],
    created: issue.fields?.created || null,
  };
}

function report(issue, t) {
  return {
    issueKey: issue.key,
    summary: issue.fields?.summary,
    status: issue.fields?.status?.name,
    priority: issue.fields?.priority?.name,
    riskScore: t.score,
    severity: t.band,
    recommendedSlaHours: t.slaHours,
    ageDays: t.ageDays,
    vulnerabilityClasses: t.classes.map(c => c.label),
    whyThisScore: t.signals,
    suggestedLabels: t.suggestedLabels,
    remediationChecklist: t.remediation.length ? t.remediation : ['Classify the vulnerability with a human reviewer, then re-run triage.'],
  };
}

export async function triageIssue(payload) {
  const issue = await getIssue(String(payload.issueKey || '').trim().toUpperCase());
  return report(issue, scoreIssue(issueText(issue)));
}

export async function findDuplicates(payload) {
  const key = String(payload.issueKey || '').trim().toUpperCase();
  const issue = await getIssue(key);
  const project = issue.fields?.project?.key;
  const terms = searchTerms(issue.fields?.summary || '');
  if (!terms.length) return { issueKey: key, candidates: [], note: 'Summary has no searchable terms.' };
  // Fetch the project's security queue and rank locally: deterministic and
  // independent of Jira text-index behaviour for app actors.
  const jql = `project = "${escapeJql(project)}" AND key != "${escapeJql(key)}" AND (labels in (security, vulnerability, pentest, bug-bounty) OR issuetype in (Bug, Vulnerability, Security)) ORDER BY updated DESC`;
  const res = await api.asApp().requestJira(route`/rest/api/3/search/jql`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jql, maxResults: 50, fields: ['summary', 'description', 'status', 'priority', 'created'] }),
  });
  if (!res.ok) throw new Error(`Jira search returned ${res.status}.`);
  const data = await res.json();
  const base = `${issue.fields?.summary || ''} ${adfToText(issue.fields?.description)}`;
  const candidates = (data.issues || [])
    .map(i => ({ issueKey: i.key, summary: i.fields?.summary, status: i.fields?.status?.name, priority: i.fields?.priority?.name, similarity: similarity(base, `${i.fields?.summary || ''} ${adfToText(i.fields?.description)}`) }))
    .filter(c => c.similarity >= 0.1)
    .sort((a, b) => b.similarity - a.similarity)
    .slice(0, 8);
  return { issueKey: key, searchedTerms: terms, candidates, verdict: candidates.length && candidates[0].similarity >= 0.25 ? 'Likely duplicate — review the top candidate before assigning work.' : candidates.length ? 'Possible relatives — worth a quick human check.' : 'No likely duplicates found in this project.' };
}

export async function queueReport(payload) {
  const project = String(payload.projectKey || '').trim().toUpperCase();
  const jql = `project = "${escapeJql(project)}" AND statusCategory != Done AND (labels in (security, vulnerability, pentest, bug-bounty) OR issuetype in (Bug, Vulnerability, Security)) ORDER BY priority DESC, created ASC`;
  const res = await api.asApp().requestJira(route`/rest/api/3/search/jql`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jql, maxResults: 50, fields: ['summary', 'description', 'priority', 'labels', 'status', 'created'] }),
  });
  if (!res.ok) throw new Error(`Jira search returned ${res.status} for project ${project}.`);
  const data = await res.json();
  const scored = (data.issues || []).map(i => {
    const t = scoreIssue(issueText(i));
    return { issueKey: i.key, summary: i.fields?.summary, status: i.fields?.status?.name, riskScore: t.score, severity: t.band, ageDays: t.ageDays, recommendedSlaHours: t.slaHours, classes: t.classes.map(c => c.label) };
  }).sort((a, b) => b.riskScore - a.riskScore);
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const s of scored) counts[s.severity]++;
  return { projectKey: project, openSecurityIssues: scored.length, severityCounts: counts, topRisks: scored.slice(0, 10), note: scored.length ? 'Fix order = topRisks order. Anything Critical older than its SLA should be escalated today.' : 'No open security-labelled issues found. Label incoming reports with "security" so Sentinel can rank them.' };
}

function adfReport(issue, t) {
  const lines = [
    `Sentinel triage — risk score ${t.score}/100 (${t.band}), recommended SLA ${t.slaHours}h.`,
    `Vulnerability classes: ${t.classes.map(c => c.label).join(', ') || 'unclassified — needs human review'}.`,
    'Why this score:',
    ...t.signals.map(s => `• ${s.signal} (+${s.points})`),
    'Remediation checklist:',
    ...(t.remediation.length ? t.remediation.map(r => `• ${r}`) : ['• Classify with a human reviewer, then re-run triage.']),
    'Generated by Sentinel (deterministic scoring; a human still owns the final severity call).',
  ];
  return { type: 'doc', version: 1, content: lines.map(text => ({ type: 'paragraph', content: [{ type: 'text', text }] })) };
}

export async function applyTriage(payload) {
  const key = String(payload.issueKey || '').trim().toUpperCase();
  const issue = await getIssue(key);
  const t = scoreIssue(issueText(issue));
  const labels = [...new Set([...(issue.fields?.labels || []), ...t.suggestedLabels])];
  const upd = await api.asApp().requestJira(route`/rest/api/3/issue/${key}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ fields: { labels } }),
  });
  if (!upd.ok) throw new Error(`Could not update labels on ${key} (Jira ${upd.status}).`);
  const com = await api.asApp().requestJira(route`/rest/api/3/issue/${key}/comment`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ body: adfReport(issue, t) }),
  });
  if (!com.ok) throw new Error(`Labels applied, but comment failed on ${key} (Jira ${com.status}).`);
  return { ...report(issue, t), applied: { labels, commentPosted: true } };
}

const DEMO_ISSUES = [
  { summary: 'Unauthenticated SQL injection in login endpoint allows auth bypass', priority: 'Highest',
    description: 'The login form concatenates user input into the query. Proof of concept: curl payload with union select returns an admin session without logging in. Production, internet-facing.' },
  { summary: 'Stored XSS in profile bio field', priority: 'Medium',
    description: 'Script injection via the bio field executes for anyone viewing the profile. Requires an account to plant the payload.' },
  { summary: 'IDOR in invoices: access another user account records', priority: 'High',
    description: 'Changing the invoice id in the URL returns other users data. Broken access control, no ownership check on the server.' },
  { summary: 'SQL injection in login form bypasses authentication', priority: 'High',
    description: 'Duplicate report of the login SQL injection: union select payload, unauthenticated access to admin.' },
  { summary: 'Missing rate limiting on password reset', priority: 'Low',
    description: 'Password reset endpoint accepts unlimited requests; brute force is possible but slow. No proof of concept yet.' },
];

export async function seedDemo(payload) {
  const project = String(payload.projectKey || '').trim().toUpperCase();
  if (!project) throw new Error('Give me a project key to seed demo issues into, for example SEC.');
  const created = [];
  for (const d of DEMO_ISSUES) {
    const res = await api.asApp().requestJira(route`/rest/api/3/issue`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fields: {
        project: { key: project },
        summary: d.summary,
        issuetype: { name: 'Bug' },
        priority: { name: d.priority },
        labels: ['security', 'sentinel-demo'],
        description: { type: 'doc', version: 1, content: [{ type: 'paragraph', content: [{ type: 'text', text: d.description }] }] },
      } }),
    });
    if (!res.ok) throw new Error(`Could not create demo issue in ${project} (Jira ${res.status}). Check the project key exists and Sentinel can write to it.`);
    const data = await res.json();
    created.push({ issueKey: data.key, summary: d.summary });
  }
  return { projectKey: project, created, nextStep: `Ask me "What should we fix first in project ${project}?" or triage ${created[0].issueKey}.` };
}
