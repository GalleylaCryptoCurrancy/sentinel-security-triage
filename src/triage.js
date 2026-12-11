// Sentinel deterministic risk scoring — pure functions, no Forge imports (unit-testable).

export const VULN_CLASSES = [
  { id: 'rce', label: 'Remote code execution', weight: 34, slaHours: 24,
    patterns: [/remote code execution/i, /\brce\b/i, /command injection/i, /code injection/i, /arbitrary code/i, /shell upload/i],
    remediation: ['Disable/isolate the vulnerable endpoint or feature flag immediately', 'Audit process execution logs for exploitation since deployment', 'Replace string-built commands with parameterized APIs / allowlists', 'Add regression test with the reported payload'] },
  { id: 'auth-bypass', label: 'Authentication bypass', weight: 32, slaHours: 24,
    patterns: [/auth(entication)? bypass/i, /bypass(es|ing)? (login|auth)/i, /unauthenticated (access|admin|endpoint)/i, /without (logging in|authentication)/i, /session fixation/i, /token forgery/i, /jwt (none|alg|forg)/i],
    remediation: ['Force re-authentication / revoke sessions for affected accounts', 'Add server-side auth check on every affected route (deny by default)', 'Review access logs for unauthenticated hits on the endpoint', 'Add negative tests: no token, expired token, tampered token'] },
  { id: 'priv-esc', label: 'Privilege escalation / broken access control', weight: 28, slaHours: 48,
    patterns: [/privilege escalation/i, /\bidor\b/i, /insecure direct object/i, /broken access control/i, /horizontal(ly)? (access|escalation)/i, /other users?' (data|account|records)/i, /access (another|any) (user|account|tenant)/i, /tenant (isolation|escape|cross)/i],
    remediation: ['Enforce object-level authorization on the server for every read/write', 'Scope queries by the authenticated principal, never by client-supplied ids alone', 'Audit for cross-account access in logs', 'Add two-account regression tests (A must never read B)'] },
  { id: 'sqli', label: 'SQL / NoSQL injection', weight: 30, slaHours: 24,
    patterns: [/sql injection/i, /\bsqli\b/i, /nosql injection/i, /union select/i, /injection in (the )?(search|query|filter)/i],
    remediation: ['Switch to parameterized queries / prepared statements everywhere', 'Rotate DB credentials if data access is confirmed', 'Check DB logs for extraction patterns', 'Add injection payloads to the test suite'] },
  { id: 'ssrf', label: 'SSRF', weight: 26, slaHours: 48,
    patterns: [/\bssrf\b/i, /server[- ]side request forgery/i, /metadata (endpoint|service|169\.254)/i, /internal (service|endpoint) (access|reachable)/i],
    remediation: ['Allowlist outbound hosts; block private/link-local ranges incl. cloud metadata', 'Disable redirects to non-allowlisted hosts', 'Review egress logs for internal destinations', 'Add tests with metadata IP and redirect chains'] },
  { id: 'xss', label: 'Cross-site scripting (XSS)', weight: 20, slaHours: 72,
    patterns: [/\bxss\b/i, /cross[- ]site scripting/i, /stored (script|payload)/i, /script injection/i, /dom[- ]based/i],
    remediation: ['Context-aware output encoding; render user content as text by default', 'Deploy/strengthen Content-Security-Policy', 'Purge stored payloads from existing content', 'Add stored + reflected payload regression tests'] },
  { id: 'data-exposure', label: 'Sensitive data exposure', weight: 26, slaHours: 48,
    patterns: [/data (leak|exposure|breach)/i, /\bpii\b/i, /personal data (exposed|leaked|visible)/i, /passwords? (in plain|plaintext|exposed|leaked)/i, /api keys? (exposed|leaked|in (the )?(repo|client|bundle))/i, /secret(s)? (exposed|leaked|committed)/i, /public(ly)? (accessible|exposed) (bucket|database|backup)/i],
    remediation: ['Revoke/rotate exposed secrets immediately', 'Restrict access and purge public copies/caches', 'Assess notification obligations with security/legal', 'Add secret-scanning + exposure checks to CI'] },
  { id: 'payment', label: 'Payment / financial integrity', weight: 28, slaHours: 24,
    patterns: [/payment (bypass|manipulation|tampering)/i, /price (manipulation|tampering)/i, /free (checkout|order|subscription)/i, /refund (abuse|fraud|loop)/i, /double[- ]spend/i, /balance (manipulation|inflation)/i, /coupon (abuse|stacking)/i],
    remediation: ['Recompute amounts server-side from trusted catalog data', 'Make payment operations idempotent', 'Reconcile affected orders/refunds', 'Add tamper tests (amount, currency, quantity, replay)'] },
  { id: 'csrf', label: 'CSRF', weight: 16, slaHours: 120,
    patterns: [/\bcsrf\b/i, /cross[- ]site request forgery/i],
    remediation: ['Anti-CSRF tokens on state-changing requests', 'SameSite=Lax/Strict session cookies', 'Verify Origin/Referer as defense in depth'] },
  { id: 'dos', label: 'Denial of service', weight: 16, slaHours: 120,
    patterns: [/denial of service/i, /\bdos\b/i, /resource exhaustion/i, /crash(es)? the (server|service|app)/i, /unbounded (upload|query|pagination)/i],
    remediation: ['Rate-limit and cap payload/query sizes', 'Add timeouts and circuit breakers on expensive paths', 'Load-test the reported vector'] },
  { id: 'crypto', label: 'Cryptography weakness', weight: 18, slaHours: 120,
    patterns: [/weak (hash|crypto|encryption)/i, /\bmd5\b/i, /\bsha1\b/i, /hardcoded (key|password|secret)/i, /predictable (token|random|session)/i, /insecure random/i],
    remediation: ['Migrate to vetted algorithms (Argon2/bcrypt, AES-GCM, CSPRNG)', 'Rotate affected keys/tokens', 'Plan re-hash/re-encrypt migration for stored data'] },
  { id: 'upload', label: 'Unsafe file upload', weight: 24, slaHours: 48,
    patterns: [/file upload/i, /upload(ing)? (a )?(shell|executable|php|jsp|aspx)/i, /path traversal/i, /\.\.\//, /directory traversal/i],
    remediation: ['Allowlist extensions + verify content type server-side', 'Store uploads outside web root with random names', 'Canonicalize paths and confine to the upload directory'] },
];

const EXPOSURE = [
  { id: 'unauthenticated', label: 'Reachable without authentication', points: 14, patterns: [/unauthenticated/i, /without (an )?account/i, /no (login|auth) (required|needed)/i, /public(ly)? (accessible|endpoint|facing)/i, /anyone can/i] },
  { id: 'internet-facing', label: 'Internet-facing / production', points: 8, patterns: [/production/i, /live (site|environment|system)/i, /internet[- ]facing/i, /in the wild/i, /actively exploited/i] },
  { id: 'actively-exploited', label: 'Exploitation observed', points: 16, patterns: [/actively exploited/i, /exploitation (observed|detected|in progress)/i, /attackers? (are|is) (using|exploiting)/i, /seen in (the )?logs/i] },
  { id: 'poc', label: 'Working proof of concept attached', points: 8, patterns: [/proof of concept/i, /\bpoc\b/i, /steps to reproduce/i, /curl /i, /payload:/i, /reproduce[sd]?:/i] },
  { id: 'mass-impact', label: 'Mass / all-users impact', points: 10, patterns: [/all users/i, /every (user|account|customer)/i, /mass (assignment|extraction|account)/i, /entire (database|user base)/i, /bulk (export|download)/i] },
  { id: 'admin', label: 'Admin / privileged surface', points: 8, patterns: [/admin (panel|account|endpoint|access)/i, /as an admin/i, /superuser/i, /root access/i] },
];

const PRIORITY_POINTS = { highest: 10, high: 7, medium: 4, low: 1, lowest: 0 };

export function adfToText(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  let out = '';
  if (node.type === 'text' && node.text) out += node.text + ' ';
  if (Array.isArray(node.content)) for (const c of node.content) out += adfToText(c);
  return out;
}

export function scoreIssue({ summary = '', description = '', priority = '', labels = [], created = null, now = Date.now() } = {}) {
  const text = `${summary}\n${description}`;
  const classes = VULN_CLASSES.filter(c => c.patterns.some(p => p.test(text)));
  const exposure = EXPOSURE.filter(e => e.patterns.some(p => p.test(text)));
  let score = 0;
  const signals = [];
  if (classes.length) {
    const top = Math.max(...classes.map(c => c.weight));
    score += top;
    signals.push({ signal: `Vulnerability class: ${classes.map(c => c.label).join(', ')}`, points: top });
    if (classes.length > 1) { const extra = Math.min(10, (classes.length - 1) * 5); score += extra; signals.push({ signal: 'Multiple vulnerability classes', points: extra }); }
  } else {
    score += 8;
    signals.push({ signal: 'No known vulnerability class matched (needs human classification)', points: 8 });
  }
  for (const e of exposure) { score += e.points; signals.push({ signal: e.label, points: e.points }); }
  const pp = PRIORITY_POINTS[String(priority).toLowerCase()] ?? 3;
  score += pp; signals.push({ signal: `Jira priority: ${priority || 'unset'}`, points: pp });
  if ((labels || []).some(l => /security|vuln|pentest|bug-bounty/i.test(l))) { score += 4; signals.push({ signal: 'Security-labelled', points: 4 }); }
  let ageDays = null;
  if (created) {
    ageDays = Math.max(0, Math.floor((now - new Date(created).getTime()) / 86400000));
    if (ageDays >= 30) { score += 6; signals.push({ signal: `Open ${ageDays} days (ageing risk)`, points: 6 }); }
    else if (ageDays >= 7) { score += 3; signals.push({ signal: `Open ${ageDays} days`, points: 3 }); }
  }
  score = Math.min(100, score);
  const band = score >= 75 ? 'Critical' : score >= 55 ? 'High' : score >= 35 ? 'Medium' : 'Low';
  const slaHours = classes.length ? Math.min(...classes.map(c => c.slaHours)) : (band === 'Critical' ? 24 : band === 'High' ? 72 : band === 'Medium' ? 168 : 720);
  const suggestedLabels = ['sentinel-triaged', `severity-${band.toLowerCase()}`, ...classes.map(c => `vuln-${c.id}`)];
  const remediation = [...new Set(classes.flatMap(c => c.remediation))];
  return { score, band, slaHours, ageDays, classes: classes.map(c => ({ id: c.id, label: c.label })), signals, suggestedLabels, remediation };
}

const STOP = new Set('the a an and or of to in on for with is are be can when this that from user users issue bug error page app'.split(' '));
export function tokens(s = '') {
  return new Set(String(s).toLowerCase().replace(/[^a-z0-9\s-]/g, ' ').split(/\s+/).filter(w => w.length > 2 && !STOP.has(w)));
}
export function similarity(a, b) {
  const A = tokens(a), B = tokens(b);
  if (!A.size || !B.size) return 0;
  let inter = 0; for (const w of A) if (B.has(w)) inter++;
  return Math.round((inter / (A.size + B.size - inter)) * 100) / 100;
}
export function searchTerms(summary = '', max = 6) {
  return [...tokens(summary)].slice(0, max);
}
export function escapeJql(s = '') { return String(s).replace(/["\\]/g, ' ').trim(); }
