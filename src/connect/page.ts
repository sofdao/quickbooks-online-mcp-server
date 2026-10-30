/**
 * HTML for the self-serve connect page: the place where a user signs in to
 * Intuit once per QuickBooks company and sees which companies are connected.
 */

export type ConnectPageCompany = {
  slug: string;
  name: string;
  realm_id: string;
  status: string;
  last_error: string | null;
  last_refreshed_at: string | null;
  updated_at: string;
};

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Users should not have to read HTTP status codes. */
function friendlyError(raw: string | null): string {
  if (!raw) return 'The QuickBooks authorization no longer works.';
  if (/status code 40[01]|invalid_grant|expired|revoked/i.test(raw)) {
    return 'QuickBooks no longer accepts the saved authorization (it expired or was revoked). Reconnect to continue.';
  }
  return raw;
}

function formatDate(iso: string | null): string | null {
  if (!iso) return null;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return null;
  return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric', timeZone: 'UTC' });
}

const STYLES = `
:root{--bg:#f5f6f8;--card:#ffffff;--text:#111827;--muted:#6b7280;--line:#e5e7eb;--primary:#2ca01c;--ok:#15803d;--ok-bg:#dcfce7;--warn:#b45309;--warn-bg:#fef3c7;--err:#b91c1c;--err-bg:#fee2e2}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--card:#171a21;--text:#e5e7eb;--muted:#9ca3af;--line:#2a2f3a;--ok:#4ade80;--ok-bg:#14532d;--warn:#fbbf24;--warn-bg:#78350f;--err:#fca5a5;--err-bg:#7f1d1d}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:720px;margin:0 auto;padding:40px 16px 64px}
h1{font-size:24px;margin:0 0 8px}
h2{font-size:17px;margin:0 0 12px}
p{margin:0 0 12px}
.lede{color:var(--muted);margin-bottom:24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px;margin-bottom:16px}
.btn{display:inline-block;padding:10px 16px;border-radius:8px;text-decoration:none;font-weight:600;border:1px solid var(--line);color:var(--text);background:var(--card);line-height:1.3}
.btn.primary{background:var(--primary);border-color:var(--primary);color:#fff}
.btn.disabled{opacity:.45;pointer-events:none}
.actions{display:flex;gap:12px;flex-wrap:wrap;align-items:center}
ul.companies{list-style:none;margin:0;padding:0}
ul.companies li{display:flex;gap:12px;align-items:flex-start;justify-content:space-between;padding:12px 0;border-top:1px solid var(--line)}
ul.companies li:first-child{border-top:0;padding-top:0}
ul.companies li:last-child{padding-bottom:0}
.name{font-weight:600}
.meta{color:var(--muted);font-size:13px}
.problem{color:var(--warn);font-size:13px;margin-top:4px}
.side{display:flex;flex-direction:column;align-items:flex-end;gap:6px;flex-shrink:0}
.chip{display:inline-block;font-size:12px;font-weight:600;padding:2px 8px;border-radius:999px;white-space:nowrap}
.chip.ok{background:var(--ok-bg);color:var(--ok)}
.chip.warn{background:var(--warn-bg);color:var(--warn)}
.flash{padding:12px 16px;border-radius:8px;margin-bottom:16px}
.flash.ok{background:var(--ok-bg);color:var(--ok)}
.flash.err{background:var(--err-bg);color:var(--err)}
.flash.warn{background:var(--warn-bg);color:var(--warn)}
.small{font-size:13px;color:var(--muted)}
.small a{color:inherit}
code{font-size:14px;background:var(--bg);padding:1px 5px;border-radius:4px}
.empty{color:var(--muted)}
`;

function layout(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>${escapeHtml(title)}</title>
<style>${STYLES}</style>
</head>
<body><main>
${body}
</main></body>
</html>`;
}

export function renderConnectPage(opts: {
  tenantName: string;
  ticket: string;
  kind: 'mcp' | 'manage';
  companies: ConnectPageCompany[];
  ok?: string;
  warn?: string;
  err?: string;
}): string {
  const t = encodeURIComponent(opts.ticket);
  const connected = opts.companies.filter((c) => c.status === 'connected');
  const needsReconnect = opts.companies.filter((c) => c.status !== 'connected');
  const connectHref = `/intuit/connect?t=${t}`;

  const flash = [
    opts.ok ? `<div class="flash ok">Connected <strong>${escapeHtml(opts.ok)}</strong>. Connect another company, or finish below.</div>` : '',
    opts.warn ? `<div class="flash warn">${escapeHtml(opts.warn)}</div>` : '',
    opts.err ? `<div class="flash err">${escapeHtml(opts.err)}</div>` : '',
  ].join('\n');

  const rows = opts.companies.map((c) => {
    const isOk = c.status === 'connected';
    const refreshed = formatDate(c.last_refreshed_at || c.updated_at);
    const meta = [escapeHtml(c.slug), `realm ${escapeHtml(c.realm_id)}`, isOk && refreshed ? `token refreshed ${refreshed}` : null]
      .filter(Boolean)
      .join(' · ');
    const problem = !isOk
      ? `<div class="problem">${escapeHtml(friendlyError(c.last_error))}</div>`
      : '';
    const chip = isOk
      ? '<span class="chip ok">Connected</span>'
      : '<span class="chip warn">Needs reconnect</span>';
    const action = !isOk
      ? `<a class="btn" href="${connectHref}&amp;for=${encodeURIComponent(c.slug)}" title="Sign in to Intuit and choose ${escapeHtml(c.name)}">Reconnect</a>`
      : '';
    return `<li>
  <div><div class="name">${escapeHtml(c.name)}</div><div class="meta">${meta}</div>${problem}</div>
  <div class="side">${chip}${action}</div>
</li>`;
  });

  const list = opts.companies.length
    ? `<ul class="companies">${rows.join('\n')}</ul>`
    : '<p class="empty">No companies connected yet. Use the button above to connect the first one.</p>';

  const reconnectNote = needsReconnect.length
    ? `<p class="small">${needsReconnect.length} ${needsReconnect.length === 1 ? 'company needs' : 'companies need'} to be reconnected: click Reconnect, sign in to Intuit with a login that is an admin of that company, and choose that exact company in the company list on Intuit's screen. Choosing a different company there connects that one instead.</p>`
    : '';

  const finish = opts.kind === 'mcp'
    ? `<h2>Finish</h2>
<div class="actions">
  <a class="btn primary${connected.length ? '' : ' disabled'}" href="/connect/continue?t=${t}">Done, continue to Claude</a>
  <span class="small">${connected.length ? 'Returns you to Claude with the connector ready.' : 'Connect at least one company first.'}</span>
</div>
<p class="small" style="margin-top:12px">You can add or reconnect companies later: in Claude, ask it to run <code>list_clients</code> and open the link it shows.</p>`
    : `<h2>Finish</h2>
<p>When you are done, close this tab and go back to Claude. Retry the request that asked you to reconnect; the new connection is picked up right away.</p>`;

  const body = `<h1>${escapeHtml(opts.tenantName)} · QuickBooks connections</h1>
<p class="lede">Connect each QuickBooks Online company that Claude should be able to work with. You sign in to Intuit once per company, and the connection stays saved for everyone who uses this connector.</p>
${flash}
<div class="card">
  <div class="actions">
    <a class="btn primary" href="${connectHref}">+ Connect a QuickBooks company</a>
    <span class="small">Opens Intuit sign-in. Pick the company to connect, then you come back here.</span>
  </div>
</div>
<div class="card">
  <h2>Companies (${connected.length} connected${needsReconnect.length ? `, ${needsReconnect.length} need reconnect` : ''})</h2>
  ${list}
  ${reconnectNote}
</div>
<div class="card">
${finish}
</div>`;

  return layout(`${opts.tenantName} · QuickBooks connections`, body);
}

export function renderMessagePage(opts: {
  tenantName: string;
  title: string;
  /** Trusted HTML (never user input). */
  bodyHtml: string;
  tone?: 'error' | 'info';
}): string {
  const body = `<h1>${escapeHtml(opts.title)}</h1>
<div class="card${opts.tone === 'error' ? ' flash err' : ''}">${opts.bodyHtml}</div>`;
  return layout(`${opts.tenantName} · ${opts.title}`, body);
}
