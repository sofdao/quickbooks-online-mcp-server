#!/usr/bin/env node
import express from 'express';
import { randomUUID, createHash, createHmac, timingSafeEqual } from 'crypto';
import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { isInitializeRequest } from '@modelcontextprotocol/sdk/types.js';
import { requestContext, type QboRequestContext } from './clients/request-context.js';
import { renderConnectPage, renderMessagePage, escapeHtml } from './connect/page.js';
import {
  buildIntuitAuthorizeUrl,
  completeIntuitConnection,
  refreshCompany,
  describeIntuitError,
  COMPANY_COLUMNS,
  type CompanyRow,
  type RefreshOutcome,
} from './connect/intuit.js';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: process.env.QBO_ENV_FILE || path.join(__dirname, '..', '.env') });

// Two ways to get QuickBooks companies into the store:
//  - preauthorized (default): an operator connects companies out of band
//    (auth-batch.js) and every MCP session starts on QBO_CLIENT_NAME.
//  - self-serve: the MCP OAuth flow routes users through /connect, where they
//    sign in to Intuit once per company. Sessions start on QBO_CLIENT_NAME if
//    set, otherwise on the first connected company.
const AUTH_MODE: 'preauthorized' | 'self-serve' = process.env.AUTH_MODE === 'self-serve' ? 'self-serve' : 'preauthorized';
const SELF_SERVE = AUTH_MODE === 'self-serve';
const TENANT_NAME = process.env.TENANT_NAME || 'QuickBooks';
const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL?.replace(/\/+$/, '') || undefined;
const QBO_CLIENT_NAME = process.env.QBO_CLIENT_NAME || (SELF_SERVE ? '' : 'potluck-club');
const API_BEARER_TOKEN = process.env.API_BEARER_TOKEN;
const OAUTH_CLIENT_ID = process.env.OAUTH_CLIENT_ID;
const OAUTH_CLIENT_SECRET = process.env.OAUTH_CLIENT_SECRET;
const OAUTH_ACCESS_TTL_SEC = 86400;
// How long a connector may go unused before Claude has to run the OAuth flow
// again. In self-serve mode re-running it is one click on the connect page.
const OAUTH_REFRESH_TTL_SEC = Math.max(1, parseInt(process.env.OAUTH_REFRESH_TTL_DAYS || '30', 10)) * 86400;
const PORT = parseInt(process.env.PORT || '3000', 10);


function createStatelessToken(clientId: string, expiresInSec: number, type: 'access' | 'refresh' = 'access'): string {
  const payload = JSON.stringify({
    cid: clientId, typ: type,
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + expiresInSec,
  });
  const payloadB64 = Buffer.from(payload).toString('base64url');
  const sig = createHmac('sha256', OAUTH_CLIENT_SECRET!).update(payloadB64).digest('base64url');
  return `${payloadB64}.${sig}`;
}

function verifyStatelessToken(token: string, expectedType: 'access' | 'refresh' = 'access'): boolean {
  try {
    const dotIdx = token.indexOf('.');
    if (dotIdx < 0) return false;
    const payloadB64 = token.slice(0, dotIdx);
    const sig = token.slice(dotIdx + 1);
    const expectedSig = createHmac('sha256', OAUTH_CLIENT_SECRET!).update(payloadB64).digest('base64url');
    if (sig !== expectedSig) return false;
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString());
    return payload.typ === expectedType && payload.exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

// Authorization codes are stateless (HMAC-signed) so /authorize and /token may be
// served by different serverless instances. Single-use cannot be enforced without
// shared state; the 10-minute expiry, PKCE and the client secret cover that gap.
type AuthCodeEntry = { clientId: string; redirectUri: string; codeChallenge: string; expiresAt: number };
function createStatelessCode(entry: AuthCodeEntry): string {
  const payloadB64 = Buffer.from(JSON.stringify(entry)).toString('base64url');
  const sig = createHmac('sha256', OAUTH_CLIENT_SECRET!).update('code.' + payloadB64).digest('base64url');
  return `${payloadB64}.${sig}`;
}
function verifyStatelessCode(code: string | undefined): AuthCodeEntry | null {
  try {
    if (!code) return null;
    const dotIdx = code.indexOf('.');
    if (dotIdx < 0) return null;
    const payloadB64 = code.slice(0, dotIdx);
    const sig = code.slice(dotIdx + 1);
    const expected = createHmac('sha256', OAUTH_CLIENT_SECRET!).update('code.' + payloadB64).digest('base64url');
    if (sig.length !== expected.length || !timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
    return JSON.parse(Buffer.from(payloadB64, 'base64url').toString()) as AuthCodeEntry;
  } catch {
    return null;
  }
}

// Connect tickets (self-serve mode) carry an in-progress MCP authorization
// through the Intuit round trips, as Intuit's opaque `state`, so whichever
// instance receives the callback can continue it. A "manage" ticket opens the
// same page outside an MCP authorization (from list_clients or an auth error).
type ConnectTicket = {
  kind: 'mcp' | 'manage';
  clientId?: string;
  redirectUri?: string;
  codeChallenge?: string;
  state?: string;
  /** Set for one Intuit round trip: the company whose Reconnect button was clicked. */
  reconnect?: { slug: string; realmId: string; name: string };
  exp: number;
};
// Long enough to work through a firm's worth of companies in one sitting.
const MCP_TICKET_TTL_MS = 4 * 3600_000;
const MANAGE_TICKET_TTL_MS = 24 * 3600_000;

function signTicket(ticket: ConnectTicket): string {
  const payloadB64 = Buffer.from(JSON.stringify(ticket)).toString('base64url');
  const sig = createHmac('sha256', OAUTH_CLIENT_SECRET!).update('connect.' + payloadB64).digest('base64url');
  return `${payloadB64}.${sig}`;
}
function verifyTicket(raw: unknown): ConnectTicket | null {
  try {
    if (typeof raw !== 'string' || !raw) return null;
    const dotIdx = raw.indexOf('.');
    if (dotIdx < 0) return null;
    const payloadB64 = raw.slice(0, dotIdx);
    const sig = raw.slice(dotIdx + 1);
    const expected = createHmac('sha256', OAUTH_CLIENT_SECRET!).update('connect.' + payloadB64).digest('base64url');
    if (sig.length !== expected.length || !timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
    const ticket = JSON.parse(Buffer.from(payloadB64, 'base64url').toString()) as ConnectTicket;
    if (!ticket || (ticket.kind !== 'mcp' && ticket.kind !== 'manage')) return null;
    if (typeof ticket.exp !== 'number' || ticket.exp < Date.now()) return null;
    return ticket;
  } catch {
    return null;
  }
}
function manageTicket(): string {
  return signTicket({ kind: 'manage', exp: Date.now() + MANAGE_TICKET_TTL_MS });
}

type QboClientModule = typeof import('./clients/quickbooks-client.js');
type ToolDef = { name: string; description: string; schema: any; handler: any };

let supabaseClient: SupabaseClient | null = null;
function getSupabase() {
  if (!supabaseClient) {
    const supabaseUrl = process.env.SUPABASE_URL;
    const supabaseKey = process.env.SUPABASE_SERVICE_KEY;
    if (!supabaseUrl || !supabaseKey) {
      throw new Error('SUPABASE_URL and SUPABASE_SERVICE_KEY are required');
    }
    supabaseClient = createClient(supabaseUrl, supabaseKey);
  }
  return supabaseClient;
}

// Tool modules and the QuickBooks client module are loaded once per instance
// and shared by every request.
let modulesPromise: Promise<{
  tools: ToolDef[];
  qbo: QboClientModule;
  RegisterTool: (server: McpServer, tool: any) => void;
}> | null = null;

function loadModules() {
  if (!modulesPromise) {
    modulesPromise = (async () => {
      const qbo = await import('./clients/quickbooks-client.js');
      const { RegisterTool } = await import('./helpers/register-tool.js');
      const toolModules = await Promise.all([
    import('./tools/create-customer.tool.js'),
    import('./tools/get-customer.tool.js'),
    import('./tools/update-customer.tool.js'),
    import('./tools/delete-customer.tool.js'),
    import('./tools/search-customers.tool.js'),
    import('./tools/create-estimate.tool.js'),
    import('./tools/get-estimate.tool.js'),
    import('./tools/update-estimate.tool.js'),
    import('./tools/delete-estimate.tool.js'),
    import('./tools/search-estimates.tool.js'),
    import('./tools/create-bill.tool.js'),
    import('./tools/update-bill.tool.js'),
    import('./tools/delete-bill.tool.js'),
    import('./tools/get-bill.tool.js'),
    import('./tools/search-bills.tool.js'),
    import('./tools/read-invoice.tool.js'),
    import('./tools/search-invoices.tool.js'),
    import('./tools/create-invoice.tool.js'),
    import('./tools/update-invoice.tool.js'),
    import('./tools/delete-invoice.tool.js'),
    import('./tools/create-account.tool.js'),
    import('./tools/get-account.tool.js'),
    import('./tools/update-account.tool.js'),
    import('./tools/search-accounts.tool.js'),
    import('./tools/read-item.tool.js'),
    import('./tools/search-items.tool.js'),
    import('./tools/create-item.tool.js'),
    import('./tools/update-item.tool.js'),
    import('./tools/delete-item.tool.js'),
    import('./tools/create-vendor.tool.js'),
    import('./tools/update-vendor.tool.js'),
    import('./tools/delete-vendor.tool.js'),
    import('./tools/get-vendor.tool.js'),
    import('./tools/search-vendors.tool.js'),
    import('./tools/create-employee.tool.js'),
    import('./tools/get-employee.tool.js'),
    import('./tools/update-employee.tool.js'),
    import('./tools/delete-employee.tool.js'),
    import('./tools/search-employees.tool.js'),
    import('./tools/create-journal-entry.tool.js'),
    import('./tools/get-journal-entry.tool.js'),
    import('./tools/update-journal-entry.tool.js'),
    import('./tools/delete-journal-entry.tool.js'),
    import('./tools/search-journal-entries.tool.js'),
    import('./tools/create-bill-payment.tool.js'),
    import('./tools/get-bill-payment.tool.js'),
    import('./tools/update-bill-payment.tool.js'),
    import('./tools/delete-bill-payment.tool.js'),
    import('./tools/search-bill-payments.tool.js'),
    import('./tools/create-purchase.tool.js'),
    import('./tools/get-purchase.tool.js'),
    import('./tools/update-purchase.tool.js'),
    import('./tools/delete-purchase.tool.js'),
    import('./tools/search-purchases.tool.js'),
    import('./tools/create-payment.tool.js'),
    import('./tools/get-payment.tool.js'),
    import('./tools/update-payment.tool.js'),
    import('./tools/delete-payment.tool.js'),
    import('./tools/search-payments.tool.js'),
    import('./tools/create-sales-receipt.tool.js'),
    import('./tools/get-sales-receipt.tool.js'),
    import('./tools/update-sales-receipt.tool.js'),
    import('./tools/delete-sales-receipt.tool.js'),
    import('./tools/search-sales-receipts.tool.js'),
    import('./tools/create-credit-memo.tool.js'),
    import('./tools/get-credit-memo.tool.js'),
    import('./tools/update-credit-memo.tool.js'),
    import('./tools/delete-credit-memo.tool.js'),
    import('./tools/search-credit-memos.tool.js'),
    import('./tools/create-refund-receipt.tool.js'),
    import('./tools/get-refund-receipt.tool.js'),
    import('./tools/update-refund-receipt.tool.js'),
    import('./tools/delete-refund-receipt.tool.js'),
    import('./tools/search-refund-receipts.tool.js'),
    import('./tools/create-purchase-order.tool.js'),
    import('./tools/get-purchase-order.tool.js'),
    import('./tools/update-purchase-order.tool.js'),
    import('./tools/delete-purchase-order.tool.js'),
    import('./tools/search-purchase-orders.tool.js'),
    import('./tools/create-vendor-credit.tool.js'),
    import('./tools/get-vendor-credit.tool.js'),
    import('./tools/update-vendor-credit.tool.js'),
    import('./tools/delete-vendor-credit.tool.js'),
    import('./tools/search-vendor-credits.tool.js'),
    import('./tools/create-deposit.tool.js'),
    import('./tools/get-deposit.tool.js'),
    import('./tools/update-deposit.tool.js'),
    import('./tools/delete-deposit.tool.js'),
    import('./tools/search-deposits.tool.js'),
    import('./tools/create-transfer.tool.js'),
    import('./tools/get-transfer.tool.js'),
    import('./tools/update-transfer.tool.js'),
    import('./tools/delete-transfer.tool.js'),
    import('./tools/search-transfers.tool.js'),
    import('./tools/create-time-activity.tool.js'),
    import('./tools/get-time-activity.tool.js'),
    import('./tools/update-time-activity.tool.js'),
    import('./tools/delete-time-activity.tool.js'),
    import('./tools/search-time-activities.tool.js'),
    import('./tools/create-class.tool.js'),
    import('./tools/get-class.tool.js'),
    import('./tools/update-class.tool.js'),
    import('./tools/search-classes.tool.js'),
    import('./tools/create-department.tool.js'),
    import('./tools/get-department.tool.js'),
    import('./tools/update-department.tool.js'),
    import('./tools/search-departments.tool.js'),
    import('./tools/create-term.tool.js'),
    import('./tools/get-term.tool.js'),
    import('./tools/update-term.tool.js'),
    import('./tools/search-terms.tool.js'),
    import('./tools/create-payment-method.tool.js'),
    import('./tools/get-payment-method.tool.js'),
    import('./tools/update-payment-method.tool.js'),
    import('./tools/search-payment-methods.tool.js'),
    import('./tools/search-budgets.tool.js'),
    import('./tools/get-tax-code.tool.js'),
    import('./tools/search-tax-codes.tool.js'),
    import('./tools/get-tax-rate.tool.js'),
    import('./tools/search-tax-rates.tool.js'),
    import('./tools/get-tax-agency.tool.js'),
    import('./tools/search-tax-agencies.tool.js'),
    import('./tools/get-company-info.tool.js'),
    import('./tools/update-company-info.tool.js'),
    import('./tools/create-attachable.tool.js'),
    import('./tools/get-attachable.tool.js'),
    import('./tools/update-attachable.tool.js'),
    import('./tools/delete-attachable.tool.js'),
    import('./tools/search-attachables.tool.js'),
    import('./tools/get-balance-sheet.tool.js'),
    import('./tools/get-profit-and-loss.tool.js'),
    import('./tools/get-cash-flow.tool.js'),
    import('./tools/get-trial-balance.tool.js'),
    import('./tools/get-general-ledger.tool.js'),
    import('./tools/get-customer-sales.tool.js'),
    import('./tools/get-aged-receivables.tool.js'),
    import('./tools/get-customer-balance.tool.js'),
    import('./tools/get-aged-payables.tool.js'),
    import('./tools/get-vendor-expenses.tool.js'),
    import('./tools/get-vendor-balance.tool.js'),
    import('./tools/list-clients.tool.js'),
    import('./tools/switch-client.tool.js'),
      ]);
      const tools = toolModules
        .map((toolModule) => Object.values(toolModule).find(
          (v: any) => v && typeof v === 'object' && 'name' in v && 'handler' in v
        ))
        .filter(Boolean) as ToolDef[];
      console.error(`[http] Loaded ${tools.length} tools`);
      return { tools, qbo, RegisterTool };
    })();
  }
  return modulesPromise;
}

// Every request gets its own McpServer. The SDK binds a server to exactly one
// transport, so sharing a server across sessions routes responses to whichever
// transport connected last and leaves the real caller waiting forever.
async function buildServer(): Promise<McpServer> {
  const { tools, RegisterTool } = await loadModules();
  const server = new McpServer(
    { name: 'QuickBooks Online MCP Server', version: '1.0.0' },
    { capabilities: { tools: {} } },
  );
  for (const tool of tools) RegisterTool(server, tool);
  return server;
}

async function loadClientRow(slug: string): Promise<CompanyRow | null> {
  const { data, error } = await getSupabase()
    .from('qbo_clients')
    .select(COMPANY_COLUMNS)
    .eq('slug', slug)
    .maybeSingle();
  if (error) throw new Error(`Failed to load client "${slug}": ${error.message}`);
  return (data as CompanyRow | null) ?? null;
}

async function loadCompanies(): Promise<CompanyRow[]> {
  const { data, error } = await getSupabase()
    .from('qbo_clients')
    .select(COMPANY_COLUMNS)
    .order('name');
  if (error) throw new Error(`Failed to list companies: ${error.message}`);
  return (data as CompanyRow[] | null) ?? [];
}

/** Make sure this instance has a QuickBooks client for the company. */
async function registerClient(slug: string, row?: CompanyRow | null): Promise<void> {
  const { qbo } = await loadModules();
  const client = row ?? await loadClientRow(slug);
  if (!client) throw new Error(`QuickBooks client "${slug}" not found`);
  qbo.getClientForSlug(slug, client.realm_id, client.refresh_token, async () => {
    const latest = await loadClientRow(slug);
    return latest ? { refreshToken: latest.refresh_token, realmId: latest.realm_id } : undefined;
  });
}

/** The company a brand-new session starts on. */
async function pickDefaultSlug(): Promise<string | null> {
  if (QBO_CLIENT_NAME) {
    if (!SELF_SERVE) return QBO_CLIENT_NAME;
    const row = await loadClientRow(QBO_CLIENT_NAME);
    if (row) return row.slug;
  }
  if (!SELF_SERVE) return null;
  const { data, error } = await getSupabase()
    .from('qbo_clients')
    .select('slug')
    .eq('status', 'connected')
    .order('name')
    .limit(1)
    .maybeSingle();
  if (error) throw new Error(`Failed to pick a default company: ${error.message}`);
  return data ? (data as { slug: string }).slug : null;
}

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: false }));

function getBaseUrl(req: express.Request): string {
  if (PUBLIC_BASE_URL) return PUBLIC_BASE_URL;
  const proto = req.headers['x-forwarded-proto'] || req.protocol;
  const host = req.headers['x-forwarded-host'] || req.headers.host;
  return `${proto}://${host}`;
}

/** Where Intuit sends the user back after consent; must be registered on the Intuit app. */
function intuitRedirectUri(req: express.Request): string {
  return process.env.QUICKBOOKS_REDIRECT_URI || `${getBaseUrl(req)}/intuit/callback`;
}

function expiredLinkPage(): string {
  return renderMessagePage({
    tenantName: TENANT_NAME,
    title: 'This link has expired',
    bodyHtml: '<p>Go back to Claude and ask it to run <code>list_clients</code> for a fresh link, or remove and re-add the connector to start the setup again.</p>',
    tone: 'error',
  });
}

function selfServeOnly(_req: express.Request, res: express.Response, next: express.NextFunction): void {
  if (!SELF_SERVE) {
    res.status(404).json({ error: 'not_found' });
    return;
  }
  next();
}

app.get('/', (req, res) => {
  res.type('html').send(renderMessagePage({
    tenantName: TENANT_NAME,
    title: `${TENANT_NAME} QuickBooks MCP server`,
    bodyHtml: `<p>Add this server to Claude as a custom connector with the URL <code>${escapeHtml(getBaseUrl(req))}/mcp</code>.</p>`,
  }));
});

app.get('/.well-known/oauth-authorization-server', (req, res) => {
  const base = getBaseUrl(req);
  res.json({
    issuer: base,
    authorization_endpoint: `${base}/authorize`,
    token_endpoint: `${base}/token`,
    token_endpoint_auth_methods_supported: ['client_secret_post'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    response_types_supported: ['code'],
    code_challenge_methods_supported: ['S256'],
  });
});

app.get('/authorize', (req, res) => {
  const { response_type, client_id, redirect_uri, code_challenge, state } = req.query as Record<string, string>;

  if (response_type !== 'code') {
    res.status(400).json({ error: 'unsupported_response_type' });
    return;
  }

  if (!OAUTH_CLIENT_ID || !OAUTH_CLIENT_SECRET) {
    res.status(500).json({ error: 'server_error', error_description: 'OAuth not configured' });
    return;
  }

  if (client_id !== OAUTH_CLIENT_ID) {
    res.status(401).json({ error: 'invalid_client' });
    return;
  }

  if (!redirect_uri) {
    res.status(400).json({ error: 'invalid_request', error_description: 'redirect_uri is required' });
    return;
  }

  if (SELF_SERVE) {
    // The user connects (or confirms) their QuickBooks companies before the
    // authorization code is issued; /connect/continue finishes the flow.
    const ticket = signTicket({
      kind: 'mcp',
      clientId: client_id,
      redirectUri: redirect_uri,
      codeChallenge: code_challenge,
      state,
      exp: Date.now() + MCP_TICKET_TTL_MS,
    });
    res.redirect(302, `/connect?t=${encodeURIComponent(ticket)}`);
    return;
  }

  const code = createStatelessCode({
    clientId: client_id,
    redirectUri: redirect_uri,
    codeChallenge: code_challenge,
    expiresAt: Date.now() + 600_000,
  });

  const url = new URL(redirect_uri);
  url.searchParams.set('code', code);
  if (state) url.searchParams.set('state', state);
  res.redirect(302, url.toString());
});

// ---- Self-serve connect flow -------------------------------------------------

app.get('/connect', selfServeOnly, async (req, res) => {
  const raw = typeof req.query.t === 'string' ? req.query.t : '';
  const ticket = verifyTicket(raw);
  if (!ticket) {
    res.status(400).type('html').send(expiredLinkPage());
    return;
  }
  try {
    const companies = await loadCompanies();
    const okSlug = typeof req.query.ok === 'string' ? req.query.ok : undefined;
    const okName = okSlug ? (companies.find((c) => c.slug === okSlug)?.name ?? okSlug) : undefined;
    res.type('html').send(renderConnectPage({
      tenantName: TENANT_NAME,
      ticket: raw,
      kind: ticket.kind,
      companies,
      ok: okName,
      err: typeof req.query.err === 'string' ? req.query.err : undefined,
      warn: typeof req.query.warn === 'string' ? req.query.warn : undefined,
    }));
  } catch (err: any) {
    console.error('[connect] page failed:', err?.message || err);
    res.status(500).type('html').send(renderMessagePage({
      tenantName: TENANT_NAME,
      title: 'Something went wrong',
      bodyHtml: `<p>${escapeHtml(err?.message || 'unknown error')}</p>`,
      tone: 'error',
    }));
  }
});

app.get('/intuit/connect', selfServeOnly, async (req, res) => {
  const raw = typeof req.query.t === 'string' ? req.query.t : '';
  const ticket = verifyTicket(raw);
  if (!ticket) {
    res.status(400).type('html').send(expiredLinkPage());
    return;
  }
  try {
    // A Reconnect button names the company it was clicked for, so the callback
    // can tell when a different company was chosen on Intuit's screen.
    let state = raw;
    const forSlug = typeof req.query.for === 'string' ? req.query.for : '';
    if (forSlug) {
      const { data } = await getSupabase()
        .from('qbo_clients')
        .select('slug, realm_id, name')
        .eq('slug', forSlug)
        .maybeSingle();
      const row = data as { slug: string; realm_id: string; name: string } | null;
      if (row) {
        const base: ConnectTicket = { ...ticket };
        delete base.reconnect;
        state = signTicket({ ...base, reconnect: { slug: row.slug, realmId: row.realm_id, name: row.name } });
      }
    }
    res.redirect(302, buildIntuitAuthorizeUrl({ state, redirectUri: intuitRedirectUri(req) }));
  } catch (err: any) {
    console.error('[connect] could not build Intuit URL:', err?.message || err);
    res.status(500).type('html').send(renderMessagePage({
      tenantName: TENANT_NAME,
      title: 'QuickBooks sign-in is not configured',
      bodyHtml: `<p>${escapeHtml(err?.message || 'unknown error')}</p>`,
      tone: 'error',
    }));
  }
});

app.get('/intuit/callback', selfServeOnly, async (req, res) => {
  const q = req.query as Record<string, string | undefined>;
  const raw = q.state || '';
  const ticket = verifyTicket(raw);
  if (!ticket) {
    console.error('[connect] callback with a missing or expired state', { hasCode: Boolean(q.code), error: q.error || null });
    res.status(400).type('html').send(expiredLinkPage());
    return;
  }
  // The page continues with the ticket minus the one-shot reconnect target.
  let pageTicket = raw;
  if (ticket.reconnect) {
    const base: ConnectTicket = { ...ticket };
    delete base.reconnect;
    pageTicket = signTicket(base);
  }
  const target = ticket.reconnect;
  const back = (params: Record<string, string>) => `/connect?${new URLSearchParams({ t: pageTicket, ...params }).toString()}`;

  if (q.error) {
    console.error('[connect] Intuit returned an error on the callback:', q.error, q.error_description || '', target ? `(reconnecting ${target.slug})` : '');
    const desc = q.error_description ? ` ${q.error_description}` : '';
    const reason = q.error === 'access_denied'
      ? `Intuit did not authorize the connection (access_denied).${desc} This happens when the Intuit screen is cancelled, or when the Intuit login used is not an admin of ${target ? `"${target.name}"` : 'that company'}. Nothing was changed.`
      : `Intuit returned an error (${q.error}).${desc} Nothing was changed.`;
    res.redirect(302, back({ err: reason }));
    return;
  }

  if (!q.code) {
    console.error('[connect] callback without a code or an error; params:', Object.keys(q).join(','));
    res.redirect(302, back({ err: 'Intuit sent you back without an authorization code. Please try again.' }));
    return;
  }

  try {
    const result = await completeIntuitConnection({
      supabase: getSupabase(),
      code: q.code,
      realmId: q.realmId,
      redirectUri: intuitRedirectUri(req),
    });
    console.error(`[connect] ${result.isNew ? 'connected' : 'reconnected'} ${result.slug} (realm ${result.realmId})${target ? ` while reconnecting ${target.slug}` : ''}`);
    if (target && target.realmId !== result.realmId) {
      res.redirect(302, back({
        ok: result.slug,
        warn: `That Intuit sign-in connected "${result.name}", not "${target.name}", which still needs reconnecting. Click Reconnect on it again and choose "${target.name}" in the company list on Intuit's screen.`,
      }));
      return;
    }
    res.redirect(302, back({ ok: result.slug }));
  } catch (err: any) {
    const detail = describeIntuitError(err);
    console.error('[connect] callback failed:', detail, `(realm ${q.realmId || '?'}${target ? `, reconnecting ${target.slug}` : ''})`);
    res.redirect(302, back({ err: `Could not connect that company: ${detail}` }));
  }
});

app.get('/connect/continue', selfServeOnly, async (req, res) => {
  const raw = typeof req.query.t === 'string' ? req.query.t : '';
  const ticket = verifyTicket(raw);
  if (!ticket || ticket.kind !== 'mcp' || !ticket.redirectUri || !ticket.clientId) {
    res.status(400).type('html').send(expiredLinkPage());
    return;
  }
  try {
    const companies = await loadCompanies();
    if (!companies.some((c) => c.status === 'connected')) {
      res.redirect(302, `/connect?${new URLSearchParams({ t: raw, err: 'Connect at least one QuickBooks company before continuing.' })}`);
      return;
    }
    const code = createStatelessCode({
      clientId: ticket.clientId,
      redirectUri: ticket.redirectUri,
      codeChallenge: ticket.codeChallenge ?? '',
      expiresAt: Date.now() + 600_000,
    });
    const url = new URL(ticket.redirectUri);
    url.searchParams.set('code', code);
    if (ticket.state) url.searchParams.set('state', ticket.state);
    res.redirect(302, url.toString());
  } catch (err: any) {
    console.error('[connect] continue failed:', err?.message || err);
    res.status(500).type('html').send(renderMessagePage({
      tenantName: TENANT_NAME,
      title: 'Something went wrong',
      bodyHtml: `<p>${escapeHtml(err?.message || 'unknown error')}</p>`,
      tone: 'error',
    }));
  }
});

// ---- MCP OAuth token endpoint -------------------------------------------------

// Dynamic client registration is intentionally disabled: it would hand the OAuth
// client secret to anyone who can reach this URL. Configure the client ID and
// secret in the MCP client (e.g. the connector's advanced settings) instead.
app.post('/register', (_req, res) => {
  res.status(403).json({ error: 'registration_disabled', error_description: 'Use the pre-configured OAuth client ID and secret.' });
});

app.post('/token', (req, res) => {
  const { grant_type, client_id, client_secret, code, code_verifier, redirect_uri, refresh_token } = req.body || {};

  if (!OAUTH_CLIENT_ID || !OAUTH_CLIENT_SECRET) {
    res.status(500).json({ error: 'server_error', error_description: 'OAuth not configured' });
    return;
  }

  if (grant_type === 'authorization_code') {
    if (client_id !== OAUTH_CLIENT_ID || client_secret !== OAUTH_CLIENT_SECRET) {
      res.status(401).json({ error: 'invalid_client' });
      return;
    }

    const entry = verifyStatelessCode(code);
    if (!entry || entry.expiresAt < Date.now()) {
      res.status(400).json({ error: 'invalid_grant' });
      return;
    }

    if (entry.clientId !== client_id) {
      res.status(401).json({ error: 'invalid_client' });
      return;
    }

    if (entry.redirectUri && entry.redirectUri !== redirect_uri) {
      res.status(400).json({ error: 'invalid_grant', error_description: 'redirect_uri mismatch' });
      return;
    }

    if (entry.codeChallenge && code_verifier) {
      const computed = createHash('sha256').update(code_verifier).digest('base64url');
      if (computed !== entry.codeChallenge) {
        res.status(400).json({ error: 'invalid_grant', error_description: 'code_verifier mismatch' });
        return;
      }
    }
  } else if (grant_type === 'refresh_token') {
    if (client_id !== OAUTH_CLIENT_ID || client_secret !== OAUTH_CLIENT_SECRET) {
      res.status(401).json({ error: 'invalid_client' });
      return;
    }
    if (!refresh_token || !verifyStatelessToken(refresh_token, 'refresh')) {
      res.status(400).json({ error: 'invalid_grant', error_description: 'invalid refresh token' });
      return;
    }
  } else if (grant_type === 'client_credentials') {
    if (client_id !== OAUTH_CLIENT_ID || client_secret !== OAUTH_CLIENT_SECRET) {
      res.status(401).json({ error: 'invalid_client' });
      return;
    }
  } else {
    res.status(400).json({ error: 'unsupported_grant_type' });
    return;
  }

  const accessToken = createStatelessToken(client_id || OAUTH_CLIENT_ID!, OAUTH_ACCESS_TTL_SEC);
  const newRefreshToken = createStatelessToken(client_id || OAUTH_CLIENT_ID!, OAUTH_REFRESH_TTL_SEC, 'refresh');

  res.json({
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: OAUTH_ACCESS_TTL_SEC,
    refresh_token: newRefreshToken,
  });
});

app.use('/mcp', (req, res, next) => {
  const auth = req.headers.authorization;
  const bearerToken = auth?.startsWith('Bearer ') ? auth.slice(7) : null;

  // No auth configured — allow all
  if (!API_BEARER_TOKEN && !OAUTH_CLIENT_ID) {
    next();
    return;
  }

  if (!bearerToken) {
    res.status(401).json({ error: 'Unauthorized' });
    return;
  }

  // Check static bearer token
  if (API_BEARER_TOKEN && bearerToken === API_BEARER_TOKEN) {
    next();
    return;
  }

  if (verifyStatelessToken(bearerToken)) {
    next();
    return;
  }

  res.status(401).json({ error: 'Unauthorized' });
});

// MCP sessions live in Supabase (qbo_sessions), not in process memory: on
// serverless every request may land on a different instance. A session row
// records which company the session is switched to; the transport itself is
// created per request.
const SESSION_TABLE = 'qbo_sessions';

function jsonRpcError(res: express.Response, status: number, code: number, message: string): void {
  res.status(status).json({ jsonrpc: '2.0', error: { code, message }, id: null });
}

function headerValue(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

app.post('/mcp', async (req, res) => {
  const body = req.body;
  const isInit = Array.isArray(body) ? body.some(isInitializeRequest) : isInitializeRequest(body);
  const sessionHeader = headerValue(req.headers['mcp-session-id']);

  try {
    let sessionId: string;
    let slug: string | null;

    if (isInit) {
      sessionId = randomUUID();
      slug = await pickDefaultSlug();
      const { error } = await getSupabase()
        .from(SESSION_TABLE)
        .insert({ session_id: sessionId, client_slug: slug });
      if (error) throw new Error(`Failed to create session: ${error.message}`);
    } else {
      if (!sessionHeader) {
        jsonRpcError(res, 400, -32000, 'Bad Request: Mcp-Session-Id header is required');
        return;
      }
      const { data, error } = await getSupabase()
        .from(SESSION_TABLE)
        .select('client_slug')
        .eq('session_id', sessionHeader)
        .maybeSingle();
      if (error) throw new Error(`Failed to load session: ${error.message}`);
      if (!data) {
        // Per the MCP spec the client starts a new session on 404.
        jsonRpcError(res, 404, -32001, 'Session not found');
        return;
      }
      sessionId = sessionHeader;
      slug = (data as { client_slug: string | null }).client_slug ?? null;
      void getSupabase()
        .from(SESSION_TABLE)
        .update({ last_seen_at: new Date().toISOString() })
        .eq('session_id', sessionId)
        .then(({ error: touchErr }) => {
          if (touchErr) console.error('[http] Failed to touch session:', touchErr.message);
        });
    }

    if (slug) {
      try {
        await registerClient(slug);
      } catch (err) {
        // Self-serve: the company may have been removed since the session
        // picked it. Carry on unselected rather than failing every call.
        if (!SELF_SERVE) throw err;
        console.error(`[http] company "${slug}" unavailable for session ${sessionId}:`, (err as Error).message);
        slug = null;
      }
    }
    const server = await buildServer();
    const transport = new StreamableHTTPServerTransport({
      // Initialize hands the client its session id. Later requests were already
      // validated against the session table, so their transport is stateless.
      sessionIdGenerator: isInit ? () => sessionId : undefined,
      enableJsonResponse: true,
    });
    res.on('close', () => {
      void transport.close();
      void server.close();
    });
    await server.connect(transport);

    const base = getBaseUrl(req);
    const ctx: QboRequestContext = {
      slug,
      sessionId,
      switchClient: async (newSlug, realmId, refreshToken) => {
        await registerClient(newSlug, {
          slug: newSlug, name: newSlug, realm_id: realmId, refresh_token: refreshToken,
          status: 'connected', last_error: null, last_refreshed_at: null, refresh_expires_at: null,
          connected_at: null, added_at: '', updated_at: '',
        });
        const { error } = await getSupabase()
          .from(SESSION_TABLE)
          .update({ client_slug: newSlug, last_seen_at: new Date().toISOString() })
          .eq('session_id', sessionId);
        if (error) throw new Error(`the selection could not be saved for this session (${error.message})`);
        ctx.slug = newSlug;
      },
      connectUrl: SELF_SERVE ? () => `${base}/connect?t=${encodeURIComponent(manageTicket())}` : undefined,
      markNeedsReconnect: async (failedSlug, reason) => {
        const { error } = await getSupabase()
          .from('qbo_clients')
          .update({ status: 'needs_reconnect', last_error: reason })
          .eq('slug', failedSlug);
        if (error) console.error(`[http] could not mark "${failedSlug}" as needs_reconnect:`, error.message);
      },
    };

    await requestContext.run(ctx, () => transport.handleRequest(req, res, body));
  } catch (err: any) {
    console.error('[http] /mcp error:', err?.message || err);
    if (!res.headersSent) jsonRpcError(res, 500, -32603, `Internal error: ${err?.message || 'unknown'}`);
  }
});

// No server-initiated stream on serverless. The spec allows 405 here and
// clients fall back to plain request/response.
app.get('/mcp', (_req, res) => {
  res.set('Allow', 'POST, DELETE');
  jsonRpcError(res, 405, -32000, 'Method not allowed.');
});

app.delete('/mcp', async (req, res) => {
  const sessionId = headerValue(req.headers['mcp-session-id']);
  if (sessionId) {
    const { error } = await getSupabase().from(SESSION_TABLE).delete().eq('session_id', sessionId);
    if (error) console.error('[http] Failed to delete session:', error.message);
  }
  res.status(200).end();
});

// Weekly: refresh every stored token so Intuit's 100-day refresh-token window
// never runs out, persist rotations, and flag companies whose authorization
// no longer works so users are told to reconnect them.
app.get('/cron/keep-alive', async (req, res) => {
  const authHeader = req.headers.authorization;
  const cronSecret = process.env.CRON_SECRET;
  if (cronSecret && authHeader !== `Bearer ${cronSecret}`) {
    res.status(401).json({ error: 'Unauthorized' });
    return;
  }

  if (!process.env.SUPABASE_URL || !process.env.SUPABASE_SERVICE_KEY || !process.env.QUICKBOOKS_CLIENT_ID || !process.env.QUICKBOOKS_CLIENT_SECRET) {
    res.status(500).json({ error: 'Missing required environment variables' });
    return;
  }

  const supabase = getSupabase();
  const { data: clients, error } = await supabase
    .from('qbo_clients')
    .select('slug, name, realm_id, refresh_token, status')
    .order('slug');

  if (error || !clients) {
    res.status(500).json({ error: `Failed to load clients: ${error?.message}` });
    return;
  }

  const redirectUri = process.env.QUICKBOOKS_REDIRECT_URI || 'http://localhost:8000/callback';
  const queue = [...(clients as Pick<CompanyRow, 'slug' | 'name' | 'realm_id' | 'refresh_token' | 'status'>[])];
  const results: RefreshOutcome[] = [];
  // A few at a time: dozens of companies have to fit in one invocation.
  await Promise.all(Array.from({ length: 4 }, async () => {
    for (let row = queue.shift(); row; row = queue.shift()) {
      results.push(await refreshCompany(supabase, row, redirectUri));
    }
  }));
  results.sort((a, b) => a.slug.localeCompare(b.slug));

  const ok = results.filter((r) => r.status === 'ok').length;
  const failed = results.filter((r) => r.status === 'error');
  const needsReconnect = failed.filter((r) => r.authFailed).length;
  console.error(`[keep-alive] ${ok}/${clients.length} refreshed, ${failed.length} failed (${needsReconnect} need reconnect)`);

  // Drop MCP sessions nobody has used for two weeks.
  const cutoff = new Date(Date.now() - 14 * 24 * 3600 * 1000).toISOString();
  const { error: cleanupError, count: staleSessionsRemoved } = await supabase
    .from(SESSION_TABLE)
    .delete({ count: 'exact' })
    .lt('last_seen_at', cutoff);
  if (cleanupError) console.error('[keep-alive] session cleanup failed:', cleanupError.message);

  res.json({
    total: clients.length,
    ok,
    failed: failed.length,
    needsReconnect,
    results,
    staleSessionsRemoved: cleanupError ? null : staleSessionsRemoved ?? 0,
  });
});

app.get('/health', async (_req, res) => {
  try {
    await loadModules();
    res.json({ status: 'ok', mode: AUTH_MODE, tenant: TENANT_NAME, defaultClient: QBO_CLIENT_NAME || null });
  } catch (err: any) {
    res.status(500).json({ status: 'error', message: err.message });
  }
});

// Local dev: listen on PORT. On Vercel: export the app.
if (!process.env.VERCEL) {
  loadModules().then(() => {
    app.listen(PORT, () => {
      console.error(`[http] QBO MCP server listening on port ${PORT}`);
      console.error(`[http] Mode: ${AUTH_MODE} (${TENANT_NAME})`);
      console.error(`[http] Default client: ${QBO_CLIENT_NAME || '(first connected company)'}`);
      console.error(`[http] Auth: ${API_BEARER_TOKEN || OAUTH_CLIENT_ID ? 'enabled' : 'disabled'}`);
    });
  }).catch((err) => {
    console.error('[http] Fatal:', err);
    process.exit(1);
  });
}

export default app;
