/**
 * Intuit OAuth helpers for the hosted server: building the consent URL,
 * finishing a connection from the callback, and refreshing stored tokens.
 *
 * Used by the self-serve connect flow and by the weekly keep-alive cron.
 */
import OAuthClient from 'intuit-oauth';
import type { SupabaseClient } from '@supabase/supabase-js';

export type CompanyStatus = 'connected' | 'needs_reconnect';

export type CompanyRow = {
  slug: string;
  name: string;
  realm_id: string;
  refresh_token: string;
  status: CompanyStatus;
  last_error: string | null;
  last_refreshed_at: string | null;
  refresh_expires_at: string | null;
  connected_at: string | null;
  added_at: string;
  updated_at: string;
};

export const COMPANY_COLUMNS =
  'slug, name, realm_id, refresh_token, status, last_error, last_refreshed_at, refresh_expires_at, connected_at, added_at, updated_at';

export type IntuitTokenLoose = {
  access_token?: string;
  refresh_token?: string;
  expires_in?: number;
  x_refresh_token_expires_in?: number;
  realmId?: string;
};

function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
}

export function intuitEnvironment(): 'production' | 'sandbox' {
  return process.env.QUICKBOOKS_ENVIRONMENT === 'sandbox' ? 'sandbox' : 'production';
}

const API_BASE: Record<'production' | 'sandbox', string> = {
  production: 'https://quickbooks.api.intuit.com',
  sandbox: 'https://sandbox-quickbooks.api.intuit.com',
};

export function makeOAuthClient(redirectUri: string): OAuthClient {
  return new OAuthClient({
    clientId: requireEnv('QUICKBOOKS_CLIENT_ID'),
    clientSecret: requireEnv('QUICKBOOKS_CLIENT_SECRET'),
    environment: intuitEnvironment(),
    redirectUri,
  });
}

/** The Intuit consent URL. `state` is returned verbatim on the callback. */
export function buildIntuitAuthorizeUrl(params: { state: string; redirectUri: string }): string {
  const oauth = makeOAuthClient(params.redirectUri);
  return oauth.authorizeUri({ scope: [OAuthClient.scopes.Accounting], state: params.state }).toString();
}

/**
 * True when Intuit rejected the credentials themselves (expired or revoked
 * refresh token, disconnected app), as opposed to a transient failure. Only
 * these failures should flip a company to "needs reconnect".
 */
export function isIntuitAuthFailure(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const e = err as { code?: unknown; message?: unknown; description?: unknown; error?: unknown; error_description?: unknown };
  const text = [e.message, e.description, e.error, e.error_description]
    .filter((v): v is string => typeof v === 'string')
    .join(' ');
  if (/invalid_grant|invalid_client|incorrect token type|token (?:has )?(?:expired|been revoked)|unauthorized/i.test(text)) return true;
  // intuit-oauth swallows the token endpoint's body on a 4xx and only leaves
  // the HTTP status in the message. For a well-formed refresh, 400/401 means
  // the grant itself was rejected.
  if (/request failed with status code 40[01]\b/i.test(text)) return true;
  const code = typeof e.code === 'number' ? String(e.code) : e.code;
  return code === '400' || code === '401';
}

/** Human-readable one-liner for an intuit-oauth error. */
export function describeIntuitError(err: unknown): string {
  if (!err || typeof err !== 'object') return String(err);
  const e = err as { message?: string; description?: string; error?: string; error_description?: string };
  const parts: string[] = [];
  if (e.error && e.error !== e.message) parts.push(e.error);
  if (e.message) parts.push(e.message);
  const detail = e.error_description || e.description;
  if (detail && detail !== e.message) parts.push(detail);
  return parts.join(': ') || 'unknown error';
}

export function slugify(name: string): string {
  const slug = name
    .normalize('NFKD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .replace(/&/g, ' and ')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return slug.slice(0, 60).replace(/-+$/g, '');
}

/** CompanyInfo.CompanyName for a realm, or null when it cannot be read. */
export async function fetchCompanyName(accessToken: string, realmId: string): Promise<string | null> {
  try {
    const realm = encodeURIComponent(realmId);
    const url = `${API_BASE[intuitEnvironment()]}/v3/company/${realm}/companyinfo/${realm}?minorversion=75`;
    const resp = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' } });
    if (!resp.ok) return null;
    const json = (await resp.json()) as { CompanyInfo?: { CompanyName?: string; LegalName?: string } };
    const name = json.CompanyInfo?.CompanyName || json.CompanyInfo?.LegalName;
    return name ? name.trim() : null;
  } catch {
    return null;
  }
}

const TOKEN_ENDPOINT = 'https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer';

/**
 * Exchange an authorization code at Intuit's token endpoint. Done directly
 * rather than through intuit-oauth so that a rejection surfaces Intuit's own
 * error code and description instead of a bare HTTP status.
 */
export async function exchangeAuthorizationCode(code: string, redirectUri: string): Promise<IntuitTokenLoose> {
  const basic = Buffer.from(`${requireEnv('QUICKBOOKS_CLIENT_ID')}:${requireEnv('QUICKBOOKS_CLIENT_SECRET')}`).toString('base64');
  const body = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirectUri });
  const resp = await fetch(TOKEN_ENDPOINT, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${basic}`,
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: body.toString(),
  });
  const text = await resp.text();
  let json: Record<string, unknown> = {};
  try {
    json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    // Non-JSON body; reported below through `text`.
  }
  if (!resp.ok) {
    const code_ = typeof json.error === 'string' ? json.error : `HTTP ${resp.status}`;
    const desc = typeof json.error_description === 'string' ? json.error_description : text.slice(0, 200);
    const tid = resp.headers.get('intuit_tid');
    const err = new Error(`${code_}${desc ? `: ${desc}` : ''}${tid ? ` (intuit_tid ${tid})` : ''}`) as Error & { code: number };
    err.code = resp.status;
    throw err;
  }
  return json as IntuitTokenLoose;
}

function refreshExpiryIso(token: IntuitTokenLoose): string | null {
  return typeof token.x_refresh_token_expires_in === 'number'
    ? new Date(Date.now() + token.x_refresh_token_expires_in * 1000).toISOString()
    : null;
}

/**
 * Exchange the Intuit callback for tokens and store the company. A company
 * that is already known (same realm) keeps its slug and simply gets the new
 * token; a new company gets a slug derived from its QuickBooks name.
 */
export async function completeIntuitConnection(params: {
  supabase: SupabaseClient;
  code: string;
  realmId: string | undefined;
  redirectUri: string;
}): Promise<{ slug: string; name: string; realmId: string; isNew: boolean }> {
  const token = await exchangeAuthorizationCode(params.code, params.redirectUri);
  if (!token.refresh_token || !token.access_token) throw new Error('Intuit did not return tokens');
  const realmId = params.realmId || token.realmId;
  if (!realmId) throw new Error('Intuit did not return a company (realm) id');

  const name = (await fetchCompanyName(token.access_token, realmId)) ?? `QuickBooks company ${realmId}`;
  const now = new Date().toISOString();
  const fields = {
    name,
    refresh_token: token.refresh_token,
    status: 'connected' as CompanyStatus,
    last_error: null,
    connected_at: now,
    last_refreshed_at: now,
    refresh_expires_at: refreshExpiryIso(token),
    updated_at: now,
  };

  const { data: existing, error: findErr } = await params.supabase
    .from('qbo_clients')
    .select('slug')
    .eq('realm_id', realmId)
    .maybeSingle();
  if (findErr) throw new Error(`Could not look up the company: ${findErr.message}`);

  if (existing) {
    const slug = (existing as { slug: string }).slug;
    const { error } = await params.supabase.from('qbo_clients').update(fields).eq('slug', slug);
    if (error) throw new Error(`Could not save the connection: ${error.message}`);
    return { slug, name, realmId, isNew: false };
  }

  let slug = slugify(name) || `company-${realmId}`;
  const { data: clash } = await params.supabase.from('qbo_clients').select('slug').eq('slug', slug).maybeSingle();
  if (clash) slug = `${slug}-${realmId.slice(-4)}`;

  const { error } = await params.supabase
    .from('qbo_clients')
    .insert({ slug, realm_id: realmId, added_at: now.slice(0, 10), ...fields });
  if (error) throw new Error(`Could not save the connection: ${error.message}`);
  return { slug, name, realmId, isNew: true };
}

export type RefreshOutcome = {
  slug: string;
  status: 'ok' | 'error';
  authFailed?: boolean;
  message?: string;
  refreshDaysLeft?: number;
};

/**
 * Refresh one stored company token and record the result. Rotated refresh
 * tokens are persisted; credential failures flip the row to needs_reconnect;
 * transient failures only record last_error.
 */
export async function refreshCompany(
  supabase: SupabaseClient,
  row: Pick<CompanyRow, 'slug' | 'name' | 'realm_id' | 'refresh_token'>,
  redirectUri: string,
): Promise<RefreshOutcome> {
  const oauth = makeOAuthClient(redirectUri);
  try {
    const response = await oauth.refreshUsingToken(row.refresh_token);
    const token = response.token as unknown as IntuitTokenLoose;
    const now = new Date().toISOString();
    const update: Record<string, unknown> = {
      updated_at: now,
      last_refreshed_at: now,
      status: 'connected',
      last_error: null,
    };
    if (token.refresh_token && token.refresh_token !== row.refresh_token) update.refresh_token = token.refresh_token;
    const expiresAt = refreshExpiryIso(token);
    if (expiresAt) update.refresh_expires_at = expiresAt;
    // Rows created before company names were recorded carry the slug as their name.
    if (row.name === row.slug && token.access_token) {
      const name = await fetchCompanyName(token.access_token, row.realm_id);
      if (name) update.name = name;
    }

    const { error } = await supabase.from('qbo_clients').update(update).eq('slug', row.slug);
    if (error) return { slug: row.slug, status: 'error', message: `Refreshed, but the new token could not be saved: ${error.message}` };

    const refreshDaysLeft = typeof token.x_refresh_token_expires_in === 'number'
      ? Math.round(token.x_refresh_token_expires_in / 86400)
      : undefined;
    return { slug: row.slug, status: 'ok', refreshDaysLeft };
  } catch (err) {
    const message = describeIntuitError(err);
    const authFailed = isIntuitAuthFailure(err);
    const update: Record<string, unknown> = { last_error: message };
    if (authFailed) update.status = 'needs_reconnect';
    const { error } = await supabase.from('qbo_clients').update(update).eq('slug', row.slug);
    if (error) console.error(`[intuit] could not record refresh failure for ${row.slug}: ${error.message}`);
    return { slug: row.slug, status: 'error', authFailed, message };
  }
}
