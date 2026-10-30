import dotenv from "dotenv";
import QuickBooks from "node-quickbooks";
import OAuthClient from "intuit-oauth";
import http from 'http';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import open from 'open';
import { getRequestContext, type QboRequestContext } from './request-context.js';
import { isIntuitAuthFailure, describeIntuitError } from '../connect/intuit.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Resolve .env relative to the installed module (../../.env from dist/clients/).
// This matters when the MCP server is spawned by a host (e.g. Claude Code,
// Cursor) whose working directory is not the project root — without this,
// dotenv silently finds nothing and startup fails.
dotenv.config({ path: process.env.QBO_ENV_FILE || path.join(__dirname, '..', '..', '.env') });

// Register once at module level — registering inside startOAuthFlow() would
// accumulate duplicate handlers on every OAuth call.
process.on('uncaughtException', (err) => {
  console.error('[auth-server] uncaughtException:', err);
});
process.on('unhandledRejection', (reason) => {
  console.error('[auth-server] unhandledRejection:', reason);
});

const client_id = process.env.QUICKBOOKS_CLIENT_ID;
const client_secret = process.env.QUICKBOOKS_CLIENT_SECRET;
const refresh_token = process.env.QUICKBOOKS_REFRESH_TOKEN;
const realm_id = process.env.QUICKBOOKS_REALM_ID;
const environment = process.env.QUICKBOOKS_ENVIRONMENT || 'sandbox';
// Fix for Issue #5: Use env var with underscore (QUICKBOOKS_REDIRECT_URI)
const redirect_uri = process.env.QUICKBOOKS_REDIRECT_URI || 'http://localhost:8000/callback';

// Only throw error if client_id or client_secret is missing
if (!client_id || !client_secret || !redirect_uri) {
  throw Error("Client ID, Client Secret and Redirect URI must be set in environment variables");
}

/** Re-reads a company's credentials from the durable store (hosted mode). */
export type TokenReloader = () => Promise<{ refreshToken: string; realmId: string } | undefined>;

export class QuickbooksClient {
  private readonly clientId: string;
  private readonly clientSecret: string;
  private refreshToken?: string;
  private realmId?: string;
  private readonly environment: string;
  private accessToken?: string;
  private accessTokenExpiry?: Date;
  private quickbooksInstance?: QuickBooks;
  private oauthClient: OAuthClient;
  private isAuthenticating: boolean = false;
  private redirectUri: string;
  // Slug this client persists rotated tokens under. Falls back to
  // QBO_CLIENT_NAME for the single-company stdio server.
  private clientName?: string;
  private tokenReloader?: TokenReloader;

  constructor(config: {
    clientId: string;
    clientSecret: string;
    refreshToken?: string;
    realmId?: string;
    environment: string;
    redirectUri: string;
    clientName?: string;
    tokenReloader?: TokenReloader;
  }) {
    this.clientName = config.clientName;
    this.tokenReloader = config.tokenReloader;
    this.clientId = config.clientId;
    this.clientSecret = config.clientSecret;
    this.refreshToken = config.refreshToken;
    this.realmId = config.realmId;
    this.environment = config.environment;
    this.redirectUri = config.redirectUri;
    this.oauthClient = new OAuthClient({
      clientId: this.clientId,
      clientSecret: this.clientSecret,
      environment: this.environment,
      redirectUri: this.redirectUri,
    });
  }

  reconfigure(refreshToken: string, realmId: string, clientName?: string): void {
    this.refreshToken = refreshToken;
    this.realmId = realmId;
    if (clientName) this.clientName = clientName;
    this.accessToken = undefined;
    this.accessTokenExpiry = undefined;
    this.quickbooksInstance = undefined;
    this.refreshInFlight = undefined;
  }

  /**
   * Adopt credentials from the durable store when they differ from the ones in
   * memory. A still-valid access token is kept (the store is reconciled at the
   * next refresh, see refreshAccessToken), so a request never pays for a
   * refresh it does not need.
   */
  syncCredentials(refreshToken: string, realmId: string): void {
    if (this.refreshToken === refreshToken && this.realmId === realmId) return;
    const accessValid = !!this.accessToken && !!this.accessTokenExpiry && this.accessTokenExpiry > new Date();
    if (accessValid && this.realmId === realmId) return;
    this.reconfigure(refreshToken, realmId);
  }

  /**
   * The interactive flow below binds a local port and opens a browser; that is
   * only meaningful for the stdio server on a workstation. Hosted requests get
   * an error that points the user at the connect page instead.
   */
  private assertInteractiveAuthAllowed(): void {
    const ctx = getRequestContext();
    if (!ctx && !process.env.VERCEL) return;
    const slug = this.clientName ?? ctx?.slug ?? 'this company';
    const url = ctx?.connectUrl?.();
    throw new Error(url
      ? `QuickBooks company "${slug}" is not connected. Ask the user to connect it here, then retry: ${url}`
      : `QuickBooks company "${slug}" has no stored authorization.`);
  }

  private async startOAuthFlow(): Promise<void> {
    this.assertInteractiveAuthAllowed();
    if (this.isAuthenticating) {
      return;
    }

    this.isAuthenticating = true;
    const port = 8000;

    return new Promise((resolve, reject) => {
      // Create temporary server for OAuth callback
      const server = http.createServer(async (req, res) => {
        console.log(`[auth-server] ${req.method} ${req.url}`);

        // Respond to anything that isn't /callback so diagnostic probes (curl,
        // ngrok health checks, favicon requests, etc.) don't hang the server.
        if (!req.url?.startsWith('/callback')) {
          res.writeHead(404, { 'Content-Type': 'text/plain' });
          res.end('Not Found. Waiting for QuickBooks OAuth callback at /callback');
          return;
        }

        {
          try {
            const response = await this.oauthClient.createToken(req.url);
            const tokens = response.token;
            
            // Save tokens
            this.refreshToken = tokens.refresh_token;
            this.realmId = tokens.realmId;
            await this.persistTokens();
            
            // Send success response
            res.writeHead(200, { 'Content-Type': 'text/html' });
            res.end(`
              <html>
                <body style="
                  display: flex;
                  flex-direction: column;
                  justify-content: center;
                  align-items: center;
                  height: 100vh;
                  margin: 0;
                  font-family: Arial, sans-serif;
                  background-color: #f5f5f5;
                ">
                  <h2 style="color: #2E8B57;">✓ Successfully connected to QuickBooks!</h2>
                  <p>You can close this window now.</p>
                </body>
              </html>
            `);
            
            // Close server after a short delay
            setTimeout(() => {
              server.close();
              this.isAuthenticating = false;
              resolve();
            }, 1000);
          } catch (error) {
            console.error('Error during token creation:', error);
            res.writeHead(500, { 'Content-Type': 'text/html' });
            res.end(`
              <html>
                <body style="
                  display: flex;
                  flex-direction: column;
                  justify-content: center;
                  align-items: center;
                  height: 100vh;
                  margin: 0;
                  font-family: Arial, sans-serif;
                  background-color: #fff0f0;
                ">
                  <h2 style="color: #d32f2f;">Error connecting to QuickBooks</h2>
                  <p>Please check the console for more details.</p>
                </body>
              </html>
            `);
            this.isAuthenticating = false;
            reject(error);
          }
        }
      });

      // Start server — bind to all interfaces (IPv4 + IPv6) so ngrok can reach it
      // regardless of whether it resolves `localhost` to 127.0.0.1 or ::1
      server.listen(port, '::', async () => {
        const addr = server.address();
        console.log(`[auth-server] Listening on ${typeof addr === 'string' ? addr : `${addr?.address}:${addr?.port}`} (family: ${typeof addr === 'object' ? addr?.family : 'n/a'})`);

        // Generate authorization URL with proper type assertion
        const authUri = this.oauthClient.authorizeUri({
          scope: [OAuthClient.scopes.Accounting as string],
          state: 'testState'
        }).toString();

        console.log('\n=== QuickBooks Authorization ===');
        console.log('Open this URL in a browser to authorize:\n');
        console.log(authUri);
        console.log('\nWaiting for callback...\n');

        // Attempt to open the browser automatically; ignore failures on headless systems
        try {
          await open(authUri);
        } catch {
          // Headless environment — user will open the URL manually
        }
      });

      // Handle server errors
      server.on('error', (error) => {
        console.error('Server error:', error);
        this.isAuthenticating = false;
        reject(error);
      });
    });
  }

  /**
   * Persist the current refresh token / realm id.
   *
   * The durable stores (clients.json in launcher mode, Supabase in hosted mode)
   * are written first and awaited, so a serverless instance cannot be frozen
   * before a rotated token is saved. The .env copy is best effort: on read-only
   * filesystems (Vercel) it fails, and that must not hide the durable write.
   */
  private async persistTokens(): Promise<void> {
    await this.saveTokensToClientStore();
    try {
      this.saveTokensToEnv();
    } catch (err) {
      if (process.env.SUPABASE_URL || process.env.QBO_CLIENTS_PATH) {
        console.error('[qbo-client] .env not writable; tokens were persisted to the client store instead');
      } else {
        throw err;
      }
    }
  }

  private saveTokensToEnv(): void {
    const tokenPath = path.join(__dirname, '..', '..', '.env');
    const envContent = fs.existsSync(tokenPath) ? fs.readFileSync(tokenPath, 'utf-8') : '';
    const envLines = envContent.split('\n');

    const updateEnvVar = (name: string, value: string) => {
      const index = envLines.findIndex(line => line.startsWith(`${name}=`));
      if (index !== -1) {
        envLines[index] = `${name}=${value}`;
      } else {
        envLines.push(`${name}=${value}`);
      }
    };

    if (this.refreshToken) updateEnvVar('QUICKBOOKS_REFRESH_TOKEN', this.refreshToken);
    if (this.realmId) updateEnvVar('QUICKBOOKS_REALM_ID', this.realmId);

    // Atomic write: write to a sibling temp file, then rename. On POSIX rename
    // is atomic within the same filesystem, so a crash mid-write cannot leave
    // .env half-written or empty.
    const tmpPath = `${tokenPath}.tmp.${process.pid}`;
    try {
      fs.writeFileSync(tmpPath, envLines.join('\n'), { mode: 0o600 });
      fs.renameSync(tmpPath, tokenPath);
    } catch (err) {
      try { fs.unlinkSync(tmpPath); } catch { /* best effort */ }
      throw err;
    }
  }

  private async saveTokensToClientStore(): Promise<void> {
    const clientName = this.clientName ?? process.env.QBO_CLIENT_NAME;
    if (!clientName) return;

    // Local file persistence (launcher mode)
    const clientsPath = process.env.QBO_CLIENTS_PATH;
    if (clientsPath) {
      try {
        const clients = JSON.parse(fs.readFileSync(clientsPath, 'utf-8'));
        if (clients[clientName]) {
          if (this.refreshToken) clients[clientName].refresh_token = this.refreshToken;
          if (this.realmId) clients[clientName].realm_id = this.realmId;
          const tmpPath = `${clientsPath}.tmp.${process.pid}`;
          fs.writeFileSync(tmpPath, JSON.stringify(clients, null, 2) + '\n', { mode: 0o600 });
          fs.renameSync(tmpPath, clientsPath);
        }
      } catch {
        // best effort
      }
    }

    // Supabase persistence (hosted mode) — awaited, see persistTokens()
    const supabaseUrl = process.env.SUPABASE_URL;
    const supabaseKey = process.env.SUPABASE_SERVICE_KEY;
    if (supabaseUrl && supabaseKey) {
      const now = new Date().toISOString();
      const update: Record<string, string | null> = {
        updated_at: now,
        last_refreshed_at: now,
        status: 'connected',
        last_error: null,
      };
      if (this.refreshToken) update.refresh_token = this.refreshToken;
      if (this.realmId) update.realm_id = this.realmId;

      try {
        const resp = await fetch(`${supabaseUrl}/rest/v1/qbo_clients?slug=eq.${encodeURIComponent(clientName)}`, {
          method: 'PATCH',
          headers: {
            'apikey': supabaseKey,
            'Authorization': `Bearer ${supabaseKey}`,
            'Content-Type': 'application/json',
            'Prefer': 'return=minimal',
          },
          body: JSON.stringify(update),
        });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      } catch (err) {
        console.error(`[qbo-client] Failed to persist rotated refresh token for "${clientName}" to Supabase:`, err instanceof Error ? err.message : err);
      }
    }
  }

  // Shared in-flight refresh promise so that concurrent callers all await the
  // same network request rather than racing to use (and rotate) the refresh
  // token simultaneously.
  private refreshInFlight?: Promise<{ access_token: string; expires_in: number }>;

  async refreshAccessToken() {
    if (!this.refreshToken) {
      await this.startOAuthFlow();

      // Verify we have a refresh token after OAuth flow
      if (!this.refreshToken) {
        throw new Error('Failed to obtain refresh token from OAuth flow');
      }
    }

    if (this.refreshInFlight) {
      return this.refreshInFlight;
    }

    this.refreshInFlight = (async () => {
      try {
        // At this point we know refreshToken is not undefined
        let authResponse: Awaited<ReturnType<OAuthClient['refreshUsingToken']>>;
        try {
          authResponse = await this.oauthClient.refreshUsingToken(this.refreshToken!);
        } catch (firstErr) {
          // Another instance (or the keep-alive cron) may have rotated the token
          // after this process loaded it. Re-read the durable store and retry once.
          const latest = this.tokenReloader ? await this.tokenReloader().catch(() => undefined) : undefined;
          if (!latest || latest.refreshToken === this.refreshToken) throw firstErr;
          console.error('[qbo-client] Refresh failed with the in-memory token; retrying with the latest stored token');
          this.refreshToken = latest.refreshToken;
          if (latest.realmId) this.realmId = latest.realmId;
          authResponse = await this.oauthClient.refreshUsingToken(this.refreshToken);
        }

        // The intuit-oauth type declarations are incomplete — the runtime
        // token object also contains refresh_token, x_refresh_token_expires_in,
        // token_type, realmId, etc. Widen the type to reach those fields.
        const token = authResponse.token as unknown as {
          access_token: string;
          expires_in?: number;
          refresh_token?: string;
          x_refresh_token_expires_in?: number;
        };

        this.accessToken = token.access_token;

        const expiresIn = token.expires_in || 3600;
        this.accessTokenExpiry = new Date(Date.now() + expiresIn * 1000);

        // Intuit rotates the refresh token (typically every ~24h). When a new
        // one is issued we MUST persist it — the old value in .env becomes
        // stale and will eventually stop working, silently breaking refresh.
        const newRefreshToken = token.refresh_token;
        if (newRefreshToken && newRefreshToken !== this.refreshToken) {
          this.refreshToken = newRefreshToken;
          try {
            await this.persistTokens();
            console.error('[qbo-client] Refresh token rotated and persisted');
          } catch (persistErr) {
            // Don't fail the whole refresh just because we couldn't write to
            // disk; the in-memory token is still valid for this process.
            console.error('[qbo-client] Failed to persist rotated refresh token:', persistErr);
          }
        }

        // Surface the refresh token's own remaining lifetime for observability.
        // Intuit's refresh tokens last 100 days; warn when under 14 days.
        const refreshExpiresIn = token.x_refresh_token_expires_in;
        if (typeof refreshExpiresIn === 'number' && refreshExpiresIn < 14 * 24 * 3600) {
          const days = Math.round(refreshExpiresIn / 86400);
          console.error(`[qbo-client] WARNING: refresh token expires in ~${days} day(s). Re-run \`npm run auth\` before it expires.`);
        }

        return {
          access_token: this.accessToken!,
          expires_in: expiresIn,
        };
      } catch (error: unknown) {
        throw await this.describeRefreshFailure(error);
      } finally {
        this.refreshInFlight = undefined;
      }
    })();

    return this.refreshInFlight;
  }

  /**
   * Turn a failed refresh into an actionable error. When Intuit rejected the
   * stored authorization itself, the company is flagged in the store and, in
   * self-serve mode, the message carries the link where the user reconnects it.
   */
  private async describeRefreshFailure(error: unknown): Promise<Error> {
    const detail = describeIntuitError(error);
    if (!isIntuitAuthFailure(error)) {
      return new Error(`Failed to refresh Quickbooks token: ${detail}`);
    }
    const ctx: QboRequestContext | undefined = getRequestContext();
    const slug = this.clientName ?? process.env.QBO_CLIENT_NAME ?? 'this company';
    if (ctx?.markNeedsReconnect && this.clientName) {
      await ctx.markNeedsReconnect(this.clientName, detail).catch((err) =>
        console.error('[qbo-client] could not record the authorization failure:', err instanceof Error ? err.message : err));
    }
    const url = ctx?.connectUrl?.();
    return new Error(url
      ? `The QuickBooks authorization for "${slug}" has expired or was revoked (${detail}). Ask the user to reconnect it here, then retry: ${url}`
      : `The QuickBooks authorization for "${slug}" has expired or was revoked (${detail}). Re-authorize it and try again.`);
  }

  async authenticate() {
    if (!this.refreshToken || !this.realmId) {
      await this.startOAuthFlow();
      
      // Verify we have both tokens after OAuth flow
      if (!this.refreshToken || !this.realmId) {
        throw new Error('Failed to obtain required tokens from OAuth flow');
      }
    }

    // Check if token exists and is still valid
    const now = new Date();
    if (!this.accessToken || !this.accessTokenExpiry || this.accessTokenExpiry <= now) {
      const tokenResponse = await this.refreshAccessToken();
      this.accessToken = tokenResponse.access_token;
    }
    
    // At this point we know all tokens are available
    this.quickbooksInstance = new QuickBooks(
      this.clientId,
      this.clientSecret,
      this.accessToken,
      false, // no token secret for OAuth 2.0
      this.realmId!, // Safe to use ! here as we checked above
      this.environment === 'sandbox', // use the sandbox?
      false, // debug?
      null, // minor version
      '2.0', // oauth version
      this.refreshToken
    );
    
    return this.quickbooksInstance;
  }
  
  getQuickbooks() {
    if (!this.quickbooksInstance) {
      throw new Error('Quickbooks not authenticated. Call authenticate() first');
    }
    return this.quickbooksInstance;
  }
}

const baseConfig = {
  clientId: client_id,
  clientSecret: client_secret,
  environment: environment,
  redirectUri: redirect_uri,
};

// The process-wide client used by the stdio server (and by any code that runs
// outside a request context).
const defaultClient = new QuickbooksClient({
  ...baseConfig,
  refreshToken: refresh_token,
  realmId: realm_id,
});

// Hosted mode: one client per company slug, shared by every request on this
// instance so access tokens are reused instead of refreshed on every call.
const clientsBySlug = new Map<string, QuickbooksClient>();

/**
 * Return the client bound to a company slug, creating it on first use and
 * syncing its credentials with the durable store on later uses.
 */
export function getClientForSlug(
  slug: string,
  realmId: string,
  refreshToken: string,
  tokenReloader?: TokenReloader,
): QuickbooksClient {
  let client = clientsBySlug.get(slug);
  if (!client) {
    client = new QuickbooksClient({ ...baseConfig, refreshToken, realmId, clientName: slug, tokenReloader });
    clientsBySlug.set(slug, client);
  } else {
    client.syncCredentials(refreshToken, realmId);
  }
  return client;
}

function activeClient(): QuickbooksClient {
  const ctx = getRequestContext();
  if (!ctx) return defaultClient;
  if (!ctx.slug) {
    const url = ctx.connectUrl?.();
    throw new Error(
      'No QuickBooks company is selected for this session. Call list_clients, then switch_client with the company slug.'
      + (url ? ` To connect a company, the user must open: ${url}` : ''),
    );
  }
  const client = clientsBySlug.get(ctx.slug);
  if (!client) throw new Error(`No QuickBooks client registered for "${ctx.slug}"`);
  return client;
}

/**
 * The client every handler uses. Outside a request context (stdio server) it
 * is the default client; inside one it is the client for the session's
 * company, so one shared process can serve several companies safely.
 */
export const quickbooksClient: QuickbooksClient = new Proxy(defaultClient, {
  get(_target, prop) {
    const client = activeClient();
    const value = Reflect.get(client, prop, client);
    return typeof value === 'function' ? value.bind(client) : value;
  },
  set(_target, prop, value) {
    const client = activeClient();
    return Reflect.set(client, prop, value, client);
  },
});
