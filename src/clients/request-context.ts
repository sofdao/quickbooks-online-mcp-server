import { AsyncLocalStorage } from "node:async_hooks";

/**
 * Per-request context for the hosted (HTTP) server.
 *
 * The HTTP server serves many MCP sessions from shared serverless instances,
 * so "which QuickBooks company is active" cannot be process-wide state. Each
 * request runs inside `requestContext.run(ctx, ...)`; the `quickbooksClient`
 * export resolves to the client bound to `ctx.slug`, and `switch_client`
 * persists a new choice through `ctx.switchClient`.
 *
 * The stdio server (index.ts / launcher.js) never sets a context, so it keeps
 * using the single default client exactly as before.
 */
export interface QboRequestContext {
  /** Slug of the QuickBooks company this request operates on; null until one is selected. */
  slug: string | null;
  /** MCP session id the request belongs to. */
  sessionId: string;
  /**
   * Switch the session to another company. Registers the company's client,
   * persists the choice for the session and updates `slug`.
   */
  switchClient: (slug: string, realmId: string, refreshToken: string) => Promise<void>;
  /**
   * Self-serve mode only: a signed, time-limited URL where the user connects
   * new QuickBooks companies or re-authorizes ones whose tokens stopped working.
   */
  connectUrl?: () => string;
  /** Record in the durable store that a company's QuickBooks authorization no longer works. */
  markNeedsReconnect?: (slug: string, reason: string) => Promise<void>;
}

export const requestContext = new AsyncLocalStorage<QboRequestContext>();

export function getRequestContext(): QboRequestContext | undefined {
  return requestContext.getStore();
}
