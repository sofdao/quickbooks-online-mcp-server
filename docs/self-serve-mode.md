# Self-serve mode (partner deployments)

The hosted server (`dist/http-server.js`) has two ways of getting QuickBooks
companies into its store:

| | `AUTH_MODE=preauthorized` (default) | `AUTH_MODE=self-serve` |
|---|---|---|
| Who connects companies | An operator, out of band (`node auth-batch.js`) | The partner's own users, in the browser |
| MCP OAuth `/authorize` | Issues the code immediately | Redirects to `/connect`, where the user signs in to Intuit once per company, then clicks **Done** |
| Session start company | `QBO_CLIENT_NAME` | `QBO_CLIENT_NAME` if set, else the first connected company |
| Expired authorization | Error text only | Error text carries a signed `/connect` link; the row is flagged `needs_reconnect` and `list_clients` shows it |

## Routes added by self-serve mode

- `GET /connect?t=<ticket>`: the connect page. Lists companies with their status, a
  **Connect a QuickBooks company** button and (for tickets created by `/authorize`)
  a **Done, continue to Claude** button.
- `GET /intuit/connect?t=<ticket>`: redirects to Intuit's consent screen with the
  ticket as `state`.
- `GET /intuit/callback`: exchanges the Intuit code, reads `CompanyInfo` for the
  display name, upserts `qbo_clients` by `realm_id` (an existing company keeps its
  slug) and returns to the connect page.
- `GET /connect/continue?t=<ticket>`: issues the MCP authorization code and
  redirects back to Claude. Requires at least one connected company.

Tickets are HMAC-signed with `OAUTH_CLIENT_SECRET`, so any serverless instance can
finish a flow another one started. Tickets from `/authorize` last 60 minutes; the
"manage" tickets that `list_clients` and auth errors hand out last 24 hours.

## Environment

```
AUTH_MODE=self-serve
TENANT_NAME=Sampson                       # shown on the connect page
PUBLIC_BASE_URL=https://<project>.vercel.app
QUICKBOOKS_REDIRECT_URI=https://<project>.vercel.app/intuit/callback   # register on the Intuit app
QUICKBOOKS_CLIENT_ID / QUICKBOOKS_CLIENT_SECRET / QUICKBOOKS_ENVIRONMENT=production
SUPABASE_URL / SUPABASE_SERVICE_KEY       # the partner's own store
OAUTH_CLIENT_ID / OAUTH_CLIENT_SECRET     # what the Claude connector is configured with
OAUTH_REFRESH_TTL_DAYS=180                # idle time before Claude re-runs OAuth (one click on /connect)
API_BEARER_TOKEN / CRON_SECRET
```

`QBO_CLIENT_NAME` is optional in this mode.

## Store schema

`qbo_clients` needs, on top of the original columns, `status text`
(`connected` | `needs_reconnect`), `last_error text`, `last_refreshed_at`,
`refresh_expires_at`, `connected_at` and a unique constraint on `realm_id`.
`qbo_sessions.client_slug` must be nullable. Both tables are service-role only.

## Token lifetime

Intuit access tokens last an hour and are refreshed on demand. Refresh tokens
last 100 days from their last use and rotate roughly daily; the weekly
`/cron/keep-alive` refreshes every stored token, persists rotations, and flips a
company to `needs_reconnect` when Intuit rejects its token. A connected company
therefore keeps working indefinitely unless the user revokes the app in
QuickBooks, resets it, or the company is disconnected on Intuit's side.
