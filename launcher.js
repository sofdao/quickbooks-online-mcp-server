#!/usr/bin/env node
import { spawn } from 'child_process';
import { readFileSync, writeFileSync, renameSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const clientName = process.argv[2];

if (!clientName) {
  const clients = JSON.parse(readFileSync(join(__dirname, 'clients.json'), 'utf-8'));
  console.error('Usage: node launcher.js <client-name>\n');
  console.error('Available clients:');
  for (const [key, val] of Object.entries(clients)) {
    console.error(`  ${key}  —  ${val.name} (realm: ${val.realm_id})`);
  }
  process.exit(1);
}

const clientsPath = join(__dirname, 'clients.json');
const clients = JSON.parse(readFileSync(clientsPath, 'utf-8'));
const client = clients[clientName];

if (!client) {
  console.error(`Client "${clientName}" not found in clients.json`);
  console.error('Available:', Object.keys(clients).join(', '));
  process.exit(1);
}

const envPath = join(__dirname, '.env');
let envVars = {};
try {
  const envContent = readFileSync(envPath, 'utf-8');
  for (const line of envContent.split('\n')) {
    const match = line.match(/^([^=]+)=(.*)$/);
    if (match) envVars[match[1]] = match[2];
  }
} catch {}

// Prefer Supabase as the source of truth for this client's tokens: the hosted
// (Vercel) server and its weekly keep-alive cron rotate refresh tokens there, so
// clients.json can lag behind. Fall back to clients.json if Supabase is unavailable,
// and refresh the local copy whenever Supabase is newer.
const supabaseUrl = envVars.SUPABASE_URL || process.env.SUPABASE_URL;
const supabaseKey = envVars.SUPABASE_SERVICE_KEY || process.env.SUPABASE_SERVICE_KEY;
if (supabaseUrl && supabaseKey) {
  try {
    const resp = await fetch(`${supabaseUrl}/rest/v1/qbo_clients?slug=eq.${encodeURIComponent(clientName)}&select=realm_id,refresh_token`, {
      headers: { apikey: supabaseKey, Authorization: `Bearer ${supabaseKey}` },
    });
    const rows = resp.ok ? await resp.json() : [];
    if (rows.length === 1 && rows[0].refresh_token && rows[0].realm_id) {
      if (rows[0].refresh_token !== client.refresh_token || rows[0].realm_id !== client.realm_id) {
        client.refresh_token = rows[0].refresh_token;
        client.realm_id = rows[0].realm_id;
        clients[clientName] = client;
        const tmpPath = `${clientsPath}.tmp.${process.pid}`;
        writeFileSync(tmpPath, JSON.stringify(clients, null, 2) + '\n', { mode: 0o600 });
        renameSync(tmpPath, clientsPath);
        console.error(`[launcher] ${clientName}: refreshed local token copy from Supabase`);
      }
    } else {
      console.error(`[launcher] ${clientName}: not found in Supabase, using clients.json`);
    }
  } catch (err) {
    console.error(`[launcher] Supabase lookup failed (${err.message}), using clients.json`);
  }
}

const child = spawn('node', [join(__dirname, 'dist', 'index.js')], {
  stdio: 'inherit',
  env: {
    ...process.env,
    QUICKBOOKS_CLIENT_ID: envVars.QUICKBOOKS_CLIENT_ID || process.env.QUICKBOOKS_CLIENT_ID,
    QUICKBOOKS_CLIENT_SECRET: envVars.QUICKBOOKS_CLIENT_SECRET || process.env.QUICKBOOKS_CLIENT_SECRET,
    QUICKBOOKS_REFRESH_TOKEN: client.refresh_token,
    QUICKBOOKS_REALM_ID: client.realm_id,
    QUICKBOOKS_ENVIRONMENT: envVars.QUICKBOOKS_ENVIRONMENT || 'production',
    QUICKBOOKS_REDIRECT_URI: envVars.QUICKBOOKS_REDIRECT_URI || 'http://localhost:8000/callback',
    QBO_CLIENT_NAME: clientName,
    QBO_CLIENTS_PATH: clientsPath,
  },
});

child.on('exit', (code) => process.exit(code || 0));
