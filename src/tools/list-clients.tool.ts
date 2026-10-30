import { ToolDefinition } from "../types/tool-definition.js";
import { z } from "zod";
import { createClient } from "@supabase/supabase-js";
import { getRequestContext } from "../clients/request-context.js";

const toolName = "list_clients";
const toolDescription =
  "List all available QuickBooks Online client accounts (companies). Shows which one is currently active, which ones need to be reconnected, and the link where companies are connected or reconnected.";

const toolSchema = z.object({});

type Row = {
  slug: string;
  name: string;
  realm_id: string;
  added_at: string;
  status: string | null;
  last_error: string | null;
  last_refreshed_at: string | null;
};

const toolHandler = async () => {
  const supabaseUrl = process.env.SUPABASE_URL;
  const supabaseKey = process.env.SUPABASE_SERVICE_KEY;
  const ctx = getRequestContext();
  const currentClient = ctx ? ctx.slug : (process.env.QBO_CLIENT_NAME || "unknown");

  if (!supabaseUrl || !supabaseKey) {
    return {
      content: [{ type: "text" as const, text: "Supabase not configured — cannot list clients." }],
    };
  }

  const supabase = createClient(supabaseUrl, supabaseKey);
  const { data, error } = await supabase
    .from("qbo_clients")
    .select("slug, name, realm_id, added_at, status, last_error, last_refreshed_at")
    .order("name");

  if (error) {
    return {
      content: [{ type: "text" as const, text: `Error listing clients: ${error.message}` }],
    };
  }

  const rows = (data || []) as Row[];
  const needsReconnect = rows.filter((c) => c.status === "needs_reconnect");
  const lines = rows.map((c) => {
    const marker = c.slug === currentClient ? "→ " : "  ";
    const state = c.status === "needs_reconnect"
      ? `NEEDS RECONNECT${c.last_error ? `: ${c.last_error}` : ""}`
      : `connected${c.last_refreshed_at ? `, token refreshed ${c.last_refreshed_at.slice(0, 10)}` : ""}`;
    return `${marker}${c.slug}  —  ${c.name}  (realm: ${c.realm_id}, added: ${c.added_at}) [${state}]`;
  });

  const summary = needsReconnect.length
    ? `${rows.length - needsReconnect.length} connected, ${needsReconnect.length} need reconnect`
    : `${rows.length} connected`;

  const footer: string[] = [`Current: ${currentClient ?? "none selected (use switch_client)"}`];
  const connectUrl = ctx?.connectUrl?.();
  if (connectUrl) {
    footer.push(
      `To connect another QuickBooks company, or to reconnect one marked NEEDS RECONNECT, the user must open this link (valid 24 hours): ${connectUrl}`,
    );
  }

  return {
    content: [
      {
        type: "text" as const,
        text: `Available QBO clients (${summary}):\n\n${lines.join("\n") || "  (none connected yet)"}\n\n${footer.join("\n")}`,
      },
    ],
  };
};

export const ListClientsTool: ToolDefinition<typeof toolSchema> = {
  name: toolName,
  description: toolDescription,
  schema: toolSchema,
  handler: toolHandler as any,
};
