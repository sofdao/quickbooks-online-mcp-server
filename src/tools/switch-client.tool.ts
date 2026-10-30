import { ToolDefinition } from "../types/tool-definition.js";
import { z } from "zod";
import { createClient } from "@supabase/supabase-js";
import { quickbooksClient } from "../clients/quickbooks-client.js";
import { getRequestContext } from "../clients/request-context.js";

const toolName = "switch_client";
const toolDescription =
  "Switch to a different QuickBooks Online client account. Use list_clients first to see available options.";

const toolSchema = z.object({
  slug: z.string().describe("The client slug to switch to (e.g. 'potluck-club')"),
});

const toolHandler = async (args: any) => {
  const { slug } = (args.params ?? {}) as z.infer<typeof toolSchema>;
  const supabaseUrl = process.env.SUPABASE_URL;
  const supabaseKey = process.env.SUPABASE_SERVICE_KEY;

  if (!supabaseUrl || !supabaseKey) {
    return {
      content: [{ type: "text" as const, text: "Supabase not configured — cannot switch clients." }],
    };
  }

  const supabase = createClient(supabaseUrl, supabaseKey);
  const { data, error } = await supabase
    .from("qbo_clients")
    .select("slug, name, realm_id, refresh_token, status, last_error")
    .eq("slug", slug)
    .single();

  if (error || !data) {
    return {
      content: [
        {
          type: "text" as const,
          text: `Client "${slug}" not found. Use list_clients to see available options.`,
        },
      ],
    };
  }

  const ctx = getRequestContext();
  if (ctx) {
    // Hosted server: the choice belongs to this MCP session only, and is
    // persisted so any instance serving the session sees it.
    try {
      await ctx.switchClient(data.slug, data.realm_id, data.refresh_token);
    } catch (switchErr: any) {
      return {
        content: [{ type: "text" as const, text: `Could not switch to "${data.name}": ${switchErr.message}` }],
      };
    }

    if (data.status === "needs_reconnect") {
      const url = ctx.connectUrl?.();
      return {
        content: [
          {
            type: "text" as const,
            text: `Switched to "${data.name}" (realm: ${data.realm_id}), but its QuickBooks authorization no longer works`
              + (data.last_error ? ` (${data.last_error})` : "")
              + `. QuickBooks calls will fail until the user reconnects it`
              + (url ? ` here: ${url}` : ".")
          },
        ],
      };
    }
  } else {
    // Single-company stdio server: reconfigure the process-wide client.
    quickbooksClient.reconfigure(data.refresh_token, data.realm_id, data.slug);
    process.env.QUICKBOOKS_REFRESH_TOKEN = data.refresh_token;
    process.env.QUICKBOOKS_REALM_ID = data.realm_id;
    process.env.QBO_CLIENT_NAME = data.slug;
  }

  try {
    await quickbooksClient.authenticate();
  } catch (authErr: any) {
    return {
      content: [
        {
          type: "text" as const,
          text: `Switched to "${data.name}" but authentication failed: ${authErr.message}`,
        },
      ],
    };
  }

  return {
    content: [
      {
        type: "text" as const,
        text: `Switched to "${data.name}" (realm: ${data.realm_id}). All subsequent QBO operations will use this account.`,
      },
    ],
  };
};

export const SwitchClientTool: ToolDefinition<typeof toolSchema> = {
  name: toolName,
  description: toolDescription,
  schema: toolSchema,
  handler: toolHandler as any,
};
