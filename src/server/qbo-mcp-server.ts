import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

export class QuickbooksMCPServer {
  private static instance: McpServer | null = null;

  private constructor() {}

  public static GetServer(): McpServer {
    if (QuickbooksMCPServer.instance === null) {
      QuickbooksMCPServer.instance = QuickbooksMCPServer.CreateServer();
    }
    return QuickbooksMCPServer.instance;
  }

  // Build a fresh McpServer instance. Used by the stateless HTTP transport,
  // which needs an independent server per request — a shared singleton would
  // accumulate duplicate tool registrations and let concurrent requests
  // collide on a single transport.
  public static CreateServer(): McpServer {
    return new McpServer(
      {
        name: "QuickBooks Online MCP Server",
        version: "1.0.0",
      },
      {
        capabilities: {
          tools: {},
        },
      }
    );
  }
}