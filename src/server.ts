#!/usr/bin/env node
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';

const server = new McpServer({ name: 'osvdev-mcp', version: '1.0.0' });
server.registerTool('source_status', {
  description: 'Inspect local server identity without contacting OSV.dev.',
  inputSchema: {},
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
}, () => ({ content: [{ type: 'text', text: JSON.stringify({ name: 'osvdev-mcp', version: '1.0.0' }) }] }));
await server.connect(new StdioServerTransport());
