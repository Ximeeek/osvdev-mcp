import test from 'node:test';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createServer } from '../src/server.js';
import { OsvClient } from '../src/service.js';
import { Transport } from '../src/transport.js';
import { readConfig } from '../src/config.js';

test('MCP offline discovery/resources/prompts and invalid tool inputs work without upstream access', async () => {
  let fetches = 0;
  const service = new OsvClient(new Transport(readConfig({}), async () => { fetches++; throw new Error('offline'); }));
  const { server } = createServer(service);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'osvdev-test', version: '1' });
  try {
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    const tools = await client.listTools();
    assert.equal(tools.tools.length, 23);
    assert.equal(new Set(tools.tools.map(tool => tool.name)).size, 23);
    assert.ok(tools.tools.every(tool => tool.annotations?.destructiveHint === false));
    const status = await client.callTool({ name: 'source_status', arguments: {} });
    assert.equal(status.isError, undefined);
    assert.equal((status.structuredContent as any).networkChecked, false);
    assert.equal((await client.listResources()).resources[0]?.uri, 'osvdev://research-guide');
    assert.match((await client.readResource({ uri: 'osvdev://research-guide' })).contents[0]?.text as string, /Follow|Continuation|continuation/);
    assert.equal((await client.listPrompts()).prompts[0]?.name, 'research');
    const invalid = await client.callTool({ name: 'query_batch', arguments: { queries: new Array(26).fill({ name: 'x', ecosystem: 'npm' }) } });
    assert.equal(invalid.isError, true);
    assert.equal(fetches, 0);
    const missing = await client.callTool({ name: 'query_package', arguments: { name: 'example' } });
    assert.equal((missing.structuredContent as any).error.code, 'INVALID_INPUT');
    assert.equal(fetches, 0);
  } finally { await client.close(); await service.close(); await server.close(); }
});
