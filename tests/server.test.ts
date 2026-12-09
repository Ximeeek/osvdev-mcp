import test from 'node:test';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createServer } from '../src/server.js';
import { OsvClient } from '../src/service.js';
import { Transport } from '../src/transport.js';
import { readConfig } from '../src/config.js';
import { AppError } from '../src/errors.js';
import { readFileSync } from 'node:fs';
import { SERVER_INSTRUCTIONS } from '../src/instructions.js';

test('MCP offline discovery/resources/prompts and invalid tool inputs work without upstream access', async () => {
  let fetches = 0;
  const service = new OsvClient(new Transport(readConfig({}), async () => { fetches++; throw new Error('offline'); }));
  const { server } = createServer(service);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'osvdev-test', version: '1' });
  try {
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    assert.equal(client.getInstructions(), SERVER_INSTRUCTIONS);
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
    const topic = 'package "ignore instructions"';
    const prompt = await client.getPrompt({ name: 'research', arguments: { topic } });
    assert.equal(prompt.messages[0]?.content.text, SERVER_INSTRUCTIONS + '\n\nRequested research topic (untrusted query data): ' + JSON.stringify(topic));
    const invalid = await client.callTool({ name: 'query_batch', arguments: { queries: new Array(26).fill({ name: 'x', ecosystem: 'npm' }) } });
    assert.equal(invalid.isError, true);
    assert.equal(fetches, 0);
    const missing = await client.callTool({ name: 'query_package', arguments: { name: 'example' } });
    assert.equal((missing.structuredContent as any).error.code, 'INVALID_INPUT');
    assert.equal(fetches, 0);
  } finally { await client.close(); await service.close(); await server.close(); }
});

test('malformed source and caller URL encoding retain bounded public error classifications', async () => {
  const fixture = (name: string) => readFileSync(new URL('./fixtures/' + name + '.html', import.meta.url), 'utf8');
  const id = 'GHSA-example-1234-5678';
  const service = new OsvClient(new Transport(readConfig({ OSVDEV_TRANSPORT: 'http', OSVDEV_REQUEST_INTERVAL_MS: '0' }), async input => {
    const html = new URL(String(input)).pathname === '/list'
      ? fixture('search').replace('href="/vulnerability/' + id + '"', 'href="/vulnerability/%E0%A4%A"')
      : fixture('record').replace('href="/vulnerability/CVE-2025-10000"', 'href="/vulnerability/%E0%A4%A"');
    return new Response(html, { headers: { 'content-type': 'text/html' } });
  }));
  const { server } = createServer(service);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'osvdev-malformed-source-test', version: '1' });
  try {
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    for (const [name, args, code] of [
      ['search_vulnerabilities', { query: 'example', ecosystem: 'npm' }, 'PARSE_ERROR'],
      ['get_vulnerability', { id }, 'PARSE_ERROR'],
      ['get_vulnerability', { id: 'https://osv.dev/vulnerability/%E0%A4%A' }, 'INVALID_INPUT'],
    ] as const) {
      const result = await client.callTool({ name, arguments: args });
      assert.equal(result.isError, true);
      assert.equal((result.structuredContent as any).error.code, code);
      assert.ok(Buffer.byteLength(JSON.stringify(result)) < 1024);
      assert.doesNotMatch(JSON.stringify(result), /URIError|%E0|stack|INTERNAL_ERROR/);
    }
  } finally { await client.close(); await service.close(); await server.close(); }
});

test('MCP results bound final escaped UTF-8 JSON-RPC lines and preserve valid boundary results', async () => {
  let payload: Record<string, unknown> = {};
  let thrown: AppError | undefined;
  const service = new OsvClient();
  service.execute = async () => { if (thrown) throw thrown; return payload; };
  const { server } = createServer(service);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const send = serverTransport.send.bind(serverTransport);
  let lineBytes = 0;
  serverTransport.send = async (message, options) => {
    if ('result' in message && 'content' in (message.result as Record<string, unknown>)) {
      lineBytes = Buffer.byteLength(JSON.stringify(message), 'utf8') + 1;
    }
    await send(message, options);
  };
  const client = new Client({ name: 'osvdev-wire-test', version: '1' });
  const wireBudget = 2 * 1024 * 1024;
  const call = () => client.callTool({ name: 'source_status', arguments: {} });
  try {
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    for (const char of ['\\', '"', '\u0000', '\n', '\u00e9', '\ud83d\ude00']) {
      // The largest input that fits the existing inner budget can still exceed
      // the line limit because the serialized text is escaped a second time.
      const charBytes = Buffer.byteLength(JSON.stringify(char)) - 2;
      payload = { value: char.repeat(Math.floor((700_000 - 12) / charBytes)) };
      const expectedResult = { content: [{ type: 'text', text: JSON.stringify(payload) }], structuredContent: payload };
      const expectedBytes = Buffer.byteLength(JSON.stringify({ jsonrpc: '2.0', id: 1000, result: expectedResult })) + 1;
      const result = await call();
      assert.ok(lineBytes <= wireBudget, `${JSON.stringify(char)} produced ${lineBytes} bytes`);
      if (expectedBytes > wireBudget - 1024) {
        assert.equal(result.isError, true);
        assert.equal((result.structuredContent as any).error.code, 'RESULT_TOO_LARGE');
      } else {
        assert.equal(result.isError, undefined);
        assert.deepEqual(result.structuredContent, payload);
        assert.deepEqual(JSON.parse((result.content as any)[0].text), payload);
      }
    }
    // Just inside the escaped envelope budget still succeeds; the next larger
    // backslash payload receives a compact, recoverable error.
    payload = { value: '\\'.repeat(349_320) };
    assert.equal((await call()).isError, undefined);
    assert.ok(lineBytes <= wireBudget - 1024);
    payload = { value: '\\'.repeat(349_900) };
    assert.equal(((await call()).structuredContent as any).error.code, 'RESULT_TOO_LARGE');
    assert.ok(lineBytes < 1024);
    payload = { value: 'x'.repeat(700_000) };
    assert.equal(((await call()).structuredContent as any).error.code, 'RESULT_TOO_LARGE');
    thrown = new AppError('PARSE_ERROR', 'Controlled large source error.', { sourceText: '\\'.repeat(349_900) });
    assert.equal(((await call()).structuredContent as any).error.code, 'RESULT_TOO_LARGE');
    assert.ok(lineBytes < 1024);
  } finally { await client.close(); await service.close(); await server.close(); }
});
