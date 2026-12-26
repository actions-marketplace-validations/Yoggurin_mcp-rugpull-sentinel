import type { McpToolDefinition } from './types.js';

const MAX_MCP_RESPONSE_BYTES = 10 * 1024 * 1024; // 10 MB

function isPrivateOrMetadataIp(host: string): boolean {
  const clean = host.replace(/^\[|\]$/g, '').toLowerCase();
  if (!clean) return true;
  if (
    clean === 'localhost' ||
    clean.endsWith('.localhost') ||
    clean.endsWith('.local') ||
    clean.endsWith('.internal') ||
    clean === 'metadata.google.internal' ||
    clean === 'metadata.goog'
  ) {
    return true;
  }

  // IPv4 literal check
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(clean);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }

  // IPv6 literal / mapped IPv4 check
  if (clean.includes(':')) {
    if (clean === '::' || clean === '::1') return true;
    // fe80::/10 link-local, fc00::/7 ULA, ff00::/8 multicast, 2001:db8::/32 doc, 64:ff9b::/96 NAT64
    if (/^fe[89ab][0-9a-f]?:/.test(clean) || /^f[cd][0-9a-f]{0,2}:/.test(clean) || clean.startsWith('ff')) return true;
    if (clean.startsWith('2001:db8:') || clean.startsWith('64:ff9b:')) return true;
    // Deprecated IPv4-compatible ::a.b.c.d / ::hhhh:hhhh (but not ::ffff: mapped, handled below)
    if (clean.startsWith('::') && !clean.startsWith('::ffff:')) return true;
    if (clean.startsWith('::ffff:')) {
      const mapped = clean.slice('::ffff:'.length);
      if (isPrivateOrMetadataIp(mapped)) return true;
      const hexMapped = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(mapped);
      if (hexMapped) {
        const hi = parseInt(hexMapped[1], 16);
        const lo = parseInt(hexMapped[2], 16);
        const dotted = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        if (isPrivateOrMetadataIp(dotted)) return true;
      }
    }
  }
  return false;
}

export function assertSafeRemoteMcpUrl(rawUrl: string, allowPrivate = false): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid MCP server URL: ${rawUrl}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported MCP URL protocol: ${parsed.protocol}`);
  }
  if (!allowPrivate && isPrivateOrMetadataIp(parsed.hostname)) {
    throw new Error(`Blocked SSRF target host: ${parsed.hostname}`);
  }
  return parsed;
}

export function allowPrivateFromEnv(): boolean {
  return typeof process !== 'undefined' && process.env?.MCP_SENTINEL_ALLOW_PRIVATE === '1';
}

/**
 * Outbound alert webhooks: https + public host only (http/private only when MCP_SENTINEL_ALLOW_PRIVATE=1 for local tests).
 */
export function assertSafeWebhookUrl(rawUrl: string, allowPrivate = false): URL {
  const parsed = assertSafeRemoteMcpUrl(rawUrl, allowPrivate);
  if (!allowPrivate && parsed.protocol !== 'https:') {
    throw new Error('Webhook URL must use https://');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Webhook URL must not embed credentials');
  }
  return parsed;
}

export const MAX_REDIRECT_HOPS = 3;

/**
 * fetch() with redirect:'manual' and SSRF re-validation of every Location hop (max 3 hops).
 * 307/308 keep method+body; 301/302/303 switch to GET without body (RFC 9110).
 */
export async function safeFetchWithRedirects(
  rawUrl: string,
  init: RequestInit,
  opts: { allowPrivate?: boolean; validate?: (u: string, allowPrivate: boolean) => URL; maxHops?: number } = {}
): Promise<Response> {
  const allowPrivate = opts.allowPrivate ?? false;
  const validate = opts.validate ?? assertSafeRemoteMcpUrl;
  const maxHops = opts.maxHops ?? MAX_REDIRECT_HOPS;
  let current = validate(rawUrl, allowPrivate).toString();
  let reqInit: RequestInit = { ...init, redirect: 'manual' };
  for (let hop = 0; ; hop++) {
    const res = await fetch(current, reqInit);
    if (res.status < 300 || res.status >= 400 || res.status === 304) return res;
    const loc = res.headers.get('Location');
    if (!loc) return res;
    if (hop >= maxHops) {
      throw new Error(`Too many redirects (>${maxHops})`);
    }
    const next = new URL(loc, current).toString();
    current = validate(next, allowPrivate).toString();
    if (res.status === 301 || res.status === 302 || res.status === 303) {
      const { body: _b, ...rest } = reqInit;
      void _b;
      const h = new Headers(rest.headers);
      h.delete('Content-Type');
      reqInit = { ...rest, method: 'GET', headers: h, redirect: 'manual' };
    }
  }
}

async function readTextWithLimit(res: Response, maxBytes: number): Promise<string> {
  const lenHdr = res.headers.get('content-length');
  if (lenHdr && Number(lenHdr) > maxBytes) {
    throw new Error(`MCP response exceeds ${maxBytes} bytes limit.`);
  }
  if (!res.body) {
    const txt = await res.text();
    if (new TextEncoder().encode(txt).byteLength > maxBytes) {
      throw new Error(`MCP response exceeds ${maxBytes} bytes limit.`);
    }
    return txt;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new Error(`MCP response exceeds ${maxBytes} bytes limit.`);
      }
      chunks.push(value);
    }
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

interface JsonRpcResponse {
  jsonrpc?: string;
  id?: string | number | null;
  result?: Record<string, unknown>;
  error?: { code: number; message: string; data?: unknown };
}

function parseJsonOrSse(bodyText: string, contentType: string | null): JsonRpcResponse {
  const trimmed = bodyText.trim();
  if (!trimmed) return {};
  if (contentType?.includes('text/event-stream') || trimmed.startsWith('data:') || trimmed.startsWith('event:')) {
    const lines = trimmed.split(/\r?\n/);
    let lastParsed: JsonRpcResponse = {};
    for (const line of lines) {
      if (line.startsWith('data:')) {
        const payload = line.slice(5).trim();
        if (!payload || payload === '[DONE]') continue;
        try {
          lastParsed = JSON.parse(payload) as JsonRpcResponse;
        } catch {
          // ignore non-json SSE keepalive lines
        }
      }
    }
    return lastParsed;
  }
  return JSON.parse(trimmed) as JsonRpcResponse;
}

async function postJsonRpc(
  url: string,
  body: Record<string, unknown>,
  headers: Record<string, string>,
  sessionId: string | undefined,
  timeoutMs: number,
  allowPrivate = false
): Promise<{ payload: JsonRpcResponse; sessionId?: string }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const reqHeaders: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      ...headers,
    };
    if (sessionId) {
      reqHeaders['Mcp-Session-Id'] = sessionId;
    }

    const res = await safeFetchWithRedirects(
      url,
      {
        method: 'POST',
        headers: reqHeaders,
        body: JSON.stringify(body),
        signal: controller.signal,
      },
      { allowPrivate }
    );

    if (!res.ok) {
      const errText = await res.text().catch(() => '');
      throw new Error(`HTTP ${res.status} from MCP server: ${errText.slice(0, 200)}`);
    }

    const nextSession = res.headers.get('Mcp-Session-Id') ?? res.headers.get('mcp-session-id') ?? sessionId;
    const text = await readTextWithLimit(res, MAX_MCP_RESPONSE_BYTES);
    const payload = text.trim() ? parseJsonOrSse(text, res.headers.get('content-type')) : {};
    return { payload, sessionId: nextSession };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Connects to a remote Streamable HTTP / JSON-RPC MCP endpoint and retrieves its full tools/list.
 */
export async function fetchRemoteMcpTools(
  url: string,
  headers: Record<string, string> = {},
  timeoutMs = 15000,
  options?: { allowPrivate?: boolean }
): Promise<McpToolDefinition[]> {
  const allowPrivate = options?.allowPrivate ?? allowPrivateFromEnv();
  assertSafeRemoteMcpUrl(url, allowPrivate);
  let sessionId: string | undefined;

  // 1. initialize
  try {
    const initRes = await postJsonRpc(
      url,
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'mcp-rugpull-sentinel', version: '1.0.0' },
        },
      },
      headers,
      undefined,
      timeoutMs,
      allowPrivate
    );
    sessionId = initRes.sessionId;
  } catch (err) {
    // Some stateless servers skip initialize and only respond to tools/list; continue if tools/list succeeds
    void err;
  }

  // 2. notifications/initialized (best-effort)
  if (sessionId) {
    await postJsonRpc(
      url,
      { jsonrpc: '2.0', method: 'notifications/initialized', params: {} },
      headers,
      sessionId,
      timeoutMs,
      allowPrivate
    ).catch(() => undefined);
  }

  // 3. Paginated tools/list
  const allTools: McpToolDefinition[] = [];
  let cursor: string | undefined;
  let pageCount = 0;

  do {
    pageCount++;
    const params = cursor ? { cursor } : {};
    const listRes = await postJsonRpc(
      url,
      {
        jsonrpc: '2.0',
        id: 10 + pageCount,
        method: 'tools/list',
        params,
      },
      headers,
      sessionId,
      timeoutMs,
      allowPrivate
    );

    if (listRes.payload.error) {
      throw new Error(`MCP tools/list error (${listRes.payload.error.code}): ${listRes.payload.error.message}`);
    }

    const result = listRes.payload.result ?? {};
    const tools = Array.isArray(result.tools) ? (result.tools as McpToolDefinition[]) : [];
    allTools.push(...tools);
    cursor = typeof result.nextCursor === 'string' && result.nextCursor.length > 0 ? result.nextCursor : undefined;
  } while (cursor && pageCount < 20);

  return allTools;
}
