import { allowPrivateFromEnv, assertSafeWebhookUrl, safeFetchWithRedirects } from './mcp-client.js';
import type { DriftAlertRecord } from './types.js';

export interface WebhookDeliveryResult {
  url: string;
  ok: boolean;
  status?: number;
  error?: string;
}

export async function dispatchAlertWebhooks(
  alert: DriftAlertRecord,
  targets: Array<string | undefined>,
  options?: { allowPrivate?: boolean; extraCount?: number }
): Promise<WebhookDeliveryResult[]> {
  const allowPrivate = options?.allowPrivate ?? allowPrivateFromEnv();
  const uniqueUrls = Array.from(
    new Set(targets.map((u) => u?.trim()).filter((u): u is string => Boolean(u && /^https?:\/\//i.test(u))))
  );
  if (uniqueUrls.length === 0) return [];

  const extra = options?.extraCount && options.extraCount > 0 ? ` (+${options.extraCount} more drift(s) in this check)` : '';
  const headline = `[MCP Rug-Pull Sentinel] ${alert.severity.toUpperCase()} ${alert.kind} on ${alert.serverName}/${alert.toolName}${extra}`;
  const summary = alert.geminiVerdict?.executiveSummary ?? `Detected ${alert.findings.length} finding(s).`;

  const results: WebhookDeliveryResult[] = [];
  for (const url of uniqueUrls) {
    // SSRF guard: https + public host only, re-validated on every redirect hop (max 3).
    try {
      assertSafeWebhookUrl(url, allowPrivate);
    } catch (err) {
      results.push({ url, ok: false, error: err instanceof Error ? err.message : String(err) });
      continue;
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      const isDiscord = url.includes('discord.com/api/webhooks');
      const isSlack = url.includes('hooks.slack.com');
      const body = isDiscord
        ? { content: `**${headline}**\n${summary}\nVerdict: \`${alert.geminiVerdict?.verdict ?? 'SUSPICIOUS_DRIFT'}\`` }
        : isSlack
          ? { text: `*${headline}*\n${summary}\nVerdict: \`${alert.geminiVerdict?.verdict ?? 'SUSPICIOUS_DRIFT'}\`` }
          : { event: 'mcp.rugpull.alert', headline, summary, alert };

      const res = await safeFetchWithRedirects(
        url,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
          signal: controller.signal,
        },
        { allowPrivate, validate: assertSafeWebhookUrl }
      );
      results.push({ url, ok: res.ok, status: res.status });
    } catch (err) {
      results.push({ url, ok: false, error: err instanceof Error ? err.message : String(err) });
    } finally {
      clearTimeout(timer);
    }
  }
  return results;
}
