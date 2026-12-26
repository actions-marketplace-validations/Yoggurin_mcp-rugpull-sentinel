import { dispatchAlertWebhooks } from '../core/alerts.js';
import { hashServerTools } from '../core/canonical.js';
import { scanToolForPoisoning } from '../core/detector.js';
import { compareAgainstLockfile } from '../core/diff.js';
import { analyzeDriftWithGemini } from '../core/gemini-analyzer.js';
import { fetchRemoteMcpTools } from '../core/mcp-client.js';
import type { DriftAlertRecord, McpLockfile, MonitoredServer, ScannedServerData } from '../core/types.js';
import type { SentinelStore, WorkerEnv } from './store.js';

export interface WatchdogCheckResult {
  serverId: string;
  serverName: string;
  status: MonitoredServer['lastStatus'];
  serverSha256?: string;
  alertsCreated: number;
  error?: string;
}

/**
 * Per-invocation outbound budget. Cloudflare Workers allow 50 subrequests per invocation (Free) — an hourly cron
 * that called Gemini + N webhooks for every drift of every server could blow past it and die mid-run.
 */
export interface WatchdogBudget {
  /** Remaining external subrequests (fetch) for this invocation. */
  subrequests: number;
  /** Remaining Gemini forensic calls for this invocation (deterministic verdict when exhausted). */
  geminiCalls: number;
}

export const WATCHDOG_SUBREQUEST_BUDGET = 40; // keep 10 of the 50 as headroom
export const WATCHDOG_GEMINI_PER_TICK = 5;
export const WATCHDOG_MAX_SERVERS_PER_TICK = 8;
const COST_PER_SERVER_FETCH = 4; // initialize + initialized + tools/list (+1 redirect/page headroom)

export function createWatchdogBudget(overrides: Partial<WatchdogBudget> = {}): WatchdogBudget {
  return { subrequests: WATCHDOG_SUBREQUEST_BUDGET, geminiCalls: WATCHDOG_GEMINI_PER_TICK, ...overrides };
}

const SEVERITY_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, none: 0 };

function alertTargets(server: MonitoredServer, env: WorkerEnv): string[] {
  return Array.from(
    new Set(
      [server.webhookUrl, env.ALERT_WEBHOOK_URL, env.SLACK_WEBHOOK_URL, env.DISCORD_WEBHOOK_URL]
        .map((u) => u?.trim())
        .filter((u): u is string => Boolean(u))
    )
  );
}

async function verdictWithinBudget(
  drift: Parameters<typeof analyzeDriftWithGemini>[0],
  env: WorkerEnv,
  budget: WatchdogBudget
) {
  if (env.GEMINI_API_KEY && budget.geminiCalls > 0 && budget.subrequests > 0) {
    budget.geminiCalls--;
    budget.subrequests--;
    return analyzeDriftWithGemini(drift, env.GEMINI_API_KEY, env.GEMINI_MODEL);
  }
  // Deterministic offline verdict (no subrequest)
  return analyzeDriftWithGemini(drift, undefined, env.GEMINI_MODEL);
}

/** One digest webhook per server per check (highest severity alert + count), instead of one per drift. */
async function dispatchDigest(
  alerts: DriftAlertRecord[],
  server: MonitoredServer,
  env: WorkerEnv,
  budget: WatchdogBudget
): Promise<void> {
  if (alerts.length === 0) return;
  const targets = alertTargets(server, env);
  if (targets.length === 0) return;
  const affordable = targets.slice(0, Math.max(0, budget.subrequests));
  if (affordable.length === 0) return;
  budget.subrequests -= affordable.length;
  const top = [...alerts].sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0))[0];
  await dispatchAlertWebhooks(top, affordable, { extraCount: alerts.length - 1 });
}

export async function checkMonitoredServer(
  server: MonitoredServer,
  store: SentinelStore,
  env: WorkerEnv,
  budget: WatchdogBudget = createWatchdogBudget()
): Promise<WatchdogCheckResult> {
  const now = new Date().toISOString();
  const newAlerts: DriftAlertRecord[] = [];
  let headers: Record<string, string> = {};
  if (server.headersJson) {
    try {
      headers = JSON.parse(server.headersJson) as Record<string, string>;
    } catch {
      headers = {};
    }
  }

  try {
    budget.subrequests -= COST_PER_SERVER_FETCH;
    const tools = await fetchRemoteMcpTools(server.url, headers);
    const { serverSha256, toolsMap } = await hashServerTools(tools);
    const baseline = await store.getLatestSnapshot(server.id);

    let alertsCreated = 0;
    let nextStatus: MonitoredServer['lastStatus'] = 'clean';

    // Always check for static tool poisoning even on first baseline
    for (const tool of tools) {
      const scan = scanToolForPoisoning(tool);
      if (scan.findings.length > 0) {
        nextStatus = 'poisoned';
        if (!baseline) {
          const driftEvent = {
            serverName: server.name,
            toolName: tool.name,
            kind: 'tool_added' as const,
            severity: scan.maxSeverity === 'none' ? ('medium' as const) : scan.maxSeverity,
            afterSha256: toolsMap[tool.name].sha256,
            afterDescription: toolsMap[tool.name].description,
            afterSchema: toolsMap[tool.name].inputSchema,
            diffLines: [],
            findings: scan.findings,
          };
          const geminiVerdict = await verdictWithinBudget(driftEvent, env, budget);
          const alert: DriftAlertRecord = {
            id: `alert_${crypto.randomUUID()}`,
            serverId: server.id,
            serverName: server.name,
            toolName: tool.name,
            kind: 'tool_added',
            severity: driftEvent.severity,
            afterSha256: driftEvent.afterSha256,
            diffLines: [],
            findings: scan.findings,
            geminiVerdict,
            acknowledged: false,
            createdAt: now,
          };
          await store.saveAlert(alert);
          newAlerts.push(alert);
          alertsCreated++;
        }
      }
    }

    if (!baseline) {
      await store.saveSnapshot({
        id: `snap_${crypto.randomUUID()}`,
        serverId: server.id,
        serverSha256,
        tools: toolsMap,
        capturedAt: now,
      });
    } else if (baseline.serverSha256 !== serverSha256) {
      const syntheticLock: McpLockfile = {
        lockfileVersion: 1,
        generatedAt: baseline.capturedAt,
        generator: 'mcp-rugpull-sentinel',
        servers: {
          [server.name]: {
            transport: 'http',
            endpoint: server.url,
            serverSha256: baseline.serverSha256,
            toolCount: Object.keys(baseline.tools).length,
            tools: baseline.tools,
          },
        },
      };

      const currentData: Record<string, ScannedServerData> = {
        [server.name]: {
          serverName: server.name,
          transport: 'http',
          endpoint: server.url,
          tools,
        },
      };

      const report = await compareAgainstLockfile(syntheticLock, currentData);
      if (report.drifts.length > 0) {
        nextStatus = report.injectionDetected ? 'poisoned' : 'drift_detected';
        for (const drift of report.drifts) {
          const geminiVerdict = await verdictWithinBudget(drift, env, budget);
          const alert: DriftAlertRecord = {
            id: `alert_${crypto.randomUUID()}`,
            serverId: server.id,
            serverName: server.name,
            toolName: drift.toolName,
            kind: drift.kind,
            severity: drift.severity,
            beforeSha256: drift.beforeSha256,
            afterSha256: drift.afterSha256,
            diffLines: drift.diffLines,
            findings: drift.findings,
            geminiVerdict,
            acknowledged: false,
            createdAt: now,
          };
          await store.saveAlert(alert);
          newAlerts.push(alert);
          alertsCreated++;
        }
      }
    }

    await store.upsertServer({
      ...server,
      lastCheckedAt: now,
      lastStatus: nextStatus,
      lastServerSha256: serverSha256,
    });

    await dispatchDigest(newAlerts, server, env, budget);

    return {
      serverId: server.id,
      serverName: server.name,
      status: nextStatus,
      serverSha256,
      alertsCreated,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    await store.upsertServer({
      ...server,
      lastCheckedAt: now,
      lastStatus: 'error',
    });
    return {
      serverId: server.id,
      serverName: server.name,
      status: 'error',
      alertsCreated: 0,
      error: message,
    };
  }
}

export async function runHourlyWatchdog(
  store: SentinelStore,
  env: WorkerEnv,
  budget: WatchdogBudget = createWatchdogBudget(),
  maxServers = WATCHDOG_MAX_SERVERS_PER_TICK
): Promise<{ checked: number; deferred: number; alertsCreated: number; results: WatchdogCheckResult[] }> {
  // Oldest-checked first: servers not reached in this tick are picked first in the next one (round-robin).
  const servers = (await store.listServers())
    .filter((s) => s.enabled)
    .sort((a, b) => (a.lastCheckedAt ?? '').localeCompare(b.lastCheckedAt ?? ''));
  const results: WatchdogCheckResult[] = [];
  let alertsCreated = 0;

  for (const s of servers) {
    if (results.length >= maxServers || budget.subrequests < COST_PER_SERVER_FETCH) break;
    const res = await checkMonitoredServer(s, store, env, budget);
    alertsCreated += res.alertsCreated;
    results.push(res);
  }

  return { checked: results.length, deferred: servers.length - results.length, alertsCreated, results };
}
