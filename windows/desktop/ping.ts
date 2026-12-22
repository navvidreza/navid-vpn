import * as net from 'node:net';
import type { PingResult, PingTarget } from '../shared/types';

const PING_TIMEOUT_MS = 3000;
const PING_CONCURRENCY = 10;
const MAX_TARGETS = 500;

function isValidTarget(t: PingTarget): boolean {
  return (
    typeof t?.id === 'string' &&
    t.id.length > 0 &&
    typeof t.host === 'string' &&
    t.host.trim().length > 0 &&
    t.host.length <= 253 &&
    !/\s/.test(t.host) &&
    Number.isInteger(t.port) &&
    t.port >= 1 &&
    t.port <= 65535
  );
}

/**
 * TCP connect latency to a gateway host:port, measured in the main process.
 * This is connect time only — no TLS handshake and no proxy authentication —
 * which is what makes it comparable across all gateways.
 */
export function pingTcp(target: PingTarget, timeoutMs = PING_TIMEOUT_MS): Promise<PingResult> {
  return new Promise((resolve) => {
    const startedAt = Date.now();
    let settled = false;
    const sock = net.connect({ host: target.host.trim(), port: target.port });
    const timer = setTimeout(() => {
      sock.destroy();
      done({ id: target.id, ok: false, error: 'timeout' });
    }, timeoutMs);
    const done = (result: PingResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };

    sock.once('connect', () => {
      const latencyMs = Math.max(1, Date.now() - startedAt);
      sock.destroy();
      done({ id: target.id, ok: true, latencyMs });
    });
    sock.once('timeout', () => {
      sock.destroy();
      done({ id: target.id, ok: false, error: 'timeout' });
    });
    sock.once('error', (err: NodeJS.ErrnoException) => {
      sock.destroy();
      done({ id: target.id, ok: false, error: err.code ?? err.message });
    });
  });
}

/**
 * Pings all targets with limited concurrency, invoking onResult as each one
 * finishes so the UI can update rows live. Resolves with every result.
 */
export async function pingServers(
  targets: PingTarget[],
  onResult?: (result: PingResult) => void
): Promise<PingResult[]> {
  const valid = (Array.isArray(targets) ? targets : []).filter(isValidTarget).slice(0, MAX_TARGETS);
  const results: PingResult[] = new Array(valid.length);
  let nextIndex = 0;

  async function worker(): Promise<void> {
    while (nextIndex < valid.length) {
      const index = nextIndex;
      nextIndex += 1;
      const result = await pingTcp(valid[index]);
      results[index] = result;
      onResult?.(result);
    }
  }

  const workers = Array.from({ length: Math.min(PING_CONCURRENCY, valid.length) }, () => worker());
  await Promise.all(workers);
  return results;
}
