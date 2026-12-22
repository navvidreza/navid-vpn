import { app } from 'electron';
import { ChildProcess, execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { buildSingboxConfig, validateProxySettings } from '../shared/singboxConfig';
import type { ConnectionTestResult, LogLevel, ProxySettings, TunnelLogEntry, TunnelStatus } from '../shared/types';
import {
  disengageFailClosedBlock,
  engageFailClosedBlock,
  resolveProxyIpv4List,
} from './killSwitch';

const execFileAsync = promisify(execFile);

export class SingboxManager {
  private proc: ChildProcess | null = null;
  private status: TunnelStatus = 'disconnected';
  private killSwitchActive = false;
  private connectedSince: string | null = null;
  private intentConnected = false;
  private activeSettings: ProxySettings | null = null;
  private resolvedProxyIps: string[] = [];
  private healthTimer: NodeJS.Timeout | null = null;
  private consecutiveFailures = 0;
  private logBuffer: TunnelLogEntry[] = [];

  private readonly onStatus: (payload: {
    status: TunnelStatus;
    killSwitchActive: boolean;
    connectedSince: string | null;
    error?: string;
  }) => void;
  private readonly onLog: (entry: TunnelLogEntry) => void;

  constructor(
    onStatus: SingboxManager['onStatus'],
    onLog: SingboxManager['onLog']
  ) {
    this.onStatus = onStatus;
    this.onLog = onLog;
  }

  public getState() {
    return {
      status: this.status,
      killSwitchActive: this.killSwitchActive,
      connectedSince: this.connectedSince,
    };
  }

  public getBinDir(): string {
    if (app.isPackaged) {
      return path.join(process.resourcesPath, 'bin');
    }
    return path.resolve(__dirname, '..', '..', 'resources', 'bin');
  }

  public getSingboxPath(): string {
    const exeName = process.platform === 'win32' ? 'sing-box.exe' : 'sing-box';
    return path.join(this.getBinDir(), exeName);
  }

  public getWintunPath(): string {
    return path.join(this.getBinDir(), 'wintun.dll');
  }

  public hasCoreBinaries(): { singboxInstalled: boolean; wintunInstalled: boolean } {
    return {
      singboxInstalled: fs.existsSync(this.getSingboxPath()),
      wintunInstalled: fs.existsSync(this.getWintunPath()),
    };
  }

  public async getSingboxVersion(): Promise<string | undefined> {
    const bin = this.getSingboxPath();
    if (!fs.existsSync(bin)) return undefined;
    try {
      const { stdout } = await execFileAsync(bin, ['version'], { windowsHide: true });
      const firstLine = stdout.split(/\r?\n/)[0]?.trim();
      return firstLine || undefined;
    } catch {
      return undefined;
    }
  }

  public async isAdministrator(): Promise<boolean> {
    if (process.platform !== 'win32') return false;
    try {
      await execFileAsync('net', ['session'], { windowsHide: true });
      return true;
    } catch {
      return false;
    }
  }

  private emitLog(
    level: LogLevel,
    source: TunnelLogEntry['source'],
    message: string
  ): void {
    const entry: TunnelLogEntry = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      timestamp: new Date().toISOString(),
      level,
      source,
      message,
    };
    this.logBuffer.push(entry);
    if (this.logBuffer.length > 300) this.logBuffer.splice(0, this.logBuffer.length - 300);
    this.onLog(entry);
  }

  public getLogs(): TunnelLogEntry[] {
    return [...this.logBuffer];
  }

  /**
   * Real traffic test from this machine: while the TUN is up these requests
   * go through the tunnel, so the returned IP is the gateway exit IP.
   */
  public async testConnection(): Promise<ConnectionTestResult> {
    const started = Date.now();
    let ip: string | undefined;
    let httpsOk = false;
    let error: string | undefined;
    try {
      const res = await fetch('https://api.ipify.org?format=json', {
        signal: AbortSignal.timeout(12000),
      });
      if (!res.ok) throw new Error(`ipify HTTP ${res.status}`);
      const body = (await res.json()) as { ip?: string };
      ip = body.ip;
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
    try {
      const res = await fetch('https://www.google.com/generate_204', {
        signal: AbortSignal.timeout(12000),
      });
      httpsOk = res.status === 204 || res.ok;
    } catch (err) {
      if (!error) error = err instanceof Error ? err.message : String(err);
    }
    const result: ConnectionTestResult = {
      ok: Boolean(ip) && httpsOk,
      ip,
      httpsOk,
      latencyMs: Date.now() - started,
      error: ip && httpsOk ? undefined : error,
    };
    this.emitLog(
      result.ok ? 'info' : 'error',
      'ip-check',
      result.ok
        ? `Connection test OK: public IP ${ip}, HTTPS reachable (${result.latencyMs} ms).`
        : `Connection test FAILED: ip=${ip ?? 'none'}, https=${httpsOk}, error=${error ?? 'unknown'}`
    );
    return result;
  }

  /** Manual escape hatch: remove kill-switch firewall rules. */
  public async clearKillSwitch(): Promise<{ ok: boolean; error?: string }> {
    try {
      await disengageFailClosedBlock();
      this.killSwitchActive = false;
      this.emitLog('warn', 'kill-switch', 'Kill Switch firewall rules removed manually.');
      if (this.status === 'killswitch_blocking') {
        this.intentConnected = false;
        this.setStatus('disconnected');
      }
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  }

  private setStatus(status: TunnelStatus, error?: string): void {
    this.status = status;
    this.onStatus({
      status,
      killSwitchActive: this.killSwitchActive,
      connectedSince: this.connectedSince,
      error,
    });
  }

  private getRuntimeConfigPath(): string {
    return path.join(app.getPath('userData'), 'runtime-config.json');
  }

  private cleanupRuntimeConfig(): void {
    const cfgPath = this.getRuntimeConfigPath();
    try {
      if (fs.existsSync(cfgPath)) {
        fs.unlinkSync(cfgPath);
      }
    } catch {
      // ignore
    }
  }

  private probeTcpReachable(host: string, port: number, timeoutMs = 3500): Promise<boolean> {
    return new Promise((resolve) => {
      const sock = net.connect({ host, port });
      const timer = setTimeout(() => {
        sock.destroy();
        resolve(false);
      }, timeoutMs);

      sock.once('connect', () => {
        clearTimeout(timer);
        sock.destroy();
        resolve(true);
      });
      sock.once('error', () => {
        clearTimeout(timer);
        sock.destroy();
        resolve(false);
      });
    });
  }

  private startProxyHeartbeat(settings: ProxySettings): void {
    this.stopProxyHeartbeat();
    this.consecutiveFailures = 0;

    this.healthTimer = setInterval(async () => {
      if (!this.intentConnected || this.status !== 'connected') return;
      const targetIp = this.resolvedProxyIps[0] || settings.host.trim();
      const alive = await this.probeTcpReachable(targetIp, settings.port, 3500);

      if (alive) {
        this.consecutiveFailures = 0;
        return;
      }

      this.consecutiveFailures += 1;
      this.emitLog(
        'warn',
        'kill-switch',
        `Proxy heartbeat missed (${this.consecutiveFailures}/3) for ${settings.host}:${settings.port}.`
      );

      if (this.consecutiveFailures >= 3 && settings.killSwitch) {
        this.emitLog(
          'error',
          'kill-switch',
          'Proxy server became unreachable. Engaging Kill Switch firewall block to prevent IP/DNS leaks.'
        );
        await this.triggerKillSwitchLock();
      }
    }, 6000);
  }

  private stopProxyHeartbeat(): void {
    if (this.healthTimer) {
      clearInterval(this.healthTimer);
      this.healthTimer = null;
    }
  }

  private async triggerKillSwitchLock(): Promise<void> {
    this.stopProxyHeartbeat();
    await this.terminateProcessOnly();
    try {
      await engageFailClosedBlock(this.resolvedProxyIps);
      this.killSwitchActive = true;
      this.connectedSince = null;
      this.setStatus(
        'killswitch_blocking',
        'Proxy dropped while Kill Switch was armed. Non-LAN traffic is blocked until you click Disconnect.'
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.emitLog('error', 'kill-switch', `Failed to apply Windows Firewall Kill Switch: ${msg}`);
      this.setStatus('error', msg);
    }
  }

  private async terminateProcessOnly(): Promise<void> {
    const child = this.proc;
    this.proc = null;
    if (!child || child.exitCode !== null) {
      this.cleanupRuntimeConfig();
      return;
    }

    await new Promise<void>((resolve) => {
      const forceTimer = setTimeout(() => {
        if (process.platform === 'win32' && child.pid) {
          execFile('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true }, () =>
            resolve()
          );
        } else {
          child.kill('SIGKILL');
          resolve();
        }
      }, 3000);

      child.once('exit', () => {
        clearTimeout(forceTimer);
        resolve();
      });

      try {
        child.kill('SIGINT');
      } catch {
        clearTimeout(forceTimer);
        resolve();
      }
    });

    this.cleanupRuntimeConfig();
  }

  public async connect(settings: ProxySettings): Promise<{ ok: boolean; error?: string }> {
    if (this.status === 'connecting' || this.status === 'connected') {
      return { ok: false, error: 'Tunnel is already active or connecting.' };
    }

    const validation = validateProxySettings(settings);
    if (!validation.valid) {
      return { ok: false, error: validation.errors.join(' ') };
    }

    if (process.platform !== 'win32') {
      const msg = 'Windows Wintun TUN routing is only supported on Windows.';
      this.emitLog('error', 'app', msg);
      return { ok: false, error: msg };
    }

    const isAdmin = await this.isAdministrator();
    if (!isAdmin) {
      const msg = 'Administrator privileges are required to create the Wintun adapter and configure routes.';
      this.emitLog('error', 'app', msg);
      return { ok: false, error: msg };
    }

    const { singboxInstalled, wintunInstalled } = this.hasCoreBinaries();
    if (!singboxInstalled || !wintunInstalled) {
      const msg = `Missing core binaries in ${this.getBinDir()} (sing-box.exe: ${singboxInstalled}, wintun.dll: ${wintunInstalled}). Run "npm run fetch:core".`;
      this.emitLog('error', 'app', msg);
      return { ok: false, error: msg };
    }

    this.intentConnected = true;
    this.activeSettings = settings;
    this.setStatus('connecting');
    await disengageFailClosedBlock();
    this.killSwitchActive = false;

    this.emitLog('info', 'app', `Resolving proxy endpoint ${settings.host}:${settings.port}...`);
    this.resolvedProxyIps = await resolveProxyIpv4List(settings.host);
    const probeTarget = this.resolvedProxyIps[0] || settings.host.trim();
    const reachable = await this.probeTcpReachable(probeTarget, settings.port, 5000);

    if (!reachable) {
      this.intentConnected = false;
      const msg = `Cannot reach proxy ${settings.host}:${settings.port}. Check host, port, or internet connection.`;
      this.emitLog('error', 'app', msg);
      this.setStatus('error', msg);
      return { ok: false, error: msg };
    }

    // Connect to the pre-resolved gateway IP (TLS SNI stays the domain).
    // Resolving the gateway hostname from inside the tunnel depended on
    // local DNS + strict_route and could fail after the TUN came up,
    // leaving sing-box unable to reach its own proxy.
    const configSettings: ProxySettings =
      this.resolvedProxyIps[0] && this.resolvedProxyIps[0] !== settings.host.trim()
        ? { ...settings, host: this.resolvedProxyIps[0], tlsServerName: settings.host.trim() }
        : settings;
    this.emitLog(
      'info',
      'app',
      `Gateway endpoint: ${configSettings.host}:${settings.port}` +
        (configSettings.tlsServerName ? ` (TLS SNI ${configSettings.tlsServerName})` : '')
    );
    const configObj = buildSingboxConfig(configSettings);
    const cfgPath = this.getRuntimeConfigPath();
    fs.mkdirSync(path.dirname(cfgPath), { recursive: true });
    fs.writeFileSync(cfgPath, JSON.stringify(configObj, null, 2), { encoding: 'utf8', mode: 0o600 });

    const singboxExe = this.getSingboxPath();
    try {
      await execFileAsync(singboxExe, ['check', '-c', cfgPath], {
        cwd: this.getBinDir(),
        windowsHide: true,
      });
    } catch (err) {
      this.intentConnected = false;
      this.cleanupRuntimeConfig();
      const msg = `sing-box configuration check failed: ${err instanceof Error ? err.message : String(err)}`;
      this.emitLog('error', 'sing-box', msg);
      this.setStatus('error', msg);
      return { ok: false, error: msg };
    }

    this.emitLog(
      'info',
      'app',
      `Starting sing-box core with Wintun TUN (auto_route, strict_route, DNS via ${settings.dnsServer})...`
    );

    const child = spawn(singboxExe, ['run', '-c', cfgPath], {
      cwd: this.getBinDir(),
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    this.proc = child;

    const handleLines = (chunk: Buffer, defaultLevel: LogLevel) => {
      const lines = chunk.toString('utf8').split(/\r?\n/);
      for (const line of lines) {
        const clean = line.trim();
        if (!clean) continue;
        const lower = clean.toLowerCase();
        const level: LogLevel =
          lower.includes('fatal') || lower.includes('error')
            ? 'error'
            : lower.includes('warn')
              ? 'warn'
              : defaultLevel;
        this.emitLog(level, 'sing-box', clean);
      }
    };

    child.stdout?.on('data', (d: Buffer) => handleLines(d, 'info'));
    child.stderr?.on('data', (d: Buffer) => handleLines(d, 'info'));

    child.once('exit', async (code, signal) => {
      this.stopProxyHeartbeat();
      this.cleanupRuntimeConfig();
      this.proc = null;

      if (this.intentConnected) {
        this.emitLog(
          'error',
          'sing-box',
          `sing-box exited unexpectedly (code=${code ?? 'null'}, signal=${signal ?? 'none'}).`
        );
        if (this.activeSettings?.killSwitch) {
          await this.triggerKillSwitchLock();
        } else {
          this.intentConnected = false;
          this.connectedSince = null;
          this.setStatus('error', `sing-box exited unexpectedly (code ${code ?? 'unknown'}).`);
        }
      } else {
        this.connectedSince = null;
        this.setStatus('disconnected');
      }
    });

    // Give sing-box 1200ms to bring up Wintun adapter before marking connected
    await new Promise((r) => setTimeout(r, 1200));
    if (!this.proc || this.proc.exitCode !== null) {
      this.intentConnected = false;
      const msg = 'sing-box failed to initialize Wintun TUN interface. Check logs for details.';
      this.setStatus('error', msg);
      return { ok: false, error: msg };
    }

    this.connectedSince = new Date().toISOString();
    this.setStatus('connected');
    this.emitLog(
      'info',
      'app',
      `System tunnel active via ${settings.proxyType.toUpperCase()} ${settings.host}:${settings.port}. Kill Switch: ${settings.killSwitch ? 'ARMED' : 'OFF'}.`
    );

    if (settings.killSwitch) {
      this.startProxyHeartbeat(settings);
    }

    // Verify real traffic shortly after connect; result lands in the log
    // (diagnostics panel) instead of silently claiming "connected".
    setTimeout(() => {
      if (this.status === 'connected') void this.testConnection();
    }, 3000);

    return { ok: true };
  }

  public async disconnect(): Promise<{ ok: boolean; error?: string }> {
    this.intentConnected = false;
    this.stopProxyHeartbeat();
    this.setStatus('disconnecting');
    this.emitLog('info', 'app', 'Stopping tunnel and restoring Windows routing table...');

    await this.terminateProcessOnly();
    await disengageFailClosedBlock();
    this.killSwitchActive = false;
    this.connectedSince = null;
    this.setStatus('disconnected');
    this.emitLog('info', 'app', 'Tunnel disconnected cleanly.');

    return { ok: true };
  }
}
