export type ProxyProtocol = 'http' | 'socks5';

export type TunnelStatus =
  | 'disconnected'
  | 'connecting'
  | 'connected'
  | 'disconnecting'
  | 'killswitch_blocking'
  | 'error';

export type LogLevel = 'info' | 'warn' | 'error' | 'debug';

export interface ProxySettings {
  proxyType: ProxyProtocol;
  host: string;
  port: number;
  username: string;
  password: string;
  killSwitch: boolean;
  bypassLan: boolean;
  blockUdpOnHttp: boolean;
  dnsServer: '1.1.1.1' | '8.8.8.8' | '9.9.9.9';
  customBypassCidrs: string[];
  mtu: number;
  /** HTTPS proxy: TLS to the proxy itself (My IP Hider domain gateways). */
  proxyTls?: boolean;
  /** TLS SNI/cert name when host is a pre-resolved IP (domain gateways). */
  tlsServerName?: string;
}

export interface TunnelLogEntry {
  id: string;
  timestamp: string;
  level: LogLevel;
  source: 'app' | 'sing-box' | 'kill-switch' | 'ip-check';
  message: string;
}

export interface RuntimeEnvironmentInfo {
  isElectron: boolean;
  platform: string;
  isAdmin: boolean;
  singboxInstalled: boolean;
  wintunInstalled: boolean;
  singboxVersion?: string;
  secureStorageAvailable: boolean;
}

export interface ConnectResponse {
  ok: boolean;
  status: TunnelStatus;
  error?: string;
}

/** One gateway to TCP-ping (the exact host:port a connection would use). */
export interface PingTarget {
  id: string;
  host: string;
  port: number;
}

export interface PingResult {
  id: string;
  ok: boolean;
  /** TCP connect time in milliseconds (no TLS handshake, no proxy auth). */
  latencyMs?: number;
  error?: string;
}

export interface NavidVpnDesktopAPI {
  getEnvironmentInfo: () => Promise<RuntimeEnvironmentInfo>;
  connect: (settings: ProxySettings) => Promise<ConnectResponse>;
  disconnect: () => Promise<ConnectResponse>;
  getStatus: () => Promise<{
    status: TunnelStatus;
    killSwitchActive: boolean;
    connectedSince: string | null;
  }>;
  relaunchAsAdmin: () => Promise<{ ok: boolean; error?: string }>;
  accountLogin: (email: string, password: string) => Promise<AccountResult>;
  accountRegister: (email: string, password: string) => Promise<AccountResult>;
  accountRecover: (email: string) => Promise<{ ok: boolean; error?: string }>;
  fetchGateways: (email: string) => Promise<GatewayListResult>;
  loadSavedAccount: () => Promise<{ email: string; password: string } | null>;
  saveAccount: (email: string, password: string) => Promise<{ ok: boolean; error?: string }>;
  clearSavedAccount: () => Promise<{ ok: boolean }>;
  /**
   * TCP-ping gateways from the Electron main process (limited concurrency).
   * Each result is also pushed live via onPingResult with the same runId,
   * so the UI can update rows as they finish.
   */
  pingServers: (runId: number, targets: PingTarget[]) => Promise<PingResult[]>;
  onPingResult: (cb: (payload: { runId: number; result: PingResult }) => void) => () => void;
  onStatusChange: (
    cb: (payload: { status: TunnelStatus; killSwitchActive: boolean; connectedSince: string | null; error?: string }) => void
  ) => () => void;
  onLog: (cb: (entry: TunnelLogEntry) => void) => () => void;
  getLogs: () => Promise<TunnelLogEntry[]>;
  testConnection: () => Promise<ConnectionTestResult>;
  clearFirewall: () => Promise<{ ok: boolean; error?: string }>;
}

export interface ConnectionTestResult {
  ok: boolean;
  /** Public IP seen from this machine (tunnel exit IP when connected). */
  ip?: string;
  httpsOk: boolean;
  latencyMs?: number;
  error?: string;
}

export interface GatewayServer {
  id: string;
  host: string;
  port: number;
  domainHost?: string;
  domainPort?: number;
  countryCode: string;
  countryName: string;
  cityName?: string;
  isFree: boolean;
}

export interface AccountSession {
  email: string;
  /** Subscription days remaining; negative = expired/free only. */
  validDays: number;
  totalDays: number;
}

export interface AccountResult {
  ok: boolean;
  session?: AccountSession;
  error?: string;
  errorCode?: number;
}

export interface GatewayListResult {
  ok: boolean;
  servers: GatewayServer[];
  premiumLocked?: boolean;
  error?: string;
}
