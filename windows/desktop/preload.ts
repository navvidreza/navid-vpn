import { contextBridge, ipcRenderer } from 'electron';
import type {
  NavidVpnDesktopAPI,
  PingResult,
  PingTarget,
  ProxySettings,
  TunnelLogEntry,
  TunnelStatus,
} from '../shared/types';

const api: NavidVpnDesktopAPI = {
  getEnvironmentInfo: () => ipcRenderer.invoke('env:info'),
  connect: (settings: ProxySettings) => ipcRenderer.invoke('tunnel:connect', settings),
  disconnect: () => ipcRenderer.invoke('tunnel:disconnect'),
  getStatus: () => ipcRenderer.invoke('tunnel:status'),
  relaunchAsAdmin: () => ipcRenderer.invoke('app:relaunch-admin'),
  accountLogin: (email: string, password: string) =>
    ipcRenderer.invoke('account:login', email, password),
  accountRegister: (email: string, password: string) =>
    ipcRenderer.invoke('account:register', email, password),
  accountRecover: (email: string) => ipcRenderer.invoke('account:recover', email),
  fetchGateways: (email: string) => ipcRenderer.invoke('account:gateways', email),
  loadSavedAccount: () => ipcRenderer.invoke('account:load-saved'),
  saveAccount: (email: string, password: string) =>
    ipcRenderer.invoke('account:save', email, password),
  clearSavedAccount: () => ipcRenderer.invoke('account:clear-saved'),
  pingServers: (runId: number, targets: PingTarget[]) =>
    ipcRenderer.invoke('ping:servers', runId, targets),
  onPingResult: (cb) => {
    const handler = (
      _event: Electron.IpcRendererEvent,
      payload: { runId: number; result: PingResult }
    ) => cb(payload);
    ipcRenderer.on('ping:result', handler);
    return () => ipcRenderer.removeListener('ping:result', handler);
  },
  onStatusChange: (cb) => {
    const handler = (
      _event: Electron.IpcRendererEvent,
      payload: {
        status: TunnelStatus;
        killSwitchActive: boolean;
        connectedSince: string | null;
        error?: string;
      }
    ) => cb(payload);
    ipcRenderer.on('tunnel:status-changed', handler);
    return () => ipcRenderer.removeListener('tunnel:status-changed', handler);
  },
  getLogs: () => ipcRenderer.invoke('tunnel:logs'),
  testConnection: () => ipcRenderer.invoke('tunnel:test-connection'),
  clearFirewall: () => ipcRenderer.invoke('tunnel:clear-firewall'),
  onLog: (cb) => {
    const handler = (_event: Electron.IpcRendererEvent, entry: TunnelLogEntry) => cb(entry);
    ipcRenderer.on('tunnel:log', handler);
    return () => ipcRenderer.removeListener('tunnel:log', handler);
  },
};

contextBridge.exposeInMainWorld('navidVpnAPI', api);
