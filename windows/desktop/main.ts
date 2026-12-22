import { app, BrowserWindow, ipcMain } from 'electron';
import { spawn } from 'node:child_process';
import * as path from 'node:path';
import type { PingTarget, ProxySettings, RuntimeEnvironmentInfo } from '../shared/types';
import { disengageFailClosedBlock } from './killSwitch';
import { pingServers } from './ping';
import {
  clearSavedAccount,
  isSecureStorageAvailable,
  loadSavedAccount,
  migrateLegacyUserData,
  saveAccount,
} from './secureStorage';
import { SingboxManager } from './singboxManager';
import { accountLogin, accountRecover, accountRegister, fetchGateways } from './ipHiderApi';

app.setName('Navid VPN');

let mainWindow: BrowserWindow | null = null;
let manager: SingboxManager | null = null;
let isQuitting = false;

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1080,
    height: 780,
    minWidth: 760,
    minHeight: 600,
    title: 'Navid VPN',
    backgroundColor: '#0B0F17',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
    },
  });

  if (app.isPackaged) {
    const indexHtml = path.join(app.getAppPath(), 'app-ui', 'index.html');
    void mainWindow.loadFile(indexHtml);
  } else {
    const devUrl = process.env.VITE_DEV_SERVER_URL || 'http://localhost:3000';
    void mainWindow.loadURL(devUrl);
  }

  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

app.whenReady().then(async () => {
  // Carry the saved account over from the pre-rename build, if present.
  migrateLegacyUserData();
  // Ensure no orphaned Kill Switch firewall rules remain from a prior crash/power loss
  await disengageFailClosedBlock();

  manager = new SingboxManager(
    (payload) => {
      mainWindow?.webContents.send('tunnel:status-changed', payload);
    },
    (entry) => {
      mainWindow?.webContents.send('tunnel:log', entry);
    }
  );

  ipcMain.handle('env:info', async (): Promise<RuntimeEnvironmentInfo> => {
    const isAdmin = await manager!.isAdministrator();
    const bins = manager!.hasCoreBinaries();
    const singboxVersion = await manager!.getSingboxVersion();
    return {
      isElectron: true,
      platform: process.platform,
      isAdmin,
      singboxInstalled: bins.singboxInstalled,
      wintunInstalled: bins.wintunInstalled,
      singboxVersion,
      secureStorageAvailable: isSecureStorageAvailable(),
    };
  });

  ipcMain.handle('tunnel:connect', async (_ev, settings: ProxySettings) => {
    // Kill switch / DNS-leak protection are always on; there is no UI toggle.
    const res = await manager!.connect({
      ...settings,
      killSwitch: true,
      bypassLan: true,
      blockUdpOnHttp: true,
    });
    return {
      ok: res.ok,
      status: manager!.getState().status,
      error: res.error,
    };
  });

  ipcMain.handle('tunnel:disconnect', async () => {
    const res = await manager!.disconnect();
    return {
      ok: res.ok,
      status: manager!.getState().status,
      error: res.error,
    };
  });

  ipcMain.handle('tunnel:status', () => manager!.getState());
  ipcMain.handle('tunnel:logs', () => manager!.getLogs());
  ipcMain.handle('tunnel:test-connection', () => manager!.testConnection());
  ipcMain.handle('tunnel:clear-firewall', () => manager!.clearKillSwitch());

  ipcMain.handle('ping:servers', async (ev, runId: number, targets: PingTarget[]) => {
    return pingServers(targets, (result) => {
      if (!ev.sender.isDestroyed()) {
        ev.sender.send('ping:result', { runId, result });
      }
    });
  });

  ipcMain.handle('app:relaunch-admin', async () => {
    if (process.platform !== 'win32') {
      return { ok: false, error: 'Elevation is only supported on Windows.' };
    }
    try {
      const exePath = process.execPath.replace(/'/g, "''");
      const argsList = app.isPackaged ? '' : ` -ArgumentList '${app.getAppPath().replace(/'/g, "''")}'`;
      spawn(
        'powershell.exe',
        [
          '-NoProfile',
          '-Command',
          `Start-Process -FilePath '${exePath}'${argsList} -Verb RunAs`,
        ],
        { detached: true, windowsHide: true, stdio: 'ignore' }
      ).unref();
      app.quit();
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  });

  ipcMain.handle('account:login', (_ev, email: string, password: string) =>
    accountLogin(email, password)
  );
  ipcMain.handle('account:register', (_ev, email: string, password: string) =>
    accountRegister(email, password)
  );
  ipcMain.handle('account:recover', (_ev, email: string) => accountRecover(email));
  ipcMain.handle('account:gateways', (_ev, email: string) => fetchGateways(email));
  ipcMain.handle('account:load-saved', () => loadSavedAccount());
  ipcMain.handle('account:save', (_ev, email: string, password: string) =>
    saveAccount(email, password)
  );
  ipcMain.handle('account:clear-saved', () => {
    clearSavedAccount();
    return { ok: true };
  });

  createWindow();
});

app.on('before-quit', async (event) => {
  if (isQuitting) return;
  if (manager && manager.getState().status !== 'disconnected') {
    event.preventDefault();
    isQuitting = true;
    await manager.disconnect();
    app.quit();
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
