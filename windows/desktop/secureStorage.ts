import { app, safeStorage } from 'electron';
import * as fs from 'node:fs';
import * as path from 'node:path';

export function isSecureStorageAvailable(): boolean {
  try {
    return safeStorage.isEncryptionAvailable();
  } catch {
    return false;
  }
}

function getAccountFilePath(): string {
  return path.join(app.getPath('userData'), 'account.json');
}

/**
 * Navid VPN was previously shipped as "IP Hider Tunnel", whose Electron
 * userData folder differs. Copy the saved (DPAPI-encrypted) account over on
 * first run so auto-login keeps working after the rename. DPAPI encryption
 * is per Windows user, so the copied file still decrypts for the same user.
 */
export function migrateLegacyUserData(): void {
  try {
    const target = getAccountFilePath();
    if (fs.existsSync(target)) return;
    const appData = app.getPath('appData');
    for (const legacyName of ['IP Hider Tunnel', 'ip-hider-tunnel']) {
      const legacy = path.join(appData, legacyName, 'account.json');
      if (fs.existsSync(legacy)) {
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.copyFileSync(legacy, target);
        return;
      }
    }
  } catch {
    // Best effort only; the user can simply sign in again.
  }
}

export function loadSavedAccount(): { email: string; password: string } | null {
  try {
    const filePath = getAccountFilePath();
    if (!fs.existsSync(filePath)) return null;
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as {
      email?: string;
      encryptedPasswordB64?: string;
    };
    if (!parsed.email || !parsed.encryptedPasswordB64 || !isSecureStorageAvailable()) return null;
    const password = safeStorage.decryptString(Buffer.from(parsed.encryptedPasswordB64, 'base64'));
    return { email: parsed.email, password };
  } catch {
    return null;
  }
}

export function saveAccount(email: string, password: string): { ok: boolean; error?: string } {
  if (!isSecureStorageAvailable()) {
    return { ok: false, error: 'Windows DPAPI secureStorage is unavailable.' };
  }
  const filePath = getAccountFilePath();
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(
    filePath,
    JSON.stringify(
      { email: email.trim(), encryptedPasswordB64: safeStorage.encryptString(password).toString('base64') },
      null,
      2
    ),
    { encoding: 'utf8', mode: 0o600 }
  );
  return { ok: true };
}

export function clearSavedAccount(): void {
  try {
    fs.rmSync(getAccountFilePath(), { force: true });
  } catch {
    // ignore
  }
}
