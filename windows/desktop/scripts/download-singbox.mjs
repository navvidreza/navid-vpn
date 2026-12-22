#!/usr/bin/env node
import { createWriteStream, existsSync, mkdirSync, rmSync, copyFileSync, readdirSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { Readable } from 'node:stream';
import { finished } from 'node:stream/promises';

const __dirname = dirname(fileURLToPath(import.meta.url));
const desktopDir = join(__dirname, '..');
const binDir = join(desktopDir, 'resources', 'bin');
const tmpDir = join(desktopDir, '.tmp-core');

const SINGBOX_VERSION = process.env.SINGBOX_VERSION || '1.11.4';
const WINTUN_VERSION = process.env.WINTUN_VERSION || '0.14.1';

const SINGBOX_URL = `https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-windows-amd64.zip`;
const WINTUN_URL = `https://www.wintun.net/builds/wintun-${WINTUN_VERSION}.zip`;

async function downloadFile(url, destPath) {
  console.log(`Downloading ${url}...`);
  const res = await fetch(url, { redirect: 'follow' });
  if (!res.ok || !res.body) {
    throw new Error(`Failed to download ${url}: HTTP ${res.status} ${res.statusText}`);
  }
  const fileStream = createWriteStream(destPath);
  await finished(Readable.fromWeb(res.body).pipe(fileStream));
}

function extractZip(zipPath, targetDir) {
  mkdirSync(targetDir, { recursive: true });
  if (process.platform === 'win32') {
    execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        `Expand-Archive -LiteralPath '${zipPath.replace(/'/g, "''")}' -DestinationPath '${targetDir.replace(/'/g, "''")}' -Force`,
      ],
      { stdio: 'inherit' }
    );
  } else {
    execFileSync('unzip', ['-o', zipPath, '-d', targetDir], { stdio: 'inherit' });
  }
}

function findFileRecursive(dir, filename) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      const found = findFileRecursive(full, filename);
      if (found) return found;
    } else if (entry.toLowerCase() === filename.toLowerCase()) {
      return full;
    }
  }
  return null;
}

async function main() {
  mkdirSync(binDir, { recursive: true });
  rmSync(tmpDir, { recursive: true, force: true });
  mkdirSync(tmpDir, { recursive: true });

  try {
    const singboxZip = join(tmpDir, 'singbox.zip');
    await downloadFile(SINGBOX_URL, singboxZip);
    const singboxExtract = join(tmpDir, 'singbox');
    extractZip(singboxZip, singboxExtract);

    const singboxExe = findFileRecursive(singboxExtract, 'sing-box.exe');
    if (!singboxExe) {
      throw new Error('sing-box.exe not found inside downloaded archive.');
    }
    copyFileSync(singboxExe, join(binDir, 'sing-box.exe'));
    console.log(`Installed ${join(binDir, 'sing-box.exe')}`);

    const wintunZip = join(tmpDir, 'wintun.zip');
    await downloadFile(WINTUN_URL, wintunZip);
    const wintunExtract = join(tmpDir, 'wintun');
    extractZip(wintunZip, wintunExtract);

    const wintunDll = join(wintunExtract, 'wintun', 'bin', 'amd64', 'wintun.dll');
    if (!existsSync(wintunDll)) {
      throw new Error('amd64/wintun.dll not found inside downloaded Wintun archive.');
    }
    copyFileSync(wintunDll, join(binDir, 'wintun.dll'));
    console.log(`Installed ${join(binDir, 'wintun.dll')}`);

    console.log('Done. Both sing-box.exe and wintun.dll are ready in desktop/resources/bin/.');
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('Error fetching core binaries:', err);
  process.exit(1);
});
