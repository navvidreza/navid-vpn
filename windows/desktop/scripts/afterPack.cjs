// Sets requireAdministrator manifest on the app exe via rcedit under Wine
// (electron-builder's own edit step is disabled for Linux cross-builds).
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');

exports.default = async function afterPack(context) {
  if (context.electronPlatformName !== 'win32') return;
  const exe = path.join(context.appOutDir, `${context.packager.appInfo.productFilename}.exe`);
  const rcedit = path.join(
    os.homedir(),
    '.cache/electron-builder/winCodeSign/winCodeSign-2.6.0/rcedit-x64.exe'
  );
  if (!fs.existsSync(rcedit)) {
    console.warn('afterPack: rcedit not found, skipping admin manifest');
    return;
  }
  const icon = path.join(__dirname, '..', 'resources', 'icon.ico');
  const args = [rcedit, exe, '--set-requested-execution-level', 'requireAdministrator'];
  if (fs.existsSync(icon)) args.push('--set-icon', icon);
  execFileSync('wine', args, {
    stdio: 'inherit',
    env: { ...process.env, WINEDEBUG: '-all' },
  });
  console.log('afterPack: requireAdministrator manifest + Navid VPN icon set on', exe);
};
