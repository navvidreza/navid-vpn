import type { NavidVpnDesktopAPI, ProxySettings, RuntimeEnvironmentInfo } from '../../shared/types';

declare global {
  interface Window {
    navidVpnAPI?: NavidVpnDesktopAPI;
  }
}

/**
 * Internal tunnel defaults. Kill switch, LAN bypass, UDP blocking and DNS
 * leak protection are always on — there is intentionally no UI for them.
 */
export const DEFAULT_PROXY_SETTINGS: ProxySettings = {
  proxyType: 'http',
  host: '',
  port: 8080,
  username: '',
  password: '',
  killSwitch: true,
  bypassLan: true,
  blockUdpOnHttp: true,
  dnsServer: '1.1.1.1',
  customBypassCidrs: [],
  mtu: 1400,
};

export async function getEnvironmentInfo(): Promise<RuntimeEnvironmentInfo> {
  if (window.navidVpnAPI) {
    return window.navidVpnAPI.getEnvironmentInfo();
  }
  return {
    isElectron: false,
    platform: typeof navigator !== 'undefined' ? navigator.platform : 'web',
    isAdmin: false,
    singboxInstalled: false,
    wintunInstalled: false,
    secureStorageAvailable: false,
  };
}
