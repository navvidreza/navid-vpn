import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import * as dns from 'node:dns/promises';

const execFileAsync = promisify(execFile);

const RULE_IPV4_NAME = 'NavidVPN_KillSwitch_Block_IPv4';
const RULE_IPV6_NAME = 'NavidVPN_KillSwitch_Block_IPv6';
// Rule names from the pre-rename build; still cleaned up so a leftover
// fail-closed block from the old version can never strand the user offline.
const LEGACY_RULE_NAMES = [
  'IPHiderTunnel_KillSwitch_Block_IPv4',
  'IPHiderTunnel_KillSwitch_Block_IPv6',
];

function ipToUint32(ip: string): number {
  const parts = ip.split('.').map(Number);
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function uint32ToIp(n: number): string {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

function cidrToRange(cidr: string): [number, number] {
  const [ip, prefixStr] = cidr.split('/');
  const prefix = Number(prefixStr);
  const start = ipToUint32(ip);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (start & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  return [network, broadcast];
}

function subtractIntervals(
  base: Array<[number, number]>,
  exclusions: Array<[number, number]>
): Array<[number, number]> {
  let intervals = [...base];
  for (const [exStart, exEnd] of exclusions) {
    const next: Array<[number, number]> = [];
    for (const [s, e] of intervals) {
      if (exEnd < s || exStart > e) {
        next.push([s, e]);
      } else {
        if (s < exStart) next.push([s, exStart - 1]);
        if (e > exEnd) next.push([exEnd + 1, e]);
      }
    }
    intervals = next;
  }
  return intervals;
}

export async function resolveProxyIpv4List(host: string): Promise<string[]> {
  const trimmed = host.trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(trimmed)) {
    return [trimmed];
  }
  try {
    const addrs = await dns.resolve4(trimmed);
    return addrs;
  } catch {
    return [];
  }
}

function buildBlockedPublicIpv4Ranges(allowedProxyIps: string[]): string {
  const exclusions: Array<[number, number]> = [
    cidrToRange('0.0.0.0/8'),
    cidrToRange('10.0.0.0/8'),
    cidrToRange('127.0.0.0/8'),
    cidrToRange('169.254.0.0/16'),
    cidrToRange('172.16.0.0/12'),
    cidrToRange('192.168.0.0/16'),
    cidrToRange('224.0.0.0/4'),
    cidrToRange('240.0.0.0/4'),
  ];

  for (const ip of allowedProxyIps) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
      const val = ipToUint32(ip);
      exclusions.push([val, val]);
    }
  }

  const remaining = subtractIntervals([[0x01000000, 0xdfffffff]], exclusions);
  return remaining
    .map(([s, e]) => (s === e ? uint32ToIp(s) : `${uint32ToIp(s)}-${uint32ToIp(e)}`))
    .join(',');
}

async function runNetsh(args: string[]): Promise<void> {
  if (process.platform !== 'win32') return;
  await execFileAsync('netsh', args, { windowsHide: true });
}

/**
 * Engages Windows Firewall fail-closed block for all public internet traffic
 * EXCEPT LAN/private subnets, loopback, and the configured proxy IP(s).
 * Invoked when Kill Switch is armed and the tunnel drops unexpectedly.
 */
export async function engageFailClosedBlock(proxyIps: string[]): Promise<void> {
  if (process.platform !== 'win32') return;

  await disengageFailClosedBlock();

  const remoteIpv4List = buildBlockedPublicIpv4Ranges(proxyIps);
  await runNetsh([
    'advfirewall',
    'firewall',
    'add',
    'rule',
    `name=${RULE_IPV4_NAME}`,
    'dir=out',
    'action=block',
    'protocol=any',
    `remoteip=${remoteIpv4List}`,
    'enable=yes',
  ]);

  // Block public IPv6 unicast (2000::/3) so IPv6 never leaks while disconnected unexpectedly
  await runNetsh([
    'advfirewall',
    'firewall',
    'add',
    'rule',
    `name=${RULE_IPV6_NAME}`,
    'dir=out',
    'action=block',
    'protocol=any',
    'remoteip=2000::/3',
    'enable=yes',
  ]);
}

export async function disengageFailClosedBlock(): Promise<void> {
  if (process.platform !== 'win32') return;

  for (const name of [RULE_IPV4_NAME, RULE_IPV6_NAME, ...LEGACY_RULE_NAMES]) {
    try {
      await runNetsh(['advfirewall', 'firewall', 'delete', 'rule', `name=${name}`]);
    } catch {
      // Ignore if rule does not exist
    }
  }
}
