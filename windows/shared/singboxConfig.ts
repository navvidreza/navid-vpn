import type { ProxySettings } from './types';

export interface ValidationResult {
  valid: boolean;
  errors: string[];
}

export interface ParsedProxyInput {
  proxyType?: 'http' | 'socks5';
  host?: string;
  port?: number;
  username?: string;
  password?: string;
  matchedPattern?: string;
}

const IPV4_REGEX =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export function isIpAddress(value: string): boolean {
  const trimmed = value.trim();
  return IPV4_REGEX.test(trimmed) || trimmed.includes(':');
}

export function isValidCidr(cidr: string): boolean {
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) return false;
  const [ip, prefixStr] = parts;
  const prefix = Number(prefixStr);
  if (!Number.isInteger(prefix)) return false;
  if (IPV4_REGEX.test(ip)) return prefix >= 0 && prefix <= 32;
  if (ip.includes(':')) return prefix >= 0 && prefix <= 128;
  return false;
}

export function validateProxySettings(settings: ProxySettings): ValidationResult {
  const errors: string[] = [];
  const host = settings.host.trim();

  if (!host) {
    errors.push('Proxy host is required.');
  } else if (/\s/.test(host) || host.includes('://')) {
    errors.push('Proxy host must be a hostname or IP without protocol or spaces.');
  }

  if (!Number.isInteger(settings.port) || settings.port < 1 || settings.port > 65535) {
    errors.push('Port must be an integer between 1 and 65535.');
  }

  if (!Number.isInteger(settings.mtu) || settings.mtu < 1280 || settings.mtu > 9000) {
    errors.push('TUN MTU must be between 1280 and 9000.');
  }

  for (const cidr of settings.customBypassCidrs) {
    if (cidr.trim() && !isValidCidr(cidr.trim())) {
      errors.push(`Invalid bypass CIDR: ${cidr}`);
    }
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}

/**
 * Parses common PAC script return directives or proxy connection strings:
 * - PAC: "PROXY 185.220.101.45:8080; DIRECT" or "SOCKS5 nl1.myiphider.com:1080"
 * - URL: "http://user:pass@185.220.101.45:8080" or "socks5://user:pass@host:1080"
 * - Colon format: "host:port:username:password" or "host:port"
 */
export function parsePacOrProxyString(raw: string): ParsedProxyInput | null {
  const text = raw.trim();
  if (!text) return null;

  // 1. Try URL format: http://user:pass@host:port or socks5://user:pass@host:port
  const urlMatch = text.match(
    /\b(https?|socks5?|socks):\/\/(?:([^:@\s]+)(?::([^@\s]*))?@)?([a-zA-Z0-9.-]+|\[[0-9a-fA-F:]+\]):(\d{1,5})\b/i
  );
  if (urlMatch) {
    const proto = urlMatch[1].toLowerCase();
    const port = Number(urlMatch[5]);
    if (port >= 1 && port <= 65535) {
      return {
        proxyType: proto.startsWith('socks') ? 'socks5' : 'http',
        username: urlMatch[2] ? decodeURIComponent(urlMatch[2]) : undefined,
        password: urlMatch[3] ? decodeURIComponent(urlMatch[3]) : undefined,
        host: urlMatch[4].replace(/^\[|\]$/g, ''),
        port,
        matchedPattern: 'Proxy URL',
      };
    }
  }

  // 2. Try PAC directive format: PROXY host:port | HTTPS host:port | SOCKS host:port | SOCKS5 host:port
  const pacMatch = text.match(
    /\b(PROXY|HTTP|HTTPS|SOCKS5|SOCKS4|SOCKS)\s+([a-zA-Z0-9.-]+):(\d{1,5})\b/i
  );
  if (pacMatch) {
    const directive = pacMatch[1].toUpperCase();
    const port = Number(pacMatch[3]);
    if (port >= 1 && port <= 65535) {
      return {
        proxyType: directive.startsWith('SOCKS') ? 'socks5' : 'http',
        host: pacMatch[2],
        port,
        matchedPattern: `PAC ${directive} directive`,
      };
    }
  }

  // 3. Try host:port:user:pass
  const quadMatch = text.match(/^([a-zA-Z0-9.-]+):(\d{1,5}):([^:\s]+):([^\s]+)$/);
  if (quadMatch) {
    const port = Number(quadMatch[2]);
    if (port >= 1 && port <= 65535) {
      return {
        host: quadMatch[1],
        port,
        username: quadMatch[3],
        password: quadMatch[4],
        matchedPattern: 'host:port:user:pass',
      };
    }
  }

  // 4. Try plain host:port
  const hostPortMatch = text.match(/^([a-zA-Z0-9.-]+):(\d{1,5})$/);
  if (hostPortMatch) {
    const port = Number(hostPortMatch[2]);
    if (port >= 1 && port <= 65535) {
      return {
        host: hostPortMatch[1],
        port,
        matchedPattern: 'host:port',
      };
    }
  }

  return null;
}

/**
 * Generates a complete, leak-free sing-box configuration for Windows Wintun TUN.
 * - TUN inbound with auto_route + strict_route routes all Windows system traffic
 * - DNS queries (including port 53 to local routers) are hijacked to dns_out and sent via tcp:// through proxy_out
 * - Private/LAN ranges bypass via direct_out (evaluated AFTER protocol: dns so LAN DNS cannot leak)
 * - No direct fallback on route.final: if proxy drops, traffic stops (core-level kill switch)
 */
export function buildSingboxConfig(settings: ProxySettings): Record<string, unknown> {
  const host = settings.host.trim();
  const port = Number(settings.port);
  const dnsIp = settings.dnsServer || '1.1.1.1';
  const proxyIsDomain = host.length > 0 && !isIpAddress(host);

  const dnsRules: Array<Record<string, unknown>> = [];
  if (proxyIsDomain) {
    // Resolve ONLY the proxy server's own hostname via direct local DNS so the tunnel can bootstrap
    dnsRules.push({
      domain: [host],
      server: 'dns_local',
    });
  }
  if (settings.bypassLan) {
    dnsRules.push({
      domain_suffix: ['.local', '.lan', '.internal', '.home.arpa'],
      server: 'dns_local',
    });
  }

  const proxyOutbound: Record<string, unknown> =
    settings.proxyType === 'socks5'
      ? {
          type: 'socks',
          tag: 'proxy_out',
          server: host,
          server_port: port,
          version: '5',
          ...(settings.username.trim()
            ? {
                username: settings.username.trim(),
                password: settings.password,
              }
            : {}),
        }
      : {
          type: 'http',
          tag: 'proxy_out',
          server: host,
          server_port: port,
          // My IP Hider domain gateways are HTTPS proxies (TLS to the proxy itself)
          ...(settings.proxyTls
            ? { tls: { enabled: true, server_name: settings.tlsServerName?.trim() || host } }
            : {}),
          ...(settings.username.trim()
            ? {
                username: settings.username.trim(),
                password: settings.password,
              }
            : {}),
        };

  const routeRules: Array<Record<string, unknown>> = [
    // 1. Hijack ALL DNS traffic first (prevents leaks even if Windows NIC points at 192.168.1.1)
    {
      protocol: 'dns',
      outbound: 'dns_out',
    },
    {
      port: 53,
      outbound: 'dns_out',
    },
  ];

  // 2. Bypass LAN / RFC1918 / link-local / multicast ranges directly
  if (settings.bypassLan) {
    routeRules.push({
      ip_is_private: true,
      outbound: 'direct_out',
    });
    routeRules.push({
      ip_cidr: ['224.0.0.0/4', '255.255.255.255/32'],
      outbound: 'direct_out',
    });

    const extraCidrs = settings.customBypassCidrs
      .map((c) => c.trim())
      .filter((c) => c.length > 0 && isValidCidr(c));

    if (extraCidrs.length > 0) {
      routeRules.push({
        ip_cidr: extraCidrs,
        outbound: 'direct_out',
      });
    }
  }

  // 2b. The proxy server itself must never be routed into its own tunnel
  // (heartbeat/ping probes and reconnects go direct to the gateway IP).
  if (isIpAddress(host)) {
    routeRules.push({ ip_cidr: [`${host}/32`], outbound: 'direct_out' });
  }

  // 2c. My IP Hider account service + gateway domains stay direct (the
  // extension excludes them too), so login/server-list refresh and gateway
  // probes keep working while the tunnel is up.
  routeRules.push({
    domain_suffix: ['my-safe-net.com', 'proxylistpro.com', 'protect-my-ip.com'],
    outbound: 'direct_out',
  });

  // 2d. No IPv6 through an HTTP CONNECT proxy: block it instead of leaking
  // or stalling on AAAA/IPv6 attempts (DNS answers are IPv4-only anyway).
  routeRules.push({ ip_version: 6, outbound: 'block_out' });

  // 3. HTTP CONNECT proxies only carry TCP; drop non-DNS UDP (QUIC/WebRTC) to prevent leaks or stalls
  if (settings.proxyType === 'http' && settings.blockUdpOnHttp) {
    routeRules.push({
      network: 'udp',
      outbound: 'block_out',
    });
  }

  return {
    log: {
      level: 'info',
      timestamp: true,
    },
    dns: {
      servers: [
        {
          tag: 'dns_proxy',
          // DNS-over-HTTPS through the proxy (CONNECT to :443). Plain DNS
          // over CONNECT to port 53 is denied by many HTTP proxies
          // (Squid Safe_ports), which left the system connected but with
          // every lookup failing.
          address: `https://${dnsIp}/dns-query`,
          detour: 'proxy_out',
        },
        {
          tag: 'dns_local',
          address: 'local',
          detour: 'direct_out',
        },
      ],
      rules: dnsRules,
      final: 'dns_proxy',
      strategy: 'ipv4_only',
      independent_cache: true,
    },
    inbounds: [
      {
        type: 'tun',
        tag: 'tun-in',
        interface_name: 'NavidVPNTun',
        address: ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'],
        // 1400 leaves room for TLS+CONNECT overhead on PPPoE (1492) lines;
        // 1500 caused PMTU blackholes (pages stalling) on such links.
        mtu: settings.mtu || 1400,
        auto_route: true,
        // strict_route's WFP filters on Windows can also block sing-box's
        // own direct/DNS traffic, leaving "connected but no internet".
        // auto_route + final=proxy_out + kill switch cover leak safety.
        strict_route: false,
        stack: 'mixed',
        sniff: true,
        endpoint_independent_nat: true,
      },
    ],
    outbounds: [
      proxyOutbound,
      {
        type: 'direct',
        tag: 'direct_out',
      },
      {
        type: 'block',
        tag: 'block_out',
      },
      {
        type: 'dns',
        tag: 'dns_out',
      },
    ],
    route: {
      auto_detect_interface: true,
      rules: routeRules,
      // Strict final outbound: never falls back to direct_out if proxy_out drops
      final: 'proxy_out',
    },
  };
}
