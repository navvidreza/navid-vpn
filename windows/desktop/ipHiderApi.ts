import type { AccountResult, GatewayListResult, GatewayServer } from '../shared/types';

/**
 * My IP Hider (Hide My IP VPN) service API, replicated from the public
 * Firefox extension v11.5.1 (lib/ServerAPI.js):
 *   POST https://my-safe-net.com/misc/proxylistpro/action
 *   form fields: op, email, password, source=FHV
 *   op=check    -> "OK:<validDays>:<totalDays>:<invoice>" | "ER:<code>"
 *   op=add      -> "OK" | "ER:<code>"           (register)
 *   op=recover  -> "OK:1" emailed | "ER:-1"
 *   op=listpaid -> lines "cc|Country, City|ip:port|domain:port" | "ER:<code>"
 *   op=listfree -> same line format, free gateways
 *   op=logout   -> "OK" | "ER:<code>"
 * Proxy auth is HTTP Basic with username=email, password=account password.
 * Gateways with a domain host are HTTPS proxies (TLS to the proxy);
 * plain IP gateways are HTTP proxies (ProxyManager.js SetupProxy).
 */
const SERVICE_URL = 'https://my-safe-net.com/misc/proxylistpro/action';
const SOURCE = 'FHV';
const TIMEOUT_MS = 25000;

const AUTH_ERRORS: Record<string, string> = {
  '-1': 'رمز عبور اشتباه است. اگر رمز را فراموش کرده‌ای از «بازیابی رمز» استفاده کن.',
  '-2': 'حساب هنوز تأیید نشده است؛ با پشتیبانی My IP Hider تماس بگیر.',
  '-3': 'حساب غیرفعال شده است؛ با پشتیبانی My IP Hider تماس بگیر.',
  '-4': 'تلاش‌های ورود زیاد بوده؛ ۹۰ ثانیه صبر کن و دوباره امتحان کن.',
  '-5': 'خطای داخلی سرور My IP Hider؛ کمی بعد دوباره امتحان کن.',
  '-6': 'چنین حسابی وجود ندارد؛ اول با همین ایمیل ثبت‌نام کن.',
};
const REGISTER_ERRORS: Record<string, string> = {
  '-1': 'ایمیل معتبر نیست؛ آدرس ایمیل را درست وارد کن.',
  '-2': 'ساخت حساب ممکن نشد؛ کمی بعد دوباره امتحان کن یا با پشتیبانی تماس بگیر.',
  '-3': 'این ایمیل قبلاً ثبت شده است؛ وارد شو یا رمز را بازیابی کن.',
};

async function apiRequest(fields: Record<string, string>): Promise<string> {
  const body = new URLSearchParams({ ...fields, source: SOURCE });
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(SERVICE_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'User-Agent':
          'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0',
        Accept: '*/*',
      },
      body: body.toString(),
      signal: controller.signal,
    });
    const text = (await res.text()).trim();
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    if (!text) throw new Error('empty');
    return text;
  } catch (err) {
    if (err instanceof Error && err.name === 'AbortError') {
      throw new Error('اتصال به سرور My IP Hider زمان‌بر شد؛ اینترنت را چک کن و دوباره امتحان کن.');
    }
    throw new Error(
      'اتصال به سرور My IP Hider برقرار نشد. اینترنت (و اگر فیلترشکن دیگری روشن است، خاموشش کن) را چک کن و دوباره امتحان کن.'
    );
  } finally {
    clearTimeout(timer);
  }
}

function parseError(text: string, table: Record<string, string>): { code: number; message: string } {
  const code = text.split(':')[1] ?? '-777';
  return {
    code: Number(code),
    message: table[code] ?? 'خطای ناشناخته از سرور My IP Hider؛ کمی بعد دوباره امتحان کن.',
  };
}

export async function accountLogin(email: string, password: string): Promise<AccountResult> {
  try {
    const text = await apiRequest({ op: 'check', email: email.trim(), password });
    if (text.startsWith('OK')) {
      const parts = text.split(':');
      return {
        ok: true,
        session: {
          email: email.trim(),
          validDays: Number(parts[1] ?? 0),
          totalDays: Number(parts[2] ?? 0),
        },
      };
    }
    const e = parseError(text, AUTH_ERRORS);
    return { ok: false, error: e.message, errorCode: e.code };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export async function accountRegister(email: string, password: string): Promise<AccountResult> {
  try {
    const text = await apiRequest({ op: 'add', email: email.trim(), password });
    if (!text.startsWith('OK')) {
      const e = parseError(text, REGISTER_ERRORS);
      return { ok: false, error: e.message, errorCode: e.code };
    }
    // Extension logs in right after registering; do the same to get subscription state.
    return accountLogin(email, password);
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export async function accountRecover(email: string): Promise<{ ok: boolean; error?: string }> {
  try {
    const text = await apiRequest({ op: 'recover', email: email.trim() });
    if (text.startsWith('ER')) {
      return { ok: false, error: 'چنین ایمیلی در My IP Hider ثبت نشده است.' };
    }
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

function parseGatewayLines(text: string, isFree: boolean): GatewayServer[] {
  const servers: GatewayServer[] = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    // de|Germany, Berlin|144.76.243.97:110|domain.proxylistpro.com:110
    const parts = trimmed.split('|');
    if (parts.length < 3) continue;
    const [countryCode, countryCity, hostPort, domainPortPart] = parts;
    const [countryName, cityName] = (countryCity ?? '').split(', ');
    const hostSplit = (hostPort ?? '').split(':');
    const host = hostSplit[0];
    const port = Number(hostSplit[1]);
    if (!host || !Number.isInteger(port)) continue;
    let domainHost: string | undefined;
    let domainPort: number | undefined;
    if (domainPortPart) {
      const d = domainPortPart.split(':');
      if (d[0] && Number.isInteger(Number(d[1]))) {
        domainHost = d[0];
        domainPort = Number(d[1]);
      }
    }
    servers.push({
      id: `${isFree ? 'free' : 'vip'}-${host}:${port}`,
      host,
      port,
      domainHost,
      domainPort,
      countryCode: (countryCode ?? '').toLowerCase(),
      countryName: countryName ?? '',
      cityName: cityName || undefined,
      isFree,
    });
  }
  return servers;
}

export async function fetchGateways(email: string): Promise<GatewayListResult> {
  try {
    const paidText = await apiRequest({ op: 'listpaid', email: email.trim() });
    let premium: GatewayServer[] = [];
    let premiumLocked = false;
    if (paidText.startsWith('ER')) {
      const code = paidText.split(':')[1];
      if (code === '-2') {
        premiumLocked = true; // subscription expired: free gateways only
      } else if (code === '-1') {
        return { ok: false, servers: [], error: 'ایمیل معتبر نیست؛ دوباره وارد شو.' };
      } else {
        return {
          ok: false,
          servers: [],
          error: 'گرفتن لیست سرورها از My IP Hider ناموفق بود؛ کمی بعد دوباره امتحان کن.',
        };
      }
    } else {
      premium = parseGatewayLines(paidText, false);
    }

    let free: GatewayServer[] = [];
    try {
      const freeText = await apiRequest({ op: 'listfree' });
      if (!freeText.startsWith('ER')) free = parseGatewayLines(freeText, true);
    } catch {
      // free list is best-effort; premium list already loaded
    }

    const servers = [...free, ...premium].sort((a, b) =>
      `${a.countryName}${a.cityName ?? ''}`.localeCompare(`${b.countryName}${b.cityName ?? ''}`)
    );
    if (servers.length === 0) {
      return {
        ok: false,
        servers,
        premiumLocked,
        error: 'سروری از My IP Hider دریافت نشد؛ اشتراک یا اتصال اینترنت را چک کن.',
      };
    }
    return { ok: true, servers, premiumLocked };
  } catch (err) {
    return { ok: false, servers: [], error: err instanceof Error ? err.message : String(err) };
  }
}
