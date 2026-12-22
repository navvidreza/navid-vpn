import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowDownWideNarrow,
  Gauge,
  Globe2,
  Loader2,
  LogOut,
  RefreshCw,
  Search,
  ShieldCheck,
  Trophy,
  UserRound,
} from 'lucide-react';
import type { AccountSession, GatewayServer, ProxySettings, TunnelStatus } from '../../shared/types';
import { DEFAULT_PROXY_SETTINGS } from '../lib/runtimeBridge';

interface AccountPanelProps {
  status: TunnelStatus;
  onConnectWith: (settings: ProxySettings, label: string) => void;
  onDisconnect: () => void;
}

type PingState = { state: 'testing' } | { state: 'ok'; ms: number } | { state: 'fail' };

function flagEmoji(countryCode: string): string {
  if (!/^[a-z]{2}$/i.test(countryCode)) return '🌐';
  return countryCode
    .toUpperCase()
    .replace(/./g, (c) => String.fromCodePoint(127397 + c.charCodeAt(0)));
}

/** The exact gateway endpoint a connection (and therefore the ping) uses. */
function gatewayTarget(server: GatewayServer): { host: string; port: number } {
  if (server.domainHost && server.domainPort) {
    return { host: server.domainHost, port: server.domainPort };
  }
  return { host: server.host, port: server.port };
}

function pingChipClass(ms: number): string {
  if (ms <= 120) return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
  if (ms <= 250) return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
  return 'bg-red-500/15 text-red-300 border-red-500/40';
}

export function AccountPanel({ status, onConnectWith, onDisconnect }: AccountPanelProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [session, setSession] = useState<AccountSession | null>(null);
  const [servers, setServers] = useState<GatewayServer[]>([]);
  const [premiumLocked, setPremiumLocked] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [pings, setPings] = useState<Record<string, PingState>>({});
  const [pingingAll, setPingingAll] = useState(false);
  const [sortByPing, setSortByPing] = useState(false);

  const connected = status === 'connected' || status === 'connecting';
  const tunnelBusy = connected || status === 'disconnecting' || status === 'killswitch_blocking';

  // Ping runs are tagged so stale results (after refresh/logout) are ignored.
  const runCounterRef = useRef(0);
  const activeRunsRef = useRef<Set<number>>(new Set());

  useEffect(() => {
    if (!window.navidVpnAPI) return;
    return window.navidVpnAPI.onPingResult(({ runId, result }) => {
      if (!activeRunsRef.current.has(runId)) return;
      setPings((prev) => ({
        ...prev,
        [result.id]:
          result.ok && typeof result.latencyMs === 'number'
            ? { state: 'ok', ms: result.latencyMs }
            : { state: 'fail' },
      }));
    });
  }, []);

  const runPing = useCallback(async (targets: GatewayServer[], all: boolean) => {
    if (!window.navidVpnAPI || targets.length === 0) return;
    const runId = ++runCounterRef.current;
    activeRunsRef.current.add(runId);
    setPings((prev) => {
      const next = { ...prev };
      for (const s of targets) next[s.id] = { state: 'testing' };
      return next;
    });
    if (all) setPingingAll(true);
    try {
      await window.navidVpnAPI.pingServers(
        runId,
        targets.map((s) => ({ id: s.id, ...gatewayTarget(s) }))
      );
    } catch {
      setPings((prev) => {
        const next = { ...prev };
        for (const s of targets) {
          if (next[s.id]?.state === 'testing') next[s.id] = { state: 'fail' };
        }
        return next;
      });
    } finally {
      activeRunsRef.current.delete(runId);
      if (all) setPingingAll(false);
    }
  }, []);

  const loadServers = useCallback(async (forEmail: string) => {
    if (!window.navidVpnAPI) return;
    setBusy('servers');
    const res = await window.navidVpnAPI.fetchGateways(forEmail);
    setBusy(null);
    if (res.ok) {
      activeRunsRef.current.clear();
      setPingingAll(false);
      setPings({});
      setServers(res.servers);
      setPremiumLocked(Boolean(res.premiumLocked));
      if (res.premiumLocked) {
        setNotice('اشتراکت تمام شده؛ فقط سرورهای رایگان فعال‌اند. سرورهای VIP قفل‌اند.');
      }
    } else {
      setError(res.error ?? 'گرفتن لیست سرورها ناموفق بود.');
    }
  }, []);

  const doLogin = useCallback(
    async (loginEmail: string, loginPassword: string, register: boolean) => {
      if (!window.navidVpnAPI) {
        setError('ورود به حساب فقط داخل برنامه ویندوز کار می‌کند.');
        return;
      }
      setBusy(register ? 'register' : 'login');
      setError(null);
      setNotice(null);
      const res = register
        ? await window.navidVpnAPI.accountRegister(loginEmail, loginPassword)
        : await window.navidVpnAPI.accountLogin(loginEmail, loginPassword);
      setBusy(null);
      if (!res.ok || !res.session) {
        setError(res.error ?? 'ورود ناموفق بود.');
        return;
      }
      setSession(res.session);
      await window.navidVpnAPI.saveAccount(loginEmail, loginPassword);
      if (register) {
        setNotice(
          'حساب ساخته شد. اگر ایمیل تأیید برایت آمد، آن را تأیید کن؛ بعد سرور را انتخاب و وصل شو.'
        );
      }
      await loadServers(res.session.email);
    },
    [loadServers]
  );

  // Restore saved account (DPAPI) and sign in automatically, like the extension.
  useEffect(() => {
    (async () => {
      if (!window.navidVpnAPI) return;
      const saved = await window.navidVpnAPI.loadSavedAccount();
      if (saved) {
        setEmail(saved.email);
        setPassword(saved.password);
        await doLogin(saved.email, saved.password, false);
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleRecover = async () => {
    if (!window.navidVpnAPI) return;
    if (!email.trim()) {
      setError('اول ایمیلت را وارد کن، بعد بازیابی رمز را بزن.');
      return;
    }
    setBusy('recover');
    setError(null);
    const res = await window.navidVpnAPI.accountRecover(email);
    setBusy(null);
    if (res.ok) setNotice('ایمیل بازیابی رمز ارسال شد؛ صندوق ایمیلت را چک کن.');
    else setError(res.error ?? 'بازیابی رمز ناموفق بود.');
  };

  const handleLogout = async () => {
    if (connected) onDisconnect();
    await window.navidVpnAPI?.clearSavedAccount();
    activeRunsRef.current.clear();
    setPingingAll(false);
    setPings({});
    setSession(null);
    setServers([]);
    setSelectedId(null);
    setPassword('');
    setNotice(null);
    setError(null);
  };

  const selected = useMemo(
    () => servers.find((s) => s.id === selectedId) ?? null,
    [servers, selectedId]
  );

  const isLocked = useCallback(
    (server: GatewayServer) =>
      !server.isFree && (premiumLocked || (session !== null && session.validDays < 0)),
    [premiumLocked, session]
  );

  const handleConnect = () => {
    if (!selected || !session) return;
    const target = gatewayTarget(selected);
    const label = `${selected.countryName}${selected.cityName ? '، ' + selected.cityName : ''}`;
    onConnectWith(
      {
        ...DEFAULT_PROXY_SETTINGS,
        proxyType: 'http',
        host: target.host,
        port: target.port,
        proxyTls: Boolean(selected.domainHost && selected.domainPort),
        username: session.email,
        password,
      },
      label
    );
  };

  const fastestId = useMemo(() => {
    let best: { id: string; ms: number } | null = null;
    for (const server of servers) {
      if (isLocked(server)) continue;
      const ping = pings[server.id];
      if (ping?.state === 'ok' && (best === null || ping.ms < best.ms)) {
        best = { id: server.id, ms: ping.ms };
      }
    }
    return best?.id ?? null;
  }, [servers, pings, isLocked]);

  const visible = useMemo(() => {
    const q = search.trim().toLowerCase();
    const filtered = q
      ? servers.filter((s) =>
          `${s.countryName} ${s.cityName ?? ''} ${s.countryCode}`.toLowerCase().includes(q)
        )
      : servers;
    if (!sortByPing) return filtered;
    const rank = (s: GatewayServer): [number, number] => {
      const ping = pings[s.id];
      if (ping?.state === 'ok') return [0, ping.ms];
      if (ping?.state === 'fail') return [2, 0];
      return [1, 0];
    };
    return [...filtered].sort((a, b) => {
      const [ra, ma] = rank(a);
      const [rb, mb] = rank(b);
      return ra - rb || ma - mb;
    });
  }, [servers, search, sortByPing, pings]);

  const pingProgress = useMemo(() => {
    if (!pingingAll || servers.length === 0) return null;
    const testing = servers.filter((s) => pings[s.id]?.state === 'testing').length;
    return { done: servers.length - testing, total: servers.length };
  }, [pingingAll, servers, pings]);

  const inputCls =
    'w-full px-3 py-2.5 rounded-lg bg-slate-900/80 border border-slate-700 text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500 text-left';
  const btnPrimary =
    'px-4 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-sm font-medium transition-colors cursor-pointer inline-flex items-center gap-2 justify-center';
  const btnGhost =
    'px-3 py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-sm inline-flex items-center gap-2 cursor-pointer disabled:opacity-50';

  return (
    <section dir="rtl" className="rounded-2xl border border-slate-800 bg-[#0D131D] p-5">
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <h2 className="text-base font-semibold text-white inline-flex items-center gap-2">
          <Globe2 className="w-5 h-5 text-blue-400" />
          سرورهای My IP Hider
        </h2>
        {session && (
          <div className="flex items-center gap-3 text-xs text-slate-300">
            <span className="inline-flex items-center gap-1.5" dir="ltr">
              <UserRound className="w-4 h-4 text-slate-400" />
              {session.email}
            </span>
            <span
              className={
                session.validDays >= 0
                  ? 'px-2 py-1 rounded-md bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                  : 'px-2 py-1 rounded-md bg-amber-500/15 text-amber-300 border border-amber-500/30'
              }
            >
              {session.validDays > 0
                ? `${session.validDays} روز اشتراک مانده`
                : session.validDays === 0
                  ? 'اشتراک امروز تمام می‌شود'
                  : 'اشتراک تمام شده — فقط رایگان'}
            </span>
            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-200 cursor-pointer"
            >
              <LogOut className="w-4 h-4" /> خروج
            </button>
          </div>
        )}
      </div>

      {error && (
        <div className="mt-4 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="mt-4 rounded-lg border border-blue-500/40 bg-blue-500/10 px-4 py-3 text-sm text-blue-100">
          {notice}
        </div>
      )}

      {!session ? (
        <div className="mt-5 max-w-md">
          <div className="flex gap-2 mb-4">
            <button
              type="button"
              onClick={() => setMode('login')}
              className={`px-4 py-2 rounded-lg text-sm cursor-pointer ${
                mode === 'login'
                  ? 'bg-blue-600 text-white'
                  : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
              }`}
            >
              ورود
            </button>
            <button
              type="button"
              onClick={() => setMode('register')}
              className={`px-4 py-2 rounded-lg text-sm cursor-pointer ${
                mode === 'register'
                  ? 'bg-blue-600 text-white'
                  : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
              }`}
            >
              ثبت‌نام با ایمیل خودم
            </button>
          </div>
          <label className="block text-xs text-slate-400 mb-1.5">ایمیل (جیمیل)</label>
          <input
            dir="ltr"
            type="email"
            autoComplete="username"
            placeholder="you@gmail.com"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className={inputCls}
          />
          <label className="block text-xs text-slate-400 mt-4 mb-1.5">رمز عبور حساب My IP Hider</label>
          <input
            dir="ltr"
            type="password"
            autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && email && password) void doLogin(email, password, mode === 'register');
            }}
            className={inputCls}
          />
          <div className="flex items-center gap-3 mt-5">
            <button
              type="button"
              disabled={!email.trim() || !password || busy !== null}
              onClick={() => void doLogin(email, password, mode === 'register')}
              className={btnPrimary}
            >
              {busy === 'login' || busy === 'register' ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <ShieldCheck className="w-4 h-4" />
              )}
              {mode === 'login' ? 'ورود و دیدن سرورها' : 'ساخت حساب و ورود'}
            </button>
            {mode === 'login' && (
              <button
                type="button"
                disabled={busy !== null}
                onClick={() => void handleRecover()}
                className="text-sm text-slate-400 hover:text-slate-200 cursor-pointer"
              >
                بازیابی رمز
              </button>
            )}
          </div>
          <p className="text-xs text-slate-500 mt-4 leading-6">
            همان ایمیل و رمزی که در اکستنشن My IP Hider استفاده می‌کنی. رمز فقط روی همین سیستم و
            با رمزنگاری ویندوز (DPAPI) ذخیره می‌شود.
          </p>
        </div>
      ) : (
        <div className="mt-5">
          <div className="flex items-center gap-3 flex-wrap">
            <div className="relative flex-1 min-w-[220px]">
              <Search className="w-4 h-4 text-slate-500 absolute right-3 top-1/2 -translate-y-1/2" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="جستجوی کشور یا شهر… (مثلاً Germany یا Netherlands)"
                className={`${inputCls} pr-9 text-right`}
              />
            </div>
            <button
              type="button"
              disabled={busy !== null}
              onClick={() => void loadServers(session.email)}
              className={btnGhost}
            >
              <RefreshCw className={`w-4 h-4 ${busy === 'servers' ? 'animate-spin' : ''}`} />
              به‌روزرسانی سرورها
            </button>
            <button
              type="button"
              disabled={pingingAll || tunnelBusy || servers.length === 0}
              onClick={() => void runPing(servers, true)}
              className={btnGhost}
              title={tunnelBusy ? 'برای تست پینگ اول قطع اتصال کن' : 'پینگ همه سرورها'}
            >
              {pingingAll ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <Gauge className="w-4 h-4" />
              )}
              {pingingAll && pingProgress
                ? `در حال تست پینگ… ${pingProgress.done}/${pingProgress.total}`
                : 'تست پینگ همه'}
            </button>
            <button
              type="button"
              onClick={() => setSortByPing((v) => !v)}
              className={`${btnGhost} ${sortByPing ? 'bg-blue-600/25 text-blue-200 border border-blue-500/50' : ''}`}
              title="مرتب‌سازی سرورها بر اساس پینگ (کمترین اول)"
            >
              <ArrowDownWideNarrow className="w-4 h-4" />
              مرتب‌سازی با پینگ
            </button>
            {fastestId && fastestId !== selectedId && !connected && (
              <button
                type="button"
                onClick={() => setSelectedId(fastestId)}
                className="px-3 py-2.5 rounded-lg bg-emerald-600/20 hover:bg-emerald-600/30 text-emerald-200 border border-emerald-500/40 text-sm inline-flex items-center gap-2 cursor-pointer"
              >
                <Trophy className="w-4 h-4" />
                انتخاب سریع‌ترین
              </button>
            )}
            {connected ? (
              <button
                type="button"
                onClick={onDisconnect}
                className="px-5 py-2.5 rounded-lg bg-red-600 hover:bg-red-500 text-white text-sm font-medium cursor-pointer"
              >
                قطع اتصال
              </button>
            ) : (
              <button
                type="button"
                disabled={!selected}
                onClick={handleConnect}
                className={btnPrimary}
              >
                <ShieldCheck className="w-4 h-4" />
                {selected
                  ? `اتصال کل سیستم به ${selected.countryName}${selected.cityName ? '، ' + selected.cityName : ''}`
                  : 'اول یک سرور انتخاب کن'}
              </button>
            )}
          </div>

          <p className="text-[11px] text-slate-500 mt-3 leading-5">
            پینگ یعنی زمان اتصال TCP به سرور (بدون ورود و رمزنگاری)؛ هرچه کمتر باشد سرور سریع‌تر
            جواب می‌دهد.
            {tunnelBusy ? ' برای تست پینگ دقیق، اول قطع اتصال کن.' : ''}
          </p>

          <div className="mt-3 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-2 max-h-[52vh] overflow-y-auto pl-1">
            {busy === 'servers' && servers.length === 0 && (
              <div className="text-sm text-slate-400 inline-flex items-center gap-2 py-6">
                <Loader2 className="w-4 h-4 animate-spin" /> در حال گرفتن لیست سرورها…
              </div>
            )}
            {visible.map((server) => {
              const locked = isLocked(server);
              const isSelected = server.id === selectedId;
              const isFastest = server.id === fastestId;
              const ping = pings[server.id];
              const target = gatewayTarget(server);
              return (
                <div
                  key={server.id}
                  className={`flex items-center gap-2 rounded-xl border px-3 py-2.5 transition-colors ${
                    isSelected
                      ? 'border-blue-500 bg-blue-600/15 text-white'
                      : isFastest
                        ? 'border-emerald-500/60 bg-emerald-500/10 text-slate-100'
                        : 'border-slate-800 bg-slate-900/60 text-slate-200 hover:border-slate-600'
                  } ${locked ? 'opacity-45' : ''}`}
                >
                  <button
                    type="button"
                    disabled={locked}
                    onClick={() => setSelectedId(server.id)}
                    className={`flex items-center gap-3 flex-1 min-w-0 text-right ${
                      locked ? 'cursor-not-allowed' : 'cursor-pointer'
                    }`}
                  >
                    <span className="text-xl leading-none">{flagEmoji(server.countryCode)}</span>
                    <span className="flex-1 min-w-0">
                      <span className="block text-sm font-medium truncate" dir="ltr">
                        {server.countryName}
                        {server.cityName ? `, ${server.cityName}` : ''}
                      </span>
                      <span className="block text-[11px] text-slate-500 truncate" dir="ltr">
                        {target.host}:{target.port}
                      </span>
                    </span>
                  </button>
                  {isFastest && (
                    <span className="text-[11px] px-2 py-0.5 rounded-md border bg-emerald-500/15 text-emerald-300 border-emerald-500/40 inline-flex items-center gap-1 shrink-0">
                      <Trophy className="w-3 h-3" />
                      سریع‌ترین
                    </span>
                  )}
                  <span
                    className={`text-[11px] px-2 py-0.5 rounded-md border shrink-0 ${
                      server.isFree
                        ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                        : 'bg-amber-500/10 text-amber-300 border-amber-500/30'
                    }`}
                  >
                    {locked ? 'VIP 🔒' : server.isFree ? 'رایگان' : 'VIP'}
                  </span>
                  <button
                    type="button"
                    disabled={pingingAll || tunnelBusy || ping?.state === 'testing'}
                    onClick={() => void runPing([server], false)}
                    title={
                      tunnelBusy
                        ? 'برای تست پینگ اول قطع اتصال کن'
                        : 'تست پینگ این سرور (اتصال TCP)'
                    }
                    className={`text-[11px] px-2 py-1 rounded-md border shrink-0 inline-flex items-center gap-1 min-w-[64px] justify-center ${
                      ping?.state === 'ok'
                        ? pingChipClass(ping.ms)
                        : ping?.state === 'fail'
                          ? 'bg-red-500/10 text-red-300 border-red-500/30'
                          : 'bg-slate-800 text-slate-300 border-slate-700 hover:bg-slate-700'
                    } disabled:opacity-60 cursor-pointer`}
                  >
                    {ping?.state === 'testing' ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : ping?.state === 'ok' ? (
                      <span dir="ltr" className="tabular-nums font-medium">
                        {ping.ms} ms
                      </span>
                    ) : ping?.state === 'fail' ? (
                      'ناموفق'
                    ) : (
                      <>
                        <Gauge className="w-3.5 h-3.5" />
                        پینگ
                      </>
                    )}
                  </button>
                </div>
              );
            })}
            {busy !== 'servers' && visible.length === 0 && (
              <div className="text-sm text-slate-400 py-6">سروری پیدا نشد.</div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
