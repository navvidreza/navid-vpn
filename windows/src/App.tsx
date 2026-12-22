import { useEffect, useState } from 'react';
import { AlertTriangle, Loader2, Shield, ShieldAlert, ShieldCheck, ShieldOff } from 'lucide-react';
import { validateProxySettings } from '../shared/singboxConfig';
import type { ConnectionTestResult, ProxySettings, RuntimeEnvironmentInfo, TunnelLogEntry, TunnelStatus } from '../shared/types';
import { AccountPanel } from './components/AccountPanel';
import { getEnvironmentInfo } from './lib/runtimeBridge';
import logoUrl from './assets/logo.png';

const STATUS_LABEL: Record<TunnelStatus, string> = {
  disconnected: 'قطع است',
  connecting: 'در حال اتصال…',
  connected: 'متصل است',
  disconnecting: 'در حال قطع اتصال…',
  killswitch_blocking: 'اتصال قطع شد — ترافیک برای جلوگیری از نشت آی‌پی مسدود است',
  error: 'خطا در اتصال',
};

export default function App() {
  const [envInfo, setEnvInfo] = useState<RuntimeEnvironmentInfo>({
    isElectron: false,
    platform: 'web',
    isAdmin: false,
    singboxInstalled: false,
    wintunInstalled: false,
    secureStorageAvailable: false,
  });
  const [status, setStatus] = useState<TunnelStatus>('disconnected');
  const [statusError, setStatusError] = useState<string | null>(null);
  const [connectedSince, setConnectedSince] = useState<string | null>(null);
  const [connectedLabel, setConnectedLabel] = useState<string | null>(null);
  const [lastErrorLog, setLastErrorLog] = useState<string | null>(null);
  const [logs, setLogs] = useState<TunnelLogEntry[]>([]);
  const [showDiag, setShowDiag] = useState(false);
  const [testResult, setTestResult] = useState<ConnectionTestResult | null>(null);
  const [testing, setTesting] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let unsubStatus: (() => void) | undefined;
    let unsubLog: (() => void) | undefined;

    (async () => {
      setEnvInfo(await getEnvironmentInfo());
      if (window.navidVpnAPI) {
        const currentState = await window.navidVpnAPI.getStatus();
        setStatus(currentState.status);
        setConnectedSince(currentState.connectedSince);

        unsubStatus = window.navidVpnAPI.onStatusChange((payload) => {
          setStatus(payload.status);
          setConnectedSince(payload.connectedSince);
          setStatusError(payload.error ?? null);
          if (payload.status === 'disconnected') setConnectedLabel(null);
        });

        setLogs(await window.navidVpnAPI.getLogs());
        unsubLog = window.navidVpnAPI.onLog((entry) => {
          if (entry.level === 'error') setLastErrorLog(entry.message);
          setLogs((prev) => [...prev.slice(-299), entry]);
        });
      }
    })();

    return () => {
      unsubStatus?.();
      unsubLog?.();
    };
  }, []);

  const handleConnect = async (settings: ProxySettings, label: string) => {
    setStatusError(null);
    setLastErrorLog(null);
    const validation = validateProxySettings(settings);
    if (!validation.valid) {
      setStatusError(validation.errors.join(' '));
      return;
    }
    if (!window.navidVpnAPI) {
      setStatusError('اتصال فقط داخل برنامه ویندوز Navid VPN کار می‌کند.');
      return;
    }
    setConnectedLabel(label);
    setStatus('connecting');
    const res = await window.navidVpnAPI.connect(settings);
    if (!res.ok) {
      setStatus(res.status);
      setStatusError(res.error ?? 'اتصال ناموفق بود.');
      if (res.status === 'disconnected' || res.status === 'error') setConnectedLabel(null);
    }
  };

  const handleDisconnect = async () => {
    setStatusError(null);
    if (window.navidVpnAPI) {
      setStatus('disconnecting');
      const res = await window.navidVpnAPI.disconnect();
      if (!res.ok && res.error) setStatusError(res.error);
    } else {
      setStatus('disconnected');
      setConnectedLabel(null);
    }
  };

  const statusIcon =
    status === 'connected' ? (
      <ShieldCheck className="w-5 h-5 text-emerald-400" />
    ) : status === 'connecting' || status === 'disconnecting' ? (
      <Loader2 className="w-5 h-5 text-blue-400 animate-spin" />
    ) : status === 'killswitch_blocking' || status === 'error' ? (
      <ShieldAlert className="w-5 h-5 text-red-400" />
    ) : (
      <ShieldOff className="w-5 h-5 text-slate-400" />
    );

  const statusClass =
    status === 'connected'
      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-100'
      : status === 'killswitch_blocking' || status === 'error'
        ? 'border-red-500/40 bg-red-500/10 text-red-100'
        : status === 'connecting' || status === 'disconnecting'
          ? 'border-blue-500/40 bg-blue-500/10 text-blue-100'
          : 'border-slate-800 bg-[#0D131D] text-slate-300';

  return (
    <div dir="rtl" className="min-h-screen bg-[#0B0F17] text-slate-100">
      <header className="px-6 py-4 border-b border-slate-800/80 bg-[#0D131D]">
        <div className="max-w-[1100px] mx-auto flex items-center gap-3">
          <img src={logoUrl} alt="Navid VPN" className="w-11 h-11 rounded-xl" />
          <div>
            <h1 className="text-lg font-semibold text-white tracking-tight" dir="ltr">
              Navid VPN
            </h1>
            <p className="text-xs text-slate-400">اتصال کل سیستم به سرورهای My IP Hider</p>
          </div>
        </div>
      </header>

      <main className="p-6 max-w-[1100px] w-full mx-auto">
        <div
          className={`rounded-2xl border px-5 py-4 mb-6 flex items-center gap-3 flex-wrap ${statusClass}`}
        >
          {statusIcon}
          <span className="text-sm font-medium">
            وضعیت اتصال: {STATUS_LABEL[status]}
            {status === 'connected' && connectedLabel ? ` — ${connectedLabel}` : ''}
            {status === 'connecting' && connectedLabel ? ` به ${connectedLabel}` : ''}
          </span>
          {status === 'connected' && connectedSince && (
            <span className="text-xs text-slate-400">
              از ساعت{' '}
              {new Date(connectedSince).toLocaleTimeString('fa-IR', {
                hour: '2-digit',
                minute: '2-digit',
              })}
            </span>
          )}
          {status === 'killswitch_blocking' && (
            <button
              type="button"
              onClick={() => void handleDisconnect()}
              className="px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white text-sm font-medium cursor-pointer"
            >
              قطع اتصال و آزاد کردن اینترنت
            </button>
          )}
        </div>

        {(statusError || (status === 'error' && lastErrorLog)) && (
          <div className="rounded-2xl border border-red-500/40 bg-red-500/10 px-5 py-4 mb-6 text-sm text-red-200 flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 shrink-0 text-red-400" />
            <span dir="auto">{statusError ?? lastErrorLog}</span>
          </div>
        )}

        {envInfo.isElectron && !envInfo.isAdmin && (
          <div className="rounded-2xl border border-amber-500/40 bg-amber-500/10 px-5 py-4 mb-6 text-sm text-amber-100 flex items-center gap-3 flex-wrap">
            <AlertTriangle className="w-5 h-5 shrink-0 text-amber-400" />
            <span>برای اتصال، برنامه باید با دسترسی Administrator اجرا شود.</span>
            <button
              type="button"
              onClick={() => void window.navidVpnAPI?.relaunchAsAdmin()}
              className="px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-sm font-medium cursor-pointer"
            >
              اجرای مجدد به‌صورت Administrator
            </button>
          </div>
        )}

        <AccountPanel
          status={status}
          onConnectWith={(settings, label) => void handleConnect(settings, label)}
          onDisconnect={() => void handleDisconnect()}
        />

        <section dir="rtl" className="rounded-2xl border border-slate-800 bg-[#0D131D] p-5 mt-6">
          <button
            type="button"
            onClick={() => setShowDiag((v) => !v)}
            className="text-sm font-medium text-slate-200 cursor-pointer"
          >
            {showDiag ? '▾' : '◂'} عیب‌یابی (تست اتصال و لاگ)
          </button>
          {showDiag && (
            <div className="mt-4">
              <div className="flex items-center gap-3 flex-wrap">
                <button
                  type="button"
                  disabled={testing}
                  onClick={async () => {
                    setTesting(true);
                    setTestResult(null);
                    try {
                      setTestResult(await window.navidVpnAPI?.testConnection() ?? null);
                    } finally {
                      setTesting(false);
                    }
                  }}
                  className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-sm cursor-pointer"
                >
                  {testing ? 'در حال تست…' : 'تست اتصال و آی‌پی عمومی'}
                </button>
                <button
                  type="button"
                  onClick={async () => {
                    const text = logs
                      .map((l) => `${l.timestamp} [${l.level}] ${l.source}: ${l.message}`)
                      .join('\n');
                    await navigator.clipboard.writeText(text);
                    setCopied(true);
                    setTimeout(() => setCopied(false), 2000);
                  }}
                  className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-sm cursor-pointer"
                >
                  {copied ? 'کپی شد ✓' : 'کپی لاگ'}
                </button>
                <button
                  type="button"
                  onClick={() => void window.navidVpnAPI?.clearFirewall()}
                  className="px-4 py-2 rounded-lg bg-amber-600/20 hover:bg-amber-600/30 text-amber-200 border border-amber-500/40 text-sm cursor-pointer"
                  title="اگر بعد از قطع اتصال اینترنت برنگشت، این را بزن"
                >
                  آزاد کردن اینترنت (حذف قوانین فایروال)
                </button>
              </div>
              {testResult && (
                <div
                  className={`mt-4 rounded-lg border px-4 py-3 text-sm ${
                    testResult.ok
                      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-100'
                      : 'border-red-500/40 bg-red-500/10 text-red-200'
                  }`}
                >
                  {testResult.ok ? (
                    <>
                      اتصال سالم است — آی‌پی عمومی فعلی:{' '}
                      <span dir="ltr" className="font-mono">{testResult.ip}</span>
                      {status === 'connected' ? ' (آی‌پی سرور VPN)' : ' (بدون VPN)'}
                    </>
                  ) : (
                    <>
                      تست ناموفق بود — آی‌پی: {testResult.ip ?? 'گرفته نشد'}، HTTPS:{' '}
                      {testResult.httpsOk ? 'سالم' : 'ناموفق'}
                      {testResult.error ? ` — ${testResult.error}` : ''}. لاگ را کپی کن و بفرست.
                    </>
                  )}
                </div>
              )}
              <pre
                dir="ltr"
                className="mt-4 max-h-72 overflow-auto rounded-lg bg-slate-950 border border-slate-800 p-3 text-[11px] leading-5 text-slate-300 whitespace-pre-wrap break-all text-left"
              >
                {logs.length === 0
                  ? 'No logs yet.'
                  : logs
                      .slice(-80)
                      .map((l) => `${l.timestamp.slice(11, 19)} [${l.level}] ${l.source}: ${l.message}`)
                      .join('\n')}
              </pre>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
