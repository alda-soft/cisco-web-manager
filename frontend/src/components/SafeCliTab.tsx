import React, { useEffect, useRef, useState } from 'react';
import {
  Copy,
  EyeOff,
  Lock,
  Send,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import { hasNonAsciiChars, TURKISH_CHAR_WARNING } from '../lib/asciiCheck';
import { useAuth } from '../context/AuthContext';

interface CliPreset {
  label: string;
  command: string;
}

interface TerminalEntry {
  id: number;
  mode: 'read' | 'config';
  command: string;
  allowed: boolean;
  blocked_reason?: string | null;
  output: string;
  masked?: boolean;
  duration_ms: number;
  timestamp: string;
}

interface SafeCliTabProps {
  deviceId: number;
  hostname: string;
}

export const SafeCliTab: React.FC<SafeCliTabProps> = ({ deviceId, hostname }) => {
  const { hasPermission } = useAuth();
  const canConfig = hasPermission('use_cli_config');

  const [mode, setMode] = useState<'read' | 'config'>('read');
  const [command, setCommand] = useState('');
  const [presets, setPresets] = useState<CliPreset[]>([]);
  const [entries, setEntries] = useState<TerminalEntry[]>([]);
  const [history, setHistory] = useState<string[]>([]);
  const [histIdx, setHistIdx] = useState<number>(-1);
  const [running, setRunning] = useState(false);
  const hasNonAsciiCmd = hasNonAsciiChars(command);

  const outputEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    apiRequest<{ presets: CliPreset[] }>(`/api/devices/${deviceId}/cli/presets`)
      .then((res) => setPresets(res.presets || []))
      .catch(() => {});
  }, [deviceId]);

  useEffect(() => {
    outputEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [entries]);

  const executeCommand = async (cmdText: string, execMode: 'read' | 'config' = mode) => {
    const trimmed = cmdText.trim();
    if (!trimmed || running) return;
    if (hasNonAsciiChars(trimmed)) {
      setEntries((prev) => [
        ...prev,
        {
          id: Date.now() + Math.random(),
          mode: execMode,
          command: trimmed,
          allowed: false,
          blocked_reason: TURKISH_CHAR_WARNING,
          output: '',
          duration_ms: 0,
          timestamp: new Date().toLocaleTimeString('tr-TR'),
        },
      ]);
      return;
    }
    setRunning(true);
    setHistory((prev) => [trimmed, ...prev.filter((c) => c !== trimmed)].slice(0, 40));
    setHistIdx(-1);

    try {
      const res = await apiRequest<{
        allowed: boolean;
        blocked_reason?: string | null;
        mode: 'read' | 'config';
        command: string;
        output: string;
        masked: boolean;
        duration_ms: number;
      }>(`/api/devices/${deviceId}/cli/execute`, {
        method: 'POST',
        body: JSON.stringify({ command: trimmed, mode: execMode }),
      });

      setEntries((prev) => [
        ...prev,
        {
          id: Date.now() + Math.random(),
          mode: res.mode,
          command: res.command,
          allowed: res.allowed,
          blocked_reason: res.blocked_reason,
          output: res.output,
          masked: res.masked,
          duration_ms: res.duration_ms,
          timestamp: new Date().toLocaleTimeString('tr-TR'),
        },
      ]);
      setCommand('');
    } catch (err) {
      setEntries((prev) => [
        ...prev,
        {
          id: Date.now() + Math.random(),
          mode: execMode,
          command: trimmed,
          allowed: false,
          blocked_reason: err instanceof ApiError ? err.message : 'Komut yürütülemedi.',
          output: '',
          duration_ms: 0,
          timestamp: new Date().toLocaleTimeString('tr-TR'),
        },
      ]);
    } finally {
      setRunning(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    executeCommand(command);
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      const nextIdx = Math.min(histIdx + 1, history.length - 1);
      if (nextIdx >= 0 && history[nextIdx]) {
        setHistIdx(nextIdx);
        setCommand(history[nextIdx]);
      }
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      const nextIdx = histIdx - 1;
      if (nextIdx < 0) {
        setHistIdx(-1);
        setCommand('');
      } else {
        setHistIdx(nextIdx);
        setCommand(history[nextIdx] || '');
      }
    }
  };

  const copyLastOutput = () => {
    const last = entries[entries.length - 1];
    if (last?.output) {
      navigator.clipboard?.writeText(last.output);
    }
  };

  const promptPrefix = mode === 'config' ? `${hostname}(config)#` : `${hostname}#`;

  return (
    <div className="space-y-4">
      {/* Mode & Policy Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex rounded-xl border border-slate-200 bg-slate-100 p-1 text-xs dark:border-slate-800 dark:bg-slate-950">
            <button
              type="button"
              onClick={() => setMode('read')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-semibold transition ${
                mode === 'read'
                  ? 'bg-white text-cyan-700 shadow-sm dark:bg-cyan-500/20 dark:text-cyan-300 dark:shadow-none'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              <ShieldCheck className="h-3.5 w-3.5" /> Tanılama Modu (show / ping)
            </button>
            <button
              type="button"
              disabled={!canConfig}
              onClick={() => setMode('config')}
              title={!canConfig ? 'Sadece Network Engineer (L3) ve Super Admin kullanabilir' : 'Configure Terminal modu'}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-semibold transition disabled:cursor-not-allowed disabled:opacity-45 ${
                mode === 'config'
                  ? 'bg-amber-100 text-amber-900 shadow-sm dark:bg-amber-500/20 dark:text-amber-300 dark:shadow-none'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              <Lock className="h-3.5 w-3.5" /> Config Modu (conf t)
            </button>
          </div>

          <span className="text-[11px] text-slate-500 dark:text-slate-400">
            Politika: <code className="text-rose-600 dark:text-rose-400">reload / erase / format / no aaa</code> her rolde engellenir • Tüm komutlar loglanır
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={copyLastOutput}
            disabled={entries.length === 0}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
          >
            <Copy className="h-3.5 w-3.5" /> Son Çıktıyı Kopyala
          </button>
          <button
            type="button"
            onClick={() => setEntries([])}
            disabled={entries.length === 0}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
          >
            <Trash2 className="h-3.5 w-3.5" /> Temizle
          </button>
        </div>
      </div>

      {/* Quick Diagnostic Presets */}
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="mr-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
          Hızlı Komutlar:
        </span>
        {presets.map((p) => (
          <button
            key={p.command}
            type="button"
            disabled={running}
            onClick={() => {
              setMode('read');
              executeCommand(p.command, 'read');
            }}
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-mono text-[11px] text-slate-700 shadow-xs transition hover:border-cyan-400 hover:text-cyan-700 disabled:opacity-50 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-cyan-500/50 dark:hover:text-cyan-300"
          >
            {p.label}
          </button>
        ))}
      </div>

      {/* Interactive Dark NOC Terminal */}
      <div className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-950 shadow-xl">
        {/* Window Titlebar */}
        <div className="flex items-center justify-between border-b border-slate-800 bg-slate-900 px-4 py-2.5">
          <div className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 rounded-full bg-rose-500/80" />
            <span className="h-2.5 w-2.5 rounded-full bg-amber-500/80" />
            <span className="h-2.5 w-2.5 rounded-full bg-emerald-500/80" />
            <span className="ml-2 flex items-center gap-1.5 font-mono text-xs font-semibold text-slate-300">
              <Terminal className="h-3.5 w-3.5 text-cyan-400" />
              ssh://{hostname} — Güvenli Denetimli Konsol
            </span>
          </div>
          <span
            className={`rounded px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${
              mode === 'config'
                ? 'bg-amber-500/20 text-amber-300'
                : 'bg-cyan-500/15 text-cyan-300'
            }`}
          >
            {mode === 'config' ? 'CONFIG MODE' : 'READ-ONLY DIAGNOSTIC'}
          </span>
        </div>

        {/* Output Buffer */}
        <div className="h-[380px] space-y-4 overflow-y-auto p-4 font-mono text-xs">
          {entries.length === 0 ? (
            <div className="text-slate-500">
              <p>Cisco Web Manager Güvenli CLI Konsoluna hoş geldiniz ({hostname}).</p>
              <p className="mt-1">
                Yukarıdaki hızlı komutlardan birine tıklayın veya aşağıya bir Cisco IOS komutu yazıp Enter&apos;a basın
                (↑/↓ ok tuşlarıyla komut geçmişinde gezinebilirsiniz).
              </p>
            </div>
          ) : (
            entries.map((entry) => (
              <div key={entry.id} className="space-y-1.5">
                <div className="flex items-center justify-between gap-2 text-slate-400">
                  <div>
                    <span className={entry.mode === 'config' ? 'text-amber-400' : 'text-cyan-400'}>
                      {entry.mode === 'config' ? `${hostname}(config)#` : `${hostname}#`}
                    </span>{' '}
                    <span className="font-semibold text-white">{entry.command}</span>
                  </div>
                  <div className="flex items-center gap-2 text-[10px] text-slate-500">
                    {entry.masked && (
                      <span className="inline-flex items-center gap-1 text-amber-400">
                        <EyeOff className="h-3 w-3" /> Maskeli
                      </span>
                    )}
                    <span>{entry.duration_ms} ms</span>
                    <span>{entry.timestamp}</span>
                  </div>
                </div>

                {!entry.allowed ? (
                  <div className="flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-300">
                    <ShieldAlert className="h-4 w-4 shrink-0" />
                    <span>{entry.blocked_reason}</span>
                  </div>
                ) : (
                  <pre className="whitespace-pre-wrap break-words pl-2 leading-relaxed text-emerald-200/95">
                    {entry.output}
                  </pre>
                )}
              </div>
            ))
          )}
          <div ref={outputEndRef} />
        </div>

        {/* Command Prompt Input */}
        <form onSubmit={handleSubmit} className="flex items-center gap-2 border-t border-slate-800 bg-slate-900/90 px-4 py-3">
          <span className={`shrink-0 font-mono text-xs font-bold ${mode === 'config' ? 'text-amber-400' : 'text-cyan-400'}`}>
            {promptPrefix}
          </span>
          <input
            value={command}
            onChange={(e) => setCommand(e.target.value)}
            onKeyDown={handleKeyDown}
            disabled={running}
            placeholder={
              mode === 'config'
                ? 'Config komutu yazın (örn. logging buffered 16384)...'
                : 'Tanılama komutu yazın (örn. show ip route, ping 10.10.1.1)...'
            }
            className="flex-1 bg-transparent font-mono text-xs text-white placeholder-slate-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={running || !command.trim() || hasNonAsciiCmd}
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
          >
            <Send className="h-3.5 w-3.5" /> {running ? 'Çalışıyor...' : 'Çalıştır'}
          </button>
        </form>
        {hasNonAsciiCmd && (
          <div className="flex items-center gap-1.5 border-t border-rose-500/40 bg-rose-950/70 px-4 py-1.5 text-xs font-semibold text-rose-300">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
            {TURKISH_CHAR_WARNING}
          </div>
        )}
        {mode !== 'config' && (
          <p className="border-t border-slate-800 bg-slate-900/90 px-4 pb-2 pt-1.5 text-[11px] text-slate-400">
            Tanılama modu kuralı: <span className="font-mono">show …</span> komutu, en fazla bir{' '}
            <span className="font-mono">| include/exclude/begin/section/count &lt;metin&gt;</span> filtresiyle; veya tek hedefli{' '}
            <span className="font-mono">ping</span> / <span className="font-mono">traceroute</span>.
          </p>
        )}
      </div>
    </div>
  );
};
