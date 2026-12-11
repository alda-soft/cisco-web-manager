import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  Compass,
  Network,
  Radar,
  Search,
  Shield,
  Sparkles,
  Zap,
} from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import type { FinderResponse } from '../types';
import { StatusBadge } from '../components/StatusBadge';

interface SampleHint {
  label: string;
  ip: string;
  mac: string;
}

export const PortFinderPage: React.FC = () => {
  const [query, setQuery] = useState('');
  const [includeUplinks, setIncludeUplinks] = useState(false);
  const [samples, setSamples] = useState<SampleHint[]>([]);
  const [result, setResult] = useState<FinderResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiRequest<{ samples: SampleHint[] }>('/api/finder/samples')
      .then((res) => setSamples(res.samples || []))
      .catch(() => {});
  }, []);

  const runSearch = async (searchText: string, uplinks = includeUplinks) => {
    const trimmed = searchText.trim();
    if (trimmed.length < 2) return;
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        q: trimmed,
        include_uplinks: String(uplinks),
      });
      const res = await apiRequest<FinderResponse>(`/api/finder/search?${params.toString()}`);
      setResult(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Arama sırasında hata oluştu.');
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    runSearch(query);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          <Radar className="h-6 w-6 text-cyan-600 dark:text-cyan-400" /> Akıllı MAC / IP Port Bulucu (Port Finder)
        </h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Bir cihazın MAC adresini (herhangi bir formatta: <code className="font-mono">aa:bb:cc</code>,{' '}
          <code className="font-mono">aa-bb-cc</code>, <code className="font-mono">aabb.ccdd</code>), IP adresini veya
          açıklamasını yazın; ağdaki hangi switch'in hangi portuna bağlı olduğunu anında bulun.
        </p>
      </div>

      {/* Search Card */}
      <form
        onSubmit={handleSubmit}
        className="space-y-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
      >
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative min-w-[260px] flex-1">
            <Search className="pointer-events-none absolute left-3.5 top-3 h-4 w-4 text-slate-400 dark:text-slate-500" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Örn: 10.10.22.105, 3c:7c:3f:..., 3c7c.3f..., PC-AHMET veya PRINTER..."
              className="w-full rounded-xl border border-slate-300 bg-slate-50 py-2.5 pl-10 pr-4 text-sm text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-500 dark:focus:bg-slate-950"
            />
          </div>
          <button
            type="submit"
            disabled={loading || query.trim().length < 2}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-600 px-6 py-2.5 text-sm font-semibold text-white shadow-lg shadow-cyan-600/20 transition hover:bg-cyan-500 disabled:opacity-50"
          >
            <Compass className="h-4 w-4" /> {loading ? 'Switchler Taranıyor...' : 'Portu Bul'}
          </button>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
            <input
              type="checkbox"
              checked={includeUplinks}
              onChange={(e) => {
                setIncludeUplinks(e.target.checked);
                if (query.trim().length >= 2) runSearch(query, e.target.checked);
              }}
              className="accent-cyan-600 dark:accent-cyan-500"
            />
            Uplink / Trunk portlarını da sonuçlara dahil et
          </label>

          {samples.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
              <span className="inline-flex items-center gap-1 text-slate-500 dark:text-slate-400">
                <Sparkles className="h-3 w-3 text-cyan-500" /> Hızlı Test:
              </span>
              {samples.map((s) => (
                <button
                  key={s.ip}
                  type="button"
                  onClick={() => {
                    setQuery(s.ip);
                    runSearch(s.ip);
                  }}
                  className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-slate-700 transition hover:border-cyan-400 hover:text-cyan-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300 dark:hover:border-cyan-500/50 dark:hover:text-cyan-300"
                >
                  {s.ip}
                </button>
              ))}
              <button
                type="button"
                onClick={() => {
                  setQuery('PRINTER');
                  runSearch('PRINTER');
                }}
                className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 text-slate-700 transition hover:border-cyan-400 hover:text-cyan-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300 dark:hover:border-cyan-500/50 dark:hover:text-cyan-300"
              >
                PRINTER
              </button>
            </div>
          )}
        </div>
      </form>

      {error && (
        <div className="rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-xs text-rose-700 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-200">
          {error}
        </div>
      )}

      {/* Results */}
      {result && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200 bg-white px-4 py-3 text-xs shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
            <div className="text-slate-600 dark:text-slate-300">
              <strong className="text-slate-900 dark:text-white">{result.total_matches}</strong> eşleşme bulundu •{' '}
              <strong className="text-cyan-700 dark:text-cyan-300">{result.scanned_devices}</strong> çevrimiçi switch
              tarandı
              {result.skipped_offline > 0 && ` (${result.skipped_offline} çevrimdışı cihaz atlandı)`}
            </div>
            <div className="font-mono text-slate-500">Süre: {result.duration_ms} ms</div>
          </div>

          {result.matches.length === 0 ? (
            <div className="rounded-2xl border border-slate-200 bg-white py-14 text-center text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900/70">
              &ldquo;{result.query}&rdquo; için ağdaki switch portlarında eşleşme bulunamadı.
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {result.matches.map((m, idx) => (
                <div
                  key={`${m.device_id}-${m.port_name}-${m.mac_address}-${idx}`}
                  className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-cyan-400 dark:border-slate-800 dark:bg-slate-900/70 dark:hover:border-cyan-500/50"
                >
                  <div>
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-2">
                          <Network className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
                          <span className="font-bold text-slate-900 dark:text-white">{m.device_hostname}</span>
                          <span className="rounded-md bg-cyan-50 px-2 py-0.5 font-mono text-xs font-bold text-cyan-700 dark:bg-cyan-500/15 dark:text-cyan-300">
                            {m.port_short_name}
                          </span>
                          {m.is_protected && (
                            <span title="Korumalı Port">
                              <Shield className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" />
                            </span>
                          )}
                        </div>
                        <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                          {m.location} • Switch IP: <span className="font-mono">{m.device_ip}</span>
                        </div>
                      </div>
                      <StatusBadge status={m.port_status} />
                    </div>

                    <div className="mt-4 grid grid-cols-2 gap-2.5 rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs dark:border-slate-800 dark:bg-slate-950/60 sm:grid-cols-3">
                      <div>
                        <div className="text-[10px] uppercase text-slate-400">MAC Adresi</div>
                        <div className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-white">
                          {m.mac_address}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase text-slate-400">IP Adresi (ARP)</div>
                        <div className="mt-0.5 font-mono font-semibold text-cyan-700 dark:text-cyan-300">
                          {m.ip_address || '—'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase text-slate-400">VLAN / Mod</div>
                        <div className="mt-0.5 font-mono font-semibold text-slate-800 dark:text-slate-200">
                          {m.port_mode === 'trunk' ? 'TRUNK' : `VLAN ${m.vlan}`}
                        </div>
                      </div>
                      <div className="col-span-2">
                        <div className="text-[10px] uppercase text-slate-400">Port Açıklaması</div>
                        <div className="mt-0.5 truncate text-slate-700 dark:text-slate-300">
                          {m.port_description || '—'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase text-slate-400">PoE</div>
                        <div className="mt-0.5 flex items-center gap-1 font-mono text-slate-700 dark:text-slate-300">
                          {m.poe_status === 'on' ? (
                            <>
                              <Zap className="h-3 w-3 fill-amber-500 text-amber-500" /> {m.poe_watts}W
                            </>
                          ) : (
                            'Kapalı'
                          )}
                        </div>
                      </div>
                    </div>
                  </div>

                  <div className="mt-4 flex items-center justify-between pt-1">
                    <span className="rounded-full bg-slate-100 px-2.5 py-0.5 text-[11px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                      {m.match_reason}
                    </span>
                    <Link
                      to={`/devices/${m.device_id}?port=${encodeURIComponent(m.port_name)}`}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-cyan-500"
                    >
                      Porta Git & Yönet <ArrowRight className="h-3.5 w-3.5" />
                    </Link>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
