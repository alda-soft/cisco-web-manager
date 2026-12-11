import React, { useCallback, useEffect, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import {
  ArrowLeft,
  EyeOff,
  FileCode2,
  GitBranch,
  GitCompare,
  Globe2,
  RefreshCw,
  Save,
  Search,
  Shield,
  SlidersHorizontal,
  Terminal,
  Zap,
} from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import type { DeviceItem, DevicePortsResponse, PortItem } from '../types';
import { SwitchFrontPanel } from '../components/SwitchFrontPanel';
import { PortEditModal } from '../components/PortEditModal';
import { ConfigBackupDiffTab } from '../components/ConfigBackupDiffTab';
import { VlanManagerTab } from '../components/VlanManagerTab';
import { RoutingTab } from '../components/RoutingTab';
import { PolicyBgpTab } from '../components/PolicyBgpTab';
import { SafeCliTab } from '../components/SafeCliTab';
import { StatusBadge } from '../components/StatusBadge';

export const DeviceDetailPage: React.FC = () => {
  const { id } = useParams();
  const [searchParams, setSearchParams] = useSearchParams();
  const deviceId = Number(id);
  const { hasPermission } = useAuth();

  const [device, setDevice] = useState<DeviceItem | null>(null);
  const [portData, setPortData] = useState<DevicePortsResponse | null>(null);
  const [selectedPort, setSelectedPort] = useState<PortItem | null>(null);
  const [tab, setTab] = useState<'ports' | 'vlans' | 'routing' | 'policy' | 'cli' | 'backups' | 'config'>('ports');

  const [search, setSearch] = useState('');
  const [filterMode, setFilterMode] = useState<'all' | 'up' | 'down' | 'poe' | 'protected'>('all');

  const [runningConfig, setRunningConfig] = useState<{ config: string; masked: boolean } | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [savingConfig, setSavingConfig] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(
    async (forceRefresh = false) => {
      if (forceRefresh) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError(null);
      try {
        const portsUrl = `/api/devices/${deviceId}/ports${forceRefresh ? '?refresh=true' : ''}`;
        const [dev, ports] = await Promise.all([
          apiRequest<DeviceItem>(`/api/devices/${deviceId}`),
          apiRequest<DevicePortsResponse>(portsUrl),
        ]);
        setDevice(dev);
        setPortData(ports);

        // Deep-link from Smart MAC/IP Port Finder (?port=GigabitEthernet1/0/5)
        const targetPort = searchParams.get('port');
        if (targetPort) {
          const found = ports.ports.find((p) => p.name === targetPort || p.short_name === targetPort);
          if (found) {
            setSelectedPort(found);
          }
          setSearchParams({}, { replace: true });
        }
      } catch (err) {
        setError(err instanceof ApiError ? err.message : 'Cihaz verileri yüklenemedi.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [deviceId]
  );

  useEffect(() => {
    loadAll(false);
  }, [loadAll]);

  const loadConfig = async () => {
    try {
      const res = await apiRequest<{ config: string; masked: boolean }>(
        `/api/devices/${deviceId}/running-config`
      );
      setRunningConfig(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Running-config alınamadı.');
    }
  };

  useEffect(() => {
    if (tab === 'config' && !runningConfig && hasPermission('view_running_config')) {
      loadConfig();
    }
  }, [tab]);

  const handleSaveConfig = async () => {
    setSavingConfig(true);
    setNotice(null);
    try {
      const res = await apiRequest<{ message: string }>(`/api/devices/${deviceId}/save-config`, {
        method: 'POST',
      });
      setNotice(res.message);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Write memory başarısız.');
    } finally {
      setSavingConfig(false);
    }
  };

  if (loading && !portData) {
    return (
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4 animate-pulse">
          <div className="flex items-center gap-3">
            <div className="h-10 w-10 rounded-xl bg-slate-200 dark:bg-slate-800" />
            <div className="space-y-2">
              <div className="h-6 w-48 rounded-lg bg-slate-200 dark:bg-slate-800" />
              <div className="h-3.5 w-80 rounded bg-slate-200/70 dark:bg-slate-800/70" />
            </div>
          </div>
          <div className="flex items-center gap-2">
            <div className="h-9 w-24 rounded-xl bg-slate-200 dark:bg-slate-800" />
            <div className="h-9 w-32 rounded-xl bg-slate-200 dark:bg-slate-800" />
          </div>
        </div>

        {/* Switch Front Panel Skeleton */}
        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/80">
          <div className="mb-4 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <RefreshCw className="h-4 w-4 animate-spin text-cyan-600 dark:text-cyan-400" />
              <span className="text-xs font-medium text-slate-600 dark:text-slate-300">
                Switch port, PoE, VLAN ve MAC tablosu tek SSH oturumunda okunuyor...
              </span>
            </div>
            <div className="h-3 w-48 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950 p-4 animate-pulse">
            <div className="grid grid-cols-12 gap-1.5 sm:grid-cols-24">
              {Array.from({ length: 24 }).map((_, idx) => (
                <div key={idx} className="space-y-1.5">
                  <div className="h-9 rounded-md bg-slate-800/90" />
                  <div className="h-9 rounded-md bg-slate-800/70" />
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Port Table Skeleton */}
        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70 animate-pulse">
          <div className="mb-4 flex gap-3">
            <div className="h-9 flex-1 rounded-xl bg-slate-200 dark:bg-slate-800" />
            <div className="h-9 w-64 rounded-xl bg-slate-200 dark:bg-slate-800" />
          </div>
          <div className="space-y-3">
            {Array.from({ length: 6 }).map((_, idx) => (
              <div key={idx} className="grid grid-cols-6 gap-4 border-t border-slate-100 pt-3 dark:border-slate-800/70">
                <div className="h-4 rounded bg-slate-200 dark:bg-slate-800" />
                <div className="col-span-2 h-4 rounded bg-slate-200/70 dark:bg-slate-800/70" />
                <div className="h-4 rounded bg-slate-200 dark:bg-slate-800" />
                <div className="h-4 rounded bg-slate-200/70 dark:bg-slate-800/70" />
                <div className="h-4 rounded bg-slate-200 dark:bg-slate-800" />
              </div>
            ))}
          </div>
        </div>
      </div>
    );
  }

  if (!device || !portData) {
    return (
      <div className="rounded-2xl border border-rose-300 bg-rose-50 p-6 text-sm text-rose-700 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-200">
        {error || 'Cihaz bulunamadı.'}
      </div>
    );
  }

  const filteredPorts = portData.ports.filter((p) => {
    if (search) {
      const q = search.toLowerCase();
      const hay = `${p.name} ${p.short_name} ${p.description} ${p.vlan} ${p.connected_macs.join(' ')}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    if (filterMode === 'up' && p.status !== 'connected') return false;
    if (filterMode === 'down' && p.status === 'connected') return false;
    if (filterMode === 'poe' && p.poe_status !== 'on') return false;
    if (filterMode === 'protected' && !p.is_protected) return false;
    return true;
  });

  const upCount = portData.ports.filter((p) => p.status === 'connected').length;
  const poeWattsTotal = portData.ports.reduce((sum, p) => sum + p.poe_watts, 0);

  return (
    <div className="space-y-6">
      {/* Top Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Link
            to="/devices"
            className="rounded-xl border border-slate-200 bg-white p-2.5 text-slate-600 shadow-sm hover:bg-slate-50 hover:text-slate-900 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white"
          >
            <ArrowLeft className="h-4 w-4" />
          </Link>
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">{device.hostname}</h1>
              <StatusBadge status={device.status} />
            </div>
            <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              {device.ip_address} • {device.model} • IOS {device.ios_version} • {device.location} •{' '}
              <span className="font-medium text-emerald-600 dark:text-emerald-400">
                {upCount}/{portData.ports.length} Port Aktif
              </span>{' '}
              •{' '}
              <span className="font-medium text-amber-600 dark:text-amber-300">{poeWattsTotal.toFixed(1)}W PoE</span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => loadAll(true)}
            disabled={refreshing}
            title="Önbelleği atlayarak switch'ten canlı veri çek"
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin text-cyan-600 dark:text-cyan-400' : ''}`} />
            {refreshing ? 'Yenileniyor...' : 'Yenile'}
          </button>
          {hasPermission('save_config') && (
            <button
              onClick={handleSaveConfig}
              disabled={savingConfig}
              className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white shadow-lg shadow-emerald-600/20 hover:bg-emerald-500 disabled:opacity-50"
            >
              <Save className="h-3.5 w-3.5" /> {savingConfig ? 'Kaydediliyor...' : 'Write Memory'}
            </button>
          )}
        </div>
      </div>

      {notice && (
        <div className="rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-xs text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-200">
          {notice}
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-xs text-rose-700 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-200">
          {error}
        </div>
      )}

      <SwitchFrontPanel
        hostname={device.hostname}
        model={device.model}
        ports={portData.ports}
        selectedPort={selectedPort}
        onSelectPort={(port) => setSelectedPort(port)}
      />

      {/* Tabs */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 dark:border-slate-800">
        <button
          onClick={() => setTab('ports')}
          className={`border-b-2 px-4 py-2.5 text-xs font-semibold transition ${
            tab === 'ports'
              ? 'border-cyan-600 text-cyan-700 dark:border-cyan-400 dark:text-cyan-300'
              : 'border-transparent text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
          }`}
        >
          Port Listesi ({portData.ports.length})
        </button>
        <button
          onClick={() => setTab('vlans')}
          className={`border-b-2 px-4 py-2.5 text-xs font-semibold transition ${
            tab === 'vlans'
              ? 'border-cyan-600 text-cyan-700 dark:border-cyan-400 dark:text-cyan-300'
              : 'border-transparent text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
          }`}
        >
          VLAN Yönetimi ({portData.vlans.length})
        </button>
        {hasPermission('view_routing') && (
          <>
            <button
              onClick={() => setTab('routing')}
              className={`inline-flex items-center gap-1.5 border-b-2 px-4 py-2.5 text-xs font-semibold transition ${
                tab === 'routing'
                  ? 'border-cyan-600 text-cyan-700 dark:border-cyan-400 dark:text-cyan-300'
                  : 'border-transparent text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
              }`}
            >
              <GitBranch className="h-3.5 w-3.5" /> L3 Routing
            </button>
            <button
              onClick={() => setTab('policy')}
              className={`inline-flex items-center gap-1.5 border-b-2 px-4 py-2.5 text-xs font-semibold transition ${
                tab === 'policy'
                  ? 'border-cyan-600 text-cyan-700 dark:border-cyan-400 dark:text-cyan-300'
                  : 'border-transparent text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
              }`}
            >
              <Globe2 className="h-3.5 w-3.5" /> ACL / Route-Map / BGP
            </button>
          </>
        )}
        {hasPermission('use_cli_read') && (
          <button
            onClick={() => setTab('cli')}
            className={`inline-flex items-center gap-1.5 border-b-2 px-4 py-2.5 text-xs font-semibold transition ${
              tab === 'cli'
                ? 'border-cyan-600 text-cyan-700 dark:border-cyan-400 dark:text-cyan-300'
                : 'border-transparent text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            <Terminal className="h-3.5 w-3.5" /> Güvenli CLI
          </button>
        )}
        {hasPermission('view_backups') && (
          <button
            onClick={() => setTab('backups')}
            className={`inline-flex items-center gap-1.5 border-b-2 px-4 py-2.5 text-xs font-semibold transition ${
              tab === 'backups'
                ? 'border-cyan-600 text-cyan-700 dark:border-cyan-400 dark:text-cyan-300'
                : 'border-transparent text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            <GitCompare className="h-3.5 w-3.5" /> Yedekler & Diff
          </button>
        )}
        {hasPermission('view_running_config') && (
          <button
            onClick={() => setTab('config')}
            className={`inline-flex items-center gap-1.5 border-b-2 px-4 py-2.5 text-xs font-semibold transition ${
              tab === 'config'
                ? 'border-cyan-600 text-cyan-700 dark:border-cyan-400 dark:text-cyan-300'
                : 'border-transparent text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            <FileCode2 className="h-3.5 w-3.5" /> Running Config
          </button>
        )}
      </div>

      {/* Tab Content: Ports Table */}
      {tab === 'ports' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative min-w-[220px] flex-1">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400 dark:text-slate-500" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Port, açıklama, VLAN veya MAC adresi ara..."
                className="w-full rounded-xl border border-slate-300 bg-white py-2 pl-9 pr-3 text-xs text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white dark:placeholder-slate-500"
              />
            </div>
            <div className="inline-flex rounded-xl border border-slate-200 bg-white p-1 text-xs shadow-sm dark:border-slate-800 dark:bg-slate-900">
              {(
                [
                  ['all', 'Tümü'],
                  ['up', 'Aktif'],
                  ['down', 'Pasif/Boş'],
                  ['poe', 'PoE Aktif'],
                  ['protected', 'Korumalı'],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  onClick={() => setFilterMode(key)}
                  className={`rounded-lg px-3 py-1 font-medium transition ${
                    filterMode === key
                      ? 'bg-cyan-50 text-cyan-700 dark:bg-cyan-500/20 dark:text-cyan-300'
                      : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/70 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Port</th>
                    <th className="px-4 py-3">Açıklama</th>
                    <th className="px-4 py-3">Durum</th>
                    <th className="px-4 py-3">VLAN / Mod</th>
                    <th className="px-4 py-3">Hız</th>
                    <th className="px-4 py-3">PoE</th>
                    <th className="px-4 py-3">Bağlı MAC</th>
                    <th className="px-4 py-3 text-right">İşlem</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                  {filteredPorts.map((p) => (
                    <tr
                      key={p.name}
                      onClick={() => setSelectedPort(p)}
                      className="cursor-pointer transition hover:bg-slate-50 dark:hover:bg-slate-800/50"
                    >
                      <td className="px-4 py-3 font-mono font-semibold text-slate-900 dark:text-white">
                        <div className="flex items-center gap-1.5">
                          {p.short_name}
                          {p.is_protected && (
                            <span title={`Korumalı: ${p.protected_reason}`}>
                              <Shield className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" />
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-slate-700 dark:text-slate-300">
                        {p.description || <span className="text-slate-400 dark:text-slate-600">—</span>}
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge status={p.status} />
                      </td>
                      <td className="px-4 py-3 font-mono">
                        <span
                          className={`rounded px-2 py-0.5 text-[11px] font-semibold ${
                            p.mode === 'trunk'
                              ? 'bg-indigo-50 text-indigo-700 dark:bg-indigo-500/20 dark:text-indigo-300'
                              : 'bg-slate-100 text-slate-800 dark:bg-slate-800 dark:text-slate-200'
                          }`}
                        >
                          {p.mode === 'trunk' ? 'TRUNK' : `VLAN ${p.vlan}`}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-500 dark:text-slate-400">{p.speed}</td>
                      <td className="px-4 py-3">
                        {p.poe_status === 'on' ? (
                          <span className="inline-flex items-center gap-1 font-mono text-amber-600 dark:text-amber-300">
                            <Zap className="h-3 w-3 fill-amber-500 text-amber-500 dark:fill-amber-400 dark:text-amber-400" />{' '}
                            {p.poe_watts}W
                          </span>
                        ) : (
                          <span className="text-slate-400 dark:text-slate-600">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-cyan-700 dark:text-cyan-300/90">
                        {p.connected_macs.length > 0 ? (
                          p.connected_macs.join(', ')
                        ) : (
                          <span className="text-slate-400 dark:text-slate-600">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedPort(p);
                          }}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:border-cyan-400 hover:text-cyan-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:border-cyan-500/40 dark:hover:text-cyan-300"
                        >
                          <SlidersHorizontal className="h-3 w-3" /> Yönet
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Tab Content: VLAN Manager */}
      {tab === 'vlans' && (
        <VlanManagerTab
          deviceId={device.id}
          vlans={portData.vlans}
          onUpdated={() => {
            loadAll(true);
            if (runningConfig) loadConfig();
          }}
        />
      )}

      {/* Tab Content: L3 Routing */}
      {tab === 'routing' && <RoutingTab deviceId={device.id} />}

      {/* Tab Content: ACL, Prefix-List, Route-Map & BGP */}
      {tab === 'policy' && <PolicyBgpTab deviceId={device.id} />}

      {/* Tab Content: Safe CLI Console */}
      {tab === 'cli' && <SafeCliTab deviceId={device.id} hostname={device.hostname} />}

      {/* Tab Content: Config Backups & Diff */}
      {tab === 'backups' && <ConfigBackupDiffTab deviceId={device.id} hostname={device.hostname} />}

      {/* Tab Content: Running Config */}
      {tab === 'config' && (
        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-semibold text-slate-900 dark:text-white">
              Çalışan Konfigürasyon (`show running-config`)
            </div>
            {runningConfig?.masked && (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-300 bg-amber-50 px-3 py-1 text-[11px] font-medium text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300">
                <EyeOff className="h-3.5 w-3.5" /> Read-Only Modu: Parola ve gizli anahtarlar maskelendi
              </span>
            )}
          </div>
          <pre className="max-h-[540px] overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-200">
            {runningConfig ? runningConfig.config : 'Konfigürasyon okunuyor...'}
          </pre>
        </div>
      )}

      {selectedPort && (
        <PortEditModal
          deviceId={device.id}
          hostname={device.hostname}
          port={selectedPort}
          vlans={portData.vlans}
          onClose={() => setSelectedPort(null)}
          onUpdated={() => {
            loadAll(true);
            if (runningConfig) loadConfig();
          }}
        />
      )}
    </div>
  );
};
