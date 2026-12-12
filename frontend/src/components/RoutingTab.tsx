import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Eye,
  GitBranch,
  Globe,
  Play,
  Plus,
  RefreshCw,
  Search,
  Terminal,
  Trash2,
} from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import { useAuth } from '../context/AuthContext';

interface RouteItem {
  protocol: string;
  network: string;
  mask: string;
  next_hop: string;
  interface: string;
  admin_distance: number;
  metric: number;
  name: string;
}

interface OspfItem {
  process_id: number;
  router_id: string;
  network: string;
  wildcard: string;
  area: string;
}

interface RoutingOverview {
  device_id: number;
  hostname: string;
  routes: RouteItem[];
  ospf_networks: OspfItem[];
}

interface RoutingTabProps {
  deviceId: number;
}

const PROTO_BADGE: Record<string, string> = {
  'S*': 'bg-amber-100 text-amber-800 border-amber-300 dark:bg-amber-500/20 dark:text-amber-300 dark:border-amber-500/40',
  S: 'bg-cyan-50 text-cyan-700 border-cyan-200 dark:bg-cyan-500/15 dark:text-cyan-300 dark:border-cyan-500/30',
  O: 'bg-indigo-50 text-indigo-700 border-indigo-200 dark:bg-indigo-500/15 dark:text-indigo-300 dark:border-indigo-500/30',
  'O IA': 'bg-indigo-50 text-indigo-700 border-indigo-200 dark:bg-indigo-500/15 dark:text-indigo-300 dark:border-indigo-500/30',
  C: 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/30',
  L: 'bg-slate-100 text-slate-700 border-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700',
};

export const RoutingTab: React.FC<RoutingTabProps> = ({ deviceId }) => {
  const { hasPermission } = useAuth();
  const canManage = hasPermission('manage_routing');

  const [data, setData] = useState<RoutingOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [protoFilter, setProtoFilter] = useState<'all' | 'S' | 'O' | 'C'>('all');

  // Static route form
  const [dest, setDest] = useState('192.168.50.0');
  const [mask, setMask] = useState('255.255.255.0');
  const [nextHop, setNextHop] = useState('10.10.1.50');
  const [ad, setAd] = useState('1');
  const [routeName, setRouteName] = useState('SUBE_VPN');

  // OSPF form
  const [ospfPid, setOspfPid] = useState('1');
  const [ospfNet, setOspfNet] = useState('10.60.0.0');
  const [ospfWc, setOspfWc] = useState('0.0.0.255');
  const [ospfArea, setOspfArea] = useState('0');

  const [dryRun, setDryRun] = useState<{ commands: string[]; summary: string; warning?: string | null } | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const inputCls =
    'w-full rounded-xl border border-slate-300 bg-slate-50 px-3 py-2 text-xs text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white';

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<RoutingOverview>(`/api/devices/${deviceId}/routing`);
      setData(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Routing tablosu okunamadı.');
    } finally {
      setLoading(false);
    }
  }, [deviceId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const previewStatic = async () => {
    setBusy(true);
    setError(null);
    setDryRun(null);
    try {
      const res = await apiRequest<{ commands: string[]; summary: string; warning?: string | null }>(
        `/api/devices/${deviceId}/routing/static/dry-run`,
        {
          method: 'POST',
          body: JSON.stringify({
            destination: dest,
            mask,
            next_hop: nextHop,
            admin_distance: Number(ad) || 1,
            name: routeName,
          }),
        }
      );
      setDryRun(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Önizleme alınamadı.');
    } finally {
      setBusy(false);
    }
  };

  const applyStatic = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ message: string }>(`/api/devices/${deviceId}/routing/static`, {
        method: 'POST',
        body: JSON.stringify({
          destination: dest,
          mask,
          next_hop: nextHop,
          admin_distance: Number(ad) || 1,
          name: routeName,
        }),
      });
      setNotice(res.message);
      setDryRun(null);
      loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Static route eklenemedi.');
    } finally {
      setBusy(false);
    }
  };

  const DEFAULT_ROUTE_MSG =
    'Varsayılan rota (0.0.0.0/0) web arayüzünden değiştirilemez; cihaz konsolundan değiştirilmelidir.';
  const isDefaultRouteInput = dest.trim() === '0.0.0.0' && mask.trim() === '0.0.0.0';

  const deleteStatic = async (r: RouteItem) => {
    const destIp = r.network.split('/')[0];
    if (r.network === '0.0.0.0/0') {
      setError(DEFAULT_ROUTE_MSG);
      return;
    }
    const warn = `${r.network} -> ${r.next_hop} static rotasını silmek istediğinize emin misiniz?`;
    if (!window.confirm(warn)) return;
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ message: string }>(`/api/devices/${deviceId}/routing/static/delete`, {
        method: 'POST',
        body: JSON.stringify({ destination: destIp, mask: r.mask, next_hop: r.next_hop }),
      });
      setNotice(res.message);
      loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Rota silinemedi.');
    }
  };

  const previewOspf = async () => {
    setBusy(true);
    setError(null);
    setDryRun(null);
    try {
      const res = await apiRequest<{ commands: string[]; summary: string; warning?: string | null }>(
        `/api/devices/${deviceId}/routing/ospf/dry-run`,
        {
          method: 'POST',
          body: JSON.stringify({
            process_id: Number(ospfPid) || 1,
            network: ospfNet,
            wildcard: ospfWc,
            area: ospfArea,
          }),
        }
      );
      setDryRun(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'OSPF önizleme alınamadı.');
    } finally {
      setBusy(false);
    }
  };

  const applyOspf = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ message: string }>(`/api/devices/${deviceId}/routing/ospf`, {
        method: 'POST',
        body: JSON.stringify({
          process_id: Number(ospfPid) || 1,
          network: ospfNet,
          wildcard: ospfWc,
          area: ospfArea,
        }),
      });
      setNotice(res.message);
      setDryRun(null);
      loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'OSPF ağı eklenemedi.');
    } finally {
      setBusy(false);
    }
  };

  const deleteOspf = async (o: OspfItem) => {
    if (!window.confirm(`OSPF ${o.process_id} üzerinden ${o.network} ${o.wildcard} area ${o.area} kaldırılsın mı?`)) return;
    try {
      const res = await apiRequest<{ message: string }>(`/api/devices/${deviceId}/routing/ospf/delete`, {
        method: 'POST',
        body: JSON.stringify({
          process_id: o.process_id,
          network: o.network,
          wildcard: o.wildcard,
          area: o.area,
        }),
      });
      setNotice(res.message);
      loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'OSPF ağı kaldırılamadı.');
    }
  };

  const filteredRoutes = (data?.routes || []).filter((r) => {
    if (protoFilter !== 'all' && !r.protocol.startsWith(protoFilter)) return false;
    if (search) {
      const q = search.toLowerCase();
      const hay = `${r.protocol} ${r.network} ${r.next_hop} ${r.interface} ${r.name}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  return (
    <div className="space-y-5">
      {notice && (
        <div className="rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-xs text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-200">
          {notice}
        </div>
      )}
      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-xs text-rose-700 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-200">
          <AlertTriangle className="h-4 w-4 shrink-0" /> {error}
        </div>
      )}

      {/* Dry-Run Preview Box */}
      {dryRun && (
        <div className="space-y-2 rounded-2xl border border-cyan-300 bg-cyan-50/50 p-4 dark:border-cyan-500/30 dark:bg-slate-900">
          <div className="flex items-center justify-between text-xs">
            <span className="flex items-center gap-1.5 font-bold text-cyan-800 dark:text-cyan-300">
              <Terminal className="h-4 w-4" /> Dry-Run CLI Önizlemesi
            </span>
            <span className="text-slate-600 dark:text-slate-400">{dryRun.summary}</span>
          </div>
          {dryRun.warning && (
            <div className="flex items-center gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-xs font-semibold text-amber-800 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-300">
              <AlertTriangle className="h-4 w-4 shrink-0" /> {dryRun.warning}
            </div>
          )}
          <pre className="rounded-xl bg-slate-950 p-3 font-mono text-xs text-emerald-300">
            {dryRun.commands.join('\n')}
          </pre>
        </div>
      )}

      {/* Forms Grid (L3 / Admin Only) */}
      {canManage && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          {/* Add Static Route */}
          <form
            onSubmit={applyStatic}
            className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
          >
            <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <Plus className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> Static Route Ekle (ip route)
            </h3>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-[11px] text-slate-500 dark:text-slate-400">Hedef Ağ (IPv4)</label>
                <input required value={dest} onChange={(e) => setDest(e.target.value)} className={`${inputCls} font-mono`} />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-500 dark:text-slate-400">Subnet Mask</label>
                <input required value={mask} onChange={(e) => setMask(e.target.value)} className={`${inputCls} font-mono`} />
                {isDefaultRouteInput && (
                  <p className="mt-1 text-[11px] text-amber-600 dark:text-amber-400">{DEFAULT_ROUTE_MSG}</p>
                )}
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-500 dark:text-slate-400">Next-Hop IPv4</label>
                <input required value={nextHop} onChange={(e) => setNextHop(e.target.value)} className={`${inputCls} font-mono`} />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500 dark:text-slate-400">AD</label>
                  <input type="number" min={1} max={255} value={ad} onChange={(e) => setAd(e.target.value)} className={`${inputCls} font-mono`} />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500 dark:text-slate-400">Rota Adı</label>
                  <input value={routeName} onChange={(e) => setRouteName(e.target.value)} className={inputCls} />
                </div>
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                disabled={busy}
                onClick={previewStatic}
                className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-300 bg-cyan-50 px-3 py-1.5 text-xs font-semibold text-cyan-700 hover:bg-cyan-100 dark:border-cyan-500/40 dark:bg-cyan-500/10 dark:text-cyan-300"
              >
                <Eye className="h-3.5 w-3.5" /> CLI Önizle
              </button>
              <button
                type="submit"
                disabled={busy}
                className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" /> Rota Ekle
              </button>
            </div>
          </form>

          {/* Add OSPF Network */}
          <form
            onSubmit={applyOspf}
            className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
          >
            <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <Globe className="h-4 w-4 text-indigo-600 dark:text-indigo-400" /> OSPF Ağı Ekle (router ospf)
            </h3>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-[11px] text-slate-500 dark:text-slate-400">OSPF Process ID</label>
                <input required type="number" min={1} max={65535} value={ospfPid} onChange={(e) => setOspfPid(e.target.value)} className={`${inputCls} font-mono`} />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-500 dark:text-slate-400">Area</label>
                <input required value={ospfArea} onChange={(e) => setOspfArea(e.target.value)} className={`${inputCls} font-mono`} />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-500 dark:text-slate-400">Network IPv4</label>
                <input required value={ospfNet} onChange={(e) => setOspfNet(e.target.value)} className={`${inputCls} font-mono`} />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-500 dark:text-slate-400">Wildcard Mask</label>
                <input required value={ospfWc} onChange={(e) => setOspfWc(e.target.value)} className={`${inputCls} font-mono`} />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                disabled={busy}
                onClick={previewOspf}
                className="inline-flex items-center gap-1.5 rounded-xl border border-indigo-300 bg-indigo-50 px-3 py-1.5 text-xs font-semibold text-indigo-700 hover:bg-indigo-100 dark:border-indigo-500/40 dark:bg-indigo-500/10 dark:text-indigo-300"
              >
                <Eye className="h-3.5 w-3.5" /> CLI Önizle
              </button>
              <button
                type="submit"
                disabled={busy}
                className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" /> OSPF Ekle
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Routing Table */}
      <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
            <GitBranch className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> Routing Tablosu (`show ip route` — {filteredRoutes.length})
          </h3>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Subnet / Next-Hop ara..."
                className="rounded-lg border border-slate-300 bg-slate-50 py-1 pl-8 pr-3 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              />
            </div>
            <div className="inline-flex rounded-lg border border-slate-200 bg-slate-100 p-0.5 text-xs dark:border-slate-800 dark:bg-slate-950">
              {(
                [
                  ['all', 'Tümü'],
                  ['S', 'Static'],
                  ['O', 'OSPF'],
                  ['C', 'Connected'],
                ] as const
              ).map(([k, lbl]) => (
                <button
                  key={k}
                  onClick={() => setProtoFilter(k)}
                  className={`rounded-md px-2.5 py-1 font-medium ${
                    protoFilter === k
                      ? 'bg-white text-cyan-700 shadow-sm dark:bg-cyan-500/20 dark:text-cyan-300'
                      : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  {lbl}
                </button>
              ))}
            </div>
            <button
              onClick={loadData}
              className="rounded-lg border border-slate-300 bg-white p-1.5 text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/70 dark:text-slate-400">
              <tr>
                <th className="px-4 py-3">Protokol</th>
                <th className="px-4 py-3">Hedef Ağ</th>
                <th className="px-4 py-3">Next-Hop</th>
                <th className="px-4 py-3">Arayüz</th>
                <th className="px-4 py-3">AD / Metric</th>
                <th className="px-4 py-3">Etiket</th>
                {canManage && <th className="px-4 py-3 text-right">İşlem</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
              {filteredRoutes.map((r, idx) => (
                <tr key={`${r.network}-${r.next_hop}-${idx}`} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                  <td className="px-4 py-2.5">
                    <span
                      className={`inline-block rounded border px-2 py-0.5 font-mono text-[11px] font-bold ${
                        PROTO_BADGE[r.protocol] || PROTO_BADGE.L
                      }`}
                    >
                      {r.protocol}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 font-mono font-semibold text-slate-900 dark:text-white">{r.network}</td>
                  <td className="px-4 py-2.5 font-mono text-cyan-700 dark:text-cyan-300">{r.next_hop}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-300">{r.interface}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-500 dark:text-slate-400">
                    [{r.admin_distance}/{r.metric}]
                  </td>
                  <td className="px-4 py-2.5 text-slate-600 dark:text-slate-400">{r.name || '—'}</td>
                  {canManage && (
                    <td className="px-4 py-2.5 text-right">
                      {r.protocol.startsWith('S') && (
                        <button
                          onClick={() => deleteStatic(r)}
                          disabled={r.network === '0.0.0.0/0'}
                          title={r.network === '0.0.0.0/0' ? DEFAULT_ROUTE_MSG : 'Static Route Sil'}
                          className="rounded-lg border disabled:cursor-not-allowed disabled:opacity-40 border-slate-300 bg-white p-1 text-slate-500 hover:border-rose-300 hover:text-rose-600 dark:border-slate-700 dark:bg-transparent dark:text-slate-400 dark:hover:border-rose-500/40 dark:hover:text-rose-400"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* OSPF Advertised Networks */}
      <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
        <h3 className="mb-3 flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
          <Globe className="h-4 w-4 text-indigo-600 dark:text-indigo-400" /> OSPF Duyurulan Ağlar ({data?.ospf_networks.length || 0})
        </h3>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {data?.ospf_networks.map((o, idx) => (
            <div
              key={`${o.process_id}-${o.network}-${o.area}-${idx}`}
              className="flex items-center justify-between rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60"
            >
              <div>
                <div className="font-mono text-xs font-bold text-slate-900 dark:text-white">
                  {o.network} <span className="text-slate-400">{o.wildcard}</span>
                </div>
                <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                  Process {o.process_id} • Area <strong className="text-indigo-600 dark:text-indigo-300">{o.area}</strong> • Router-ID: {o.router_id}
                </div>
              </div>
              {canManage && (
                <button
                  onClick={() => deleteOspf(o)}
                  title="OSPF Ağını Kaldır"
                  className="rounded-lg border border-slate-300 bg-white p-1.5 text-slate-500 hover:border-rose-300 hover:text-rose-600 dark:border-slate-700 dark:bg-transparent dark:text-slate-400"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
