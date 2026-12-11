import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  Filter,
  Globe2,
  ListFilter,
  Lock,
  Play,
  Plus,
  Route,
  Shield,
  Terminal,
  Trash2,
} from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { StatusBadge } from './StatusBadge';

interface AclRule {
  acl_name: string;
  acl_type: string;
  seq: number;
  action: string;
  protocol: string;
  source: string;
  destination: string;
  port: string;
  hits: number;
}

interface PrefixListItem {
  name: string;
  seq: number;
  action: string;
  prefix: string;
  ge: number | null;
  le: number | null;
}

interface RouteMapItem {
  name: string;
  seq: number;
  action: string;
  match_prefix_list: string;
  match_acl: string;
  set_local_pref: number | null;
  set_metric: number | null;
  set_as_path_prepend: string;
}

interface BgpNeighbor {
  neighbor_ip: string;
  remote_as: number;
  description: string;
  state: string;
  prefixes_received: number;
  uptime: string;
  route_map_in: string;
  route_map_out: string;
}

interface PolicyOverview {
  device_id: number;
  hostname: string;
  model: string;
  device_type: string;
  acls: AclRule[];
  prefix_lists: PrefixListItem[];
  route_maps: RouteMapItem[];
  bgp: {
    supported: boolean;
    active: boolean;
    reason: string;
    license_tier: string;
    local_as: number | null;
    router_id: string;
    neighbors: BgpNeighbor[];
    networks: string[];
  };
}

interface PolicyBgpTabProps {
  deviceId: number;
}

export const PolicyBgpTab: React.FC<PolicyBgpTabProps> = ({ deviceId }) => {
  const { hasPermission } = useAuth();
  const canManage = hasPermission('manage_routing');

  const [subTab, setSubTab] = useState<'acl' | 'prefix' | 'routemap' | 'bgp'>('bgp');
  const [data, setData] = useState<PolicyOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dryRun, setDryRun] = useState<{
    allowed: boolean;
    blocked_reason?: string | null;
    warning?: string | null;
    commands: string[];
    summary: string;
  } | null>(null);

  // ACL form
  const [aclName, setAclName] = useState('CORP_MGMT_IN');
  const [aclType, setAclType] = useState<'extended' | 'standard'>('extended');
  const [aclSeq, setAclSeq] = useState('40');
  const [aclAction, setAclAction] = useState<'permit' | 'deny'>('permit');
  const [aclProto, setAclProto] = useState<'ip' | 'tcp' | 'udp' | 'icmp'>('tcp');
  const [aclSrc, setAclSrc] = useState('10.10.0.0 0.0.255.255');
  const [aclDst, setAclDst] = useState('any');
  const [aclPort, setAclPort] = useState('eq 443');

  // Prefix-List form
  const [plName, setPlName] = useState('PL_CORP_OUT');
  const [plSeq, setPlSeq] = useState('30');
  const [plAction, setPlAction] = useState<'permit' | 'deny'>('permit');
  const [plPrefix, setPlPrefix] = useState('10.50.0.0/16');
  const [plGe, setPlGe] = useState('20');
  const [plLe, setPlLe] = useState('24');

  // Route-Map form
  const [rmName, setRmName] = useState('RM_BRANCH_IN');
  const [rmSeq, setRmSeq] = useState('10');
  const [rmAction, setRmAction] = useState<'permit' | 'deny'>('permit');
  const [rmMatchPl, setRmMatchPl] = useState('');
  const [rmMatchAcl, setRmMatchAcl] = useState('');
  const [rmLocalPref, setRmLocalPref] = useState('200');
  const [rmMetric, setRmMetric] = useState('');
  const [rmPrepend, setRmPrepend] = useState('');

  // BGP forms
  const [bgpLocalAs, setBgpLocalAs] = useState('65100');
  const [bgpNeighborIp, setBgpNeighborIp] = useState('10.20.1.50');
  const [bgpRemoteAs, setBgpRemoteAs] = useState('65200');
  const [bgpDesc, setBgpDesc] = useState('BRANCH-DC-PEER');
  const [bgpRmIn, setBgpRmIn] = useState('');
  const [bgpRmOut, setBgpRmOut] = useState('');
  const [bgpNetCidr, setBgpNetCidr] = useState('10.60.0.0/16');

  const inputCls =
    'w-full rounded-xl border border-slate-300 bg-slate-50 px-3 py-2 text-xs text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white';

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<PolicyOverview>(`/api/devices/${deviceId}/policy`);
      setData(res);
      if (res.bgp.local_as) {
        setBgpLocalAs(String(res.bgp.local_as));
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Politika ve BGP verileri yüklenemedi.');
    } finally {
      setLoading(false);
    }
  }, [deviceId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const callDryRun = async (path: string, body: Record<string, unknown>) => {
    setBusy(true);
    setError(null);
    setDryRun(null);
    try {
      const res = await apiRequest<{
        allowed: boolean;
        blocked_reason?: string | null;
        warning?: string | null;
        commands: string[];
        summary: string;
      }>(`/api/devices/${deviceId}/policy/${path}`, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      setDryRun(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Dry-Run önizlemesi alınamadı.');
    } finally {
      setBusy(false);
    }
  };

  const callApply = async (path: string, body: Record<string, unknown>) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ message: string }>(`/api/devices/${deviceId}/policy/${path}`, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      setNotice(res.message);
      setDryRun(null);
      await loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'İşlem uygulanamadı.');
    } finally {
      setBusy(false);
    }
  };

  if (loading && !data) {
    return <div className="py-12 text-center text-xs text-slate-500">ACL, Prefix-List, Route-Map ve BGP yetenekleri taranıyor...</div>;
  }

  if (!data) {
    return <div className="rounded-xl border border-rose-300 bg-rose-50 p-4 text-xs text-rose-700">{error || 'Veri alınamadı.'}</div>;
  }

  const uniquePrefixNames = Array.from(new Set(data.prefix_lists.map((p) => p.name)));
  const uniqueAclNames = Array.from(new Set(data.acls.map((a) => a.acl_name)));
  const uniqueRouteMapNames = Array.from(new Set(data.route_maps.map((r) => r.name)));

  const permitDenyCls = (action: string) =>
    action === 'permit'
      ? 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/30'
      : 'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-500/30';

  return (
    <div className="space-y-5">
      {/* Sub-tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex flex-wrap rounded-xl border border-slate-200 bg-slate-100 p-1 text-xs dark:border-slate-800 dark:bg-slate-900">
          {(
            [
              ['bgp', `BGP (${data.bgp.supported ? (data.bgp.active ? `AS ${data.bgp.local_as}` : 'Hazır') : 'Desteksiz'})`, Globe2],
              ['acl', `ACL (${data.acls.length})`, Shield],
              ['prefix', `Prefix-List (${data.prefix_lists.length})`, ListFilter],
              ['routemap', `Route-Map (${data.route_maps.length})`, Route],
            ] as const
          ).map(([key, label, Icon]) => (
            <button
              key={key}
              onClick={() => {
                setSubTab(key);
                setDryRun(null);
                setError(null);
              }}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 font-semibold transition ${
                subTab === key
                  ? 'bg-white text-cyan-700 shadow-sm dark:bg-cyan-500/20 dark:text-cyan-300 dark:shadow-none'
                  : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
              }`}
            >
              <Icon className="h-3.5 w-3.5" /> {label}
            </button>
          ))}
        </div>

        <span className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
          Lisans / Platform: <strong className="text-slate-900 dark:text-slate-200">{data.bgp.license_tier}</strong>
        </span>
      </div>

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

      {/* Shared Dry-Run CLI Preview */}
      {dryRun && (
        <div className="space-y-2 rounded-2xl border border-cyan-300 bg-cyan-50/50 p-4 dark:border-cyan-500/30 dark:bg-slate-900">
          <div className="flex items-center justify-between text-xs">
            <span className="flex items-center gap-1.5 font-bold text-cyan-800 dark:text-cyan-300">
              <Terminal className="h-4 w-4" /> Dry-Run CLI Önizlemesi
            </span>
            <span className="text-slate-600 dark:text-slate-400">{dryRun.summary}</span>
          </div>
          {!dryRun.allowed ? (
            <div className="text-xs font-semibold text-rose-600 dark:text-rose-400">{dryRun.blocked_reason}</div>
          ) : (
            <>
              {dryRun.warning && (
                <div className="flex items-center gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-300">
                  <AlertTriangle className="h-4 w-4 shrink-0" /> {dryRun.warning}
                </div>
              )}
              <pre className="rounded-xl bg-slate-950 p-3 font-mono text-xs text-emerald-300">
                {dryRun.commands.join('\n')}
              </pre>
            </>
          )}
        </div>
      )}

      {/* ==================== 1. BGP SUB-TAB ==================== */}
      {subTab === 'bgp' && (
        <div className="space-y-5">
          {/* BGP Capability Detection Banner */}
          {!data.bgp.supported ? (
            <div className="flex items-start gap-3.5 rounded-2xl border border-amber-300 bg-amber-50 p-5 text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-200">
              <Lock className="mt-0.5 h-6 w-6 shrink-0 text-amber-600 dark:text-amber-400" />
              <div className="space-y-1">
                <div className="text-sm font-bold">Bu Cihaz BGP Protokolünü Desteklemiyor</div>
                <p className="text-xs opacity-90">{data.bgp.reason}</p>
                <p className="pt-1 text-[11px] opacity-80">
                  Algılanan Platform / Lisans: <strong>{data.model}</strong> — <strong>{data.bgp.license_tier}</strong>.
                  Hatalı komut gönderimini önlemek için BGP yapılandırması bu cihazda otomatik olarak kilitlenmiştir.
                  *(BGP testi için Catalyst 9300 `SW-IST-KAT2-02` veya Nexus `SW-ANK-DC-CORE01` cihazlarını açabilirsiniz.)*
                </p>
              </div>
            </div>
          ) : (
            <>
              <div
                className={`flex flex-wrap items-center justify-between gap-3 rounded-2xl border px-5 py-4 text-xs ${
                  data.bgp.active
                    ? 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-200'
                    : 'border-cyan-300 bg-cyan-50 text-cyan-900 dark:border-cyan-500/30 dark:bg-cyan-500/10 dark:text-cyan-200'
                }`}
              >
                <div className="flex items-center gap-2.5">
                  <CheckCircle2 className="h-5 w-5 shrink-0" />
                  <div>
                    <div className="font-bold">
                      {data.bgp.active
                        ? `BGP Aktif — Local AS ${data.bgp.local_as} • Router-ID: ${data.bgp.router_id}`
                        : 'BGP Destekleniyor (Henüz Yapılandırılmamış)'}
                    </div>
                    <div className="mt-0.5 opacity-90">{data.bgp.reason}</div>
                  </div>
                </div>
                <span className="rounded-lg bg-white/70 px-2.5 py-1 font-mono font-semibold dark:bg-slate-950/60">
                  {data.bgp.neighbors.length} Komşu • {data.bgp.networks.length} Anons Ağı
                </span>
              </div>

              {/* BGP Add Neighbor + Advertise Network Forms */}
              {canManage && (
                <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      callApply('bgp/neighbor', {
                        local_as: Number(bgpLocalAs),
                        neighbor_ip: bgpNeighborIp,
                        remote_as: Number(bgpRemoteAs),
                        description: bgpDesc,
                        route_map_in: bgpRmIn,
                        route_map_out: bgpRmOut,
                      });
                    }}
                    className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70 lg:col-span-2"
                  >
                    <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
                      <Plus className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> BGP Komşusu (Neighbor) Ekle / Güncelle
                    </h3>
                    <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                      <div>
                        <label className="mb-1 block text-[11px] text-slate-500">Local AS *</label>
                        <input required type="number" value={bgpLocalAs} onChange={(e) => setBgpLocalAs(e.target.value)} className={`${inputCls} font-mono`} />
                      </div>
                      <div>
                        <label className="mb-1 block text-[11px] text-slate-500">Komşu IPv4 *</label>
                        <input required value={bgpNeighborIp} onChange={(e) => setBgpNeighborIp(e.target.value)} className={`${inputCls} font-mono`} />
                      </div>
                      <div>
                        <label className="mb-1 block text-[11px] text-slate-500">Remote AS *</label>
                        <input required type="number" value={bgpRemoteAs} onChange={(e) => setBgpRemoteAs(e.target.value)} className={`${inputCls} font-mono`} />
                      </div>
                      <div>
                        <label className="mb-1 block text-[11px] text-slate-500">Açıklama</label>
                        <input value={bgpDesc} onChange={(e) => setBgpDesc(e.target.value)} className={inputCls} />
                      </div>
                      <div>
                        <label className="mb-1 block text-[11px] text-slate-500">Route-Map IN</label>
                        <select value={bgpRmIn} onChange={(e) => setBgpRmIn(e.target.value)} className={inputCls}>
                          <option value="">Yok</option>
                          {uniqueRouteMapNames.map((rn) => (
                            <option key={rn} value={rn}>{rn}</option>
                          ))}
                        </select>
                      </div>
                      <div>
                        <label className="mb-1 block text-[11px] text-slate-500">Route-Map OUT</label>
                        <select value={bgpRmOut} onChange={(e) => setBgpRmOut(e.target.value)} className={inputCls}>
                          <option value="">Yok</option>
                          {uniqueRouteMapNames.map((rn) => (
                            <option key={rn} value={rn}>{rn}</option>
                          ))}
                        </select>
                      </div>
                    </div>
                    <div className="flex justify-end gap-2 pt-1">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          callDryRun('bgp/neighbor/dry-run', {
                            local_as: Number(bgpLocalAs),
                            neighbor_ip: bgpNeighborIp,
                            remote_as: Number(bgpRemoteAs),
                            description: bgpDesc,
                            route_map_in: bgpRmIn,
                            route_map_out: bgpRmOut,
                          })
                        }
                        className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-300 bg-cyan-50 px-3 py-1.5 text-xs font-semibold text-cyan-700 hover:bg-cyan-100 dark:border-cyan-500/40 dark:bg-cyan-500/10 dark:text-cyan-300"
                      >
                        <Eye className="h-3.5 w-3.5" /> CLI Önizle
                      </button>
                      <button
                        type="submit"
                        disabled={busy}
                        className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                      >
                        <Play className="h-3.5 w-3.5" /> Komşu Uygula
                      </button>
                    </div>
                  </form>

                  {/* BGP Advertise Network */}
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      callApply('bgp/network', { local_as: Number(bgpLocalAs), network_cidr: bgpNetCidr });
                    }}
                    className="flex flex-col justify-between space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
                  >
                    <div className="space-y-3">
                      <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
                        <Globe2 className="h-4 w-4 text-indigo-600 dark:text-indigo-400" /> BGP Ağ Anonsu (network)
                      </h3>
                      <div>
                        <label className="mb-1 block text-[11px] text-slate-500">Network CIDR (örn. 10.60.0.0/16)</label>
                        <input required value={bgpNetCidr} onChange={(e) => setBgpNetCidr(e.target.value)} className={`${inputCls} font-mono`} />
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {data.bgp.networks.map((net) => (
                          <span
                            key={net}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[11px] text-slate-800 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
                          >
                            {net}
                            <button
                              type="button"
                              onClick={() =>
                                callApply('bgp/network/delete', {
                                  local_as: data.bgp.local_as || Number(bgpLocalAs),
                                  network_cidr: net,
                                })
                              }
                              className="text-slate-400 hover:text-rose-500"
                            >
                              ×
                            </button>
                          </span>
                        ))}
                      </div>
                    </div>
                    <div className="flex justify-end gap-2">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          callDryRun('bgp/network/dry-run', { local_as: Number(bgpLocalAs), network_cidr: bgpNetCidr })
                        }
                        className="inline-flex items-center gap-1 rounded-xl border border-indigo-300 bg-indigo-50 px-3 py-1.5 text-xs font-semibold text-indigo-700 dark:border-indigo-500/40 dark:bg-indigo-500/10 dark:text-indigo-300"
                      >
                        <Eye className="h-3.5 w-3.5" /> Önizle
                      </button>
                      <button
                        type="submit"
                        disabled={busy}
                        className="rounded-xl bg-indigo-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500"
                      >
                        Anons Et
                      </button>
                    </div>
                  </form>
                </div>
              )}

              {/* BGP Neighbors Table */}
              <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
                <div className="border-b border-slate-200 px-5 py-3.5 text-sm font-bold text-slate-900 dark:border-slate-800 dark:text-white">
                  BGP Komşuluk Tablosu (`show ip bgp summary`)
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/70 dark:text-slate-400">
                      <tr>
                        <th className="px-4 py-3">Komşu IP</th>
                        <th className="px-4 py-3">Remote AS</th>
                        <th className="px-4 py-3">Açıklama</th>
                        <th className="px-4 py-3">Durum</th>
                        <th className="px-4 py-3">Alınan Prefix</th>
                        <th className="px-4 py-3">Route-Map (IN / OUT)</th>
                        <th className="px-4 py-3">Uptime</th>
                        {canManage && <th className="px-4 py-3 text-right">Sil</th>}
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                      {data.bgp.neighbors.length === 0 ? (
                        <tr>
                          <td colSpan={8} className="py-10 text-center text-slate-500">
                            Henüz tanımlı BGP komşusu yok.
                          </td>
                        </tr>
                      ) : (
                        data.bgp.neighbors.map((nb) => (
                          <tr key={nb.neighbor_ip} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                            <td className="px-4 py-3 font-mono font-bold text-slate-900 dark:text-white">{nb.neighbor_ip}</td>
                            <td className="px-4 py-3 font-mono text-cyan-700 dark:text-cyan-300">AS {nb.remote_as}</td>
                            <td className="px-4 py-3 text-slate-600 dark:text-slate-300">{nb.description || '—'}</td>
                            <td className="px-4 py-3">
                              <StatusBadge status={nb.state === 'Established' ? 'online' : 'blocked'} label={nb.state} />
                            </td>
                            <td className="px-4 py-3 font-mono font-semibold text-slate-800 dark:text-slate-200">
                              {nb.prefixes_received}
                            </td>
                            <td className="px-4 py-3 font-mono text-[11px] text-indigo-700 dark:text-indigo-300">
                              {nb.route_map_in || '—'} / {nb.route_map_out || '—'}
                            </td>
                            <td className="px-4 py-3 font-mono text-slate-500">{nb.uptime}</td>
                            {canManage && (
                              <td className="px-4 py-3 text-right">
                                <button
                                  onClick={() => {
                                    if (window.confirm(`${nb.neighbor_ip} BGP komşusunu kaldırmak istediğinize emin misiniz?`)) {
                                      callApply('bgp/neighbor/delete', {
                                        local_as: data.bgp.local_as || Number(bgpLocalAs),
                                        neighbor_ip: nb.neighbor_ip,
                                      });
                                    }
                                  }}
                                  className="rounded-lg border border-slate-300 bg-white p-1 text-slate-500 hover:border-rose-300 hover:text-rose-600 dark:border-slate-700 dark:bg-transparent dark:text-slate-400"
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </button>
                              </td>
                            )}
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {/* ==================== 2. ACL SUB-TAB ==================== */}
      {subTab === 'acl' && (
        <div className="space-y-5">
          {canManage && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                callApply('acl', {
                  acl_name: aclName,
                  acl_type: aclType,
                  seq: Number(aclSeq),
                  action: aclAction,
                  protocol: aclProto,
                  source: aclSrc,
                  destination: aclDst,
                  port: aclPort,
                });
              }}
              className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
            >
              <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
                <Filter className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> ACL Kuralı Ekle (`ip access-list`)
              </h3>
              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                <input required value={aclName} onChange={(e) => setAclName(e.target.value)} placeholder="ACL Adı" className={inputCls} />
                <select value={aclType} onChange={(e) => setAclType(e.target.value as 'extended' | 'standard')} className={inputCls}>
                  <option value="extended">Extended</option>
                  <option value="standard">Standard</option>
                </select>
                <input required type="number" min={1} value={aclSeq} onChange={(e) => setAclSeq(e.target.value)} placeholder="Seq (10)" className={`${inputCls} font-mono`} />
                <select value={aclAction} onChange={(e) => setAclAction(e.target.value as 'permit' | 'deny')} className={inputCls}>
                  <option value="permit">permit</option>
                  <option value="deny">deny</option>
                </select>
                {aclType === 'extended' && (
                  <select value={aclProto} onChange={(e) => setAclProto(e.target.value as 'ip' | 'tcp' | 'udp' | 'icmp')} className={inputCls}>
                    <option value="ip">ip</option>
                    <option value="tcp">tcp</option>
                    <option value="udp">udp</option>
                    <option value="icmp">icmp</option>
                  </select>
                )}
                <input required value={aclSrc} onChange={(e) => setAclSrc(e.target.value)} placeholder="Source (any / IP wildcard)" className={`${inputCls} font-mono`} />
                {aclType === 'extended' && (
                  <>
                    <input required value={aclDst} onChange={(e) => setAclDst(e.target.value)} placeholder="Destination (any / IP wildcard)" className={`${inputCls} font-mono`} />
                    <input value={aclPort} onChange={(e) => setAclPort(e.target.value)} placeholder="Port (eq 443, eq 22)" className={`${inputCls} font-mono`} />
                  </>
                )}
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    callDryRun('acl/dry-run', {
                      acl_name: aclName,
                      acl_type: aclType,
                      seq: Number(aclSeq),
                      action: aclAction,
                      protocol: aclProto,
                      source: aclSrc,
                      destination: aclDst,
                      port: aclPort,
                    })
                  }
                  className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-300 bg-cyan-50 px-3 py-1.5 text-xs font-semibold text-cyan-700 dark:border-cyan-500/40 dark:bg-cyan-500/10 dark:text-cyan-300"
                >
                  <Eye className="h-3.5 w-3.5" /> CLI Önizle
                </button>
                <button type="submit" disabled={busy} className="rounded-xl bg-cyan-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500">
                  Kuralı Uygula
                </button>
              </div>
            </form>
          )}

          <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/70 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-3">ACL Adı</th>
                    <th className="px-4 py-3">Seq</th>
                    <th className="px-4 py-3">İşlem</th>
                    <th className="px-4 py-3">Protokol & Kural</th>
                    <th className="px-4 py-3">Eşleşme (Hits)</th>
                    {canManage && <th className="px-4 py-3 text-right">Sil</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                  {data.acls.map((a) => (
                    <tr key={`${a.acl_name}-${a.seq}`} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                      <td className="px-4 py-2.5 font-mono font-bold text-slate-900 dark:text-white">
                        {a.acl_name} <span className="text-[10px] font-normal text-slate-400">({a.acl_type})</span>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-500">{a.seq}</td>
                      <td className="px-4 py-2.5">
                        <span className={`rounded border px-2 py-0.5 font-mono text-[11px] font-bold uppercase ${permitDenyCls(a.action)}`}>
                          {a.action}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-200">
                        {a.protocol} {a.source} {a.destination} {a.port}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-500">{a.hits}</td>
                      {canManage && (
                        <td className="px-4 py-2.5 text-right">
                          <button
                            onClick={() => callApply('acl/delete', { acl_name: a.acl_name, acl_type: a.acl_type, seq: a.seq })}
                            className="rounded-lg border border-slate-300 bg-white p-1 text-slate-500 hover:border-rose-300 hover:text-rose-600 dark:border-slate-700 dark:bg-transparent dark:text-slate-400"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ==================== 3. PREFIX-LIST SUB-TAB ==================== */}
      {subTab === 'prefix' && (
        <div className="space-y-5">
          {canManage && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                callApply('prefix-list', {
                  name: plName,
                  seq: Number(plSeq),
                  action: plAction,
                  prefix: plPrefix,
                  ge: plGe.trim() ? Number(plGe) : null,
                  le: plLe.trim() ? Number(plLe) : null,
                });
              }}
              className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
            >
              <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
                <ListFilter className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> Prefix-List Kuralı Ekle (`ip prefix-list`)
              </h3>
              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-6">
                <input required value={plName} onChange={(e) => setPlName(e.target.value)} placeholder="Prefix-List Adı" className={inputCls} />
                <input required type="number" min={1} value={plSeq} onChange={(e) => setPlSeq(e.target.value)} placeholder="Seq" className={`${inputCls} font-mono`} />
                <select value={plAction} onChange={(e) => setPlAction(e.target.value as 'permit' | 'deny')} className={inputCls}>
                  <option value="permit">permit</option>
                  <option value="deny">deny</option>
                </select>
                <input required value={plPrefix} onChange={(e) => setPlPrefix(e.target.value)} placeholder="CIDR (10.50.0.0/16)" className={`${inputCls} font-mono`} />
                <input type="number" min={1} max={32} value={plGe} onChange={(e) => setPlGe(e.target.value)} placeholder="ge (opsiyonel)" className={`${inputCls} font-mono`} />
                <input type="number" min={1} max={32} value={plLe} onChange={(e) => setPlLe(e.target.value)} placeholder="le (opsiyonel)" className={`${inputCls} font-mono`} />
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    callDryRun('prefix-list/dry-run', {
                      name: plName,
                      seq: Number(plSeq),
                      action: plAction,
                      prefix: plPrefix,
                      ge: plGe.trim() ? Number(plGe) : null,
                      le: plLe.trim() ? Number(plLe) : null,
                    })
                  }
                  className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-300 bg-cyan-50 px-3 py-1.5 text-xs font-semibold text-cyan-700 dark:border-cyan-500/40 dark:bg-cyan-500/10 dark:text-cyan-300"
                >
                  <Eye className="h-3.5 w-3.5" /> CLI Önizle
                </button>
                <button type="submit" disabled={busy} className="rounded-xl bg-cyan-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500">
                  Kuralı Uygula
                </button>
              </div>
            </form>
          )}

          <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/70 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Prefix-List Adı</th>
                    <th className="px-4 py-3">Seq</th>
                    <th className="px-4 py-3">İşlem</th>
                    <th className="px-4 py-3">Prefix (CIDR)</th>
                    <th className="px-4 py-3">Maske Sınırları (ge / le)</th>
                    {canManage && <th className="px-4 py-3 text-right">Sil</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                  {data.prefix_lists.map((p) => (
                    <tr key={`${p.name}-${p.seq}`} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                      <td className="px-4 py-2.5 font-mono font-bold text-slate-900 dark:text-white">{p.name}</td>
                      <td className="px-4 py-2.5 font-mono text-slate-500">{p.seq}</td>
                      <td className="px-4 py-2.5">
                        <span className={`rounded border px-2 py-0.5 font-mono text-[11px] font-bold uppercase ${permitDenyCls(p.action)}`}>
                          {p.action}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono font-semibold text-cyan-700 dark:text-cyan-300">{p.prefix}</td>
                      <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-300">
                        {p.ge ? `ge ${p.ge}` : ''} {p.le ? `le ${p.le}` : ''} {!p.ge && !p.le ? 'Tam eşleşme' : ''}
                      </td>
                      {canManage && (
                        <td className="px-4 py-2.5 text-right">
                          <button
                            onClick={() => callApply('prefix-list/delete', { name: p.name, seq: p.seq })}
                            className="rounded-lg border border-slate-300 bg-white p-1 text-slate-500 hover:border-rose-300 hover:text-rose-600 dark:border-slate-700 dark:bg-transparent dark:text-slate-400"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ==================== 4. ROUTE-MAP SUB-TAB ==================== */}
      {subTab === 'routemap' && (
        <div className="space-y-5">
          {canManage && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                callApply('route-map', {
                  name: rmName,
                  seq: Number(rmSeq),
                  action: rmAction,
                  match_prefix_list: rmMatchPl,
                  match_acl: rmMatchAcl,
                  set_local_pref: rmLocalPref.trim() ? Number(rmLocalPref) : null,
                  set_metric: rmMetric.trim() ? Number(rmMetric) : null,
                  set_as_path_prepend: rmPrepend,
                });
              }}
              className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
            >
              <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
                <Route className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> Route-Map Oluştur / Güncelle (`route-map`)
              </h3>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
                <input required value={rmName} onChange={(e) => setRmName(e.target.value)} placeholder="Route-Map Adı" className={inputCls} />
                <input required type="number" min={1} value={rmSeq} onChange={(e) => setRmSeq(e.target.value)} placeholder="Seq (10)" className={`${inputCls} font-mono`} />
                <select value={rmAction} onChange={(e) => setRmAction(e.target.value as 'permit' | 'deny')} className={inputCls}>
                  <option value="permit">permit</option>
                  <option value="deny">deny</option>
                </select>
                <select value={rmMatchPl} onChange={(e) => setRmMatchPl(e.target.value)} className={inputCls}>
                  <option value="">Match Prefix-List (Yok)</option>
                  {uniquePrefixNames.map((n) => (
                    <option key={n} value={n}>prefix-list: {n}</option>
                  ))}
                </select>
                <select value={rmMatchAcl} onChange={(e) => setRmMatchAcl(e.target.value)} className={inputCls}>
                  <option value="">Match ACL (Yok)</option>
                  {uniqueAclNames.map((n) => (
                    <option key={n} value={n}>ACL: {n}</option>
                  ))}
                </select>
                <input type="number" value={rmLocalPref} onChange={(e) => setRmLocalPref(e.target.value)} placeholder="set local-preference (200)" className={`${inputCls} font-mono`} />
                <input type="number" value={rmMetric} onChange={(e) => setRmMetric(e.target.value)} placeholder="set metric / MED (50)" className={`${inputCls} font-mono`} />
                <input value={rmPrepend} onChange={(e) => setRmPrepend(e.target.value)} placeholder="as-path prepend (65100 65100)" className={`${inputCls} font-mono`} />
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    callDryRun('route-map/dry-run', {
                      name: rmName,
                      seq: Number(rmSeq),
                      action: rmAction,
                      match_prefix_list: rmMatchPl,
                      match_acl: rmMatchAcl,
                      set_local_pref: rmLocalPref.trim() ? Number(rmLocalPref) : null,
                      set_metric: rmMetric.trim() ? Number(rmMetric) : null,
                      set_as_path_prepend: rmPrepend,
                    })
                  }
                  className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-300 bg-cyan-50 px-3 py-1.5 text-xs font-semibold text-cyan-700 dark:border-cyan-500/40 dark:bg-cyan-500/10 dark:text-cyan-300"
                >
                  <Eye className="h-3.5 w-3.5" /> CLI Önizle
                </button>
                <button type="submit" disabled={busy} className="rounded-xl bg-cyan-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500">
                  Route-Map Uygula
                </button>
              </div>
            </form>
          )}

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {data.route_maps.map((rm) => (
              <div
                key={`${rm.name}-${rm.seq}`}
                className="flex items-start justify-between rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
              >
                <div className="space-y-1.5 text-xs">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-bold text-slate-900 dark:text-white">{rm.name}</span>
                    <span className={`rounded border px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${permitDenyCls(rm.action)}`}>
                      {rm.action} {rm.seq}
                    </span>
                  </div>
                  <div className="space-y-0.5 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                    {rm.match_prefix_list && <div>match ip address prefix-list <strong className="text-cyan-700 dark:text-cyan-300">{rm.match_prefix_list}</strong></div>}
                    {rm.match_acl && <div>match ip address <strong className="text-cyan-700 dark:text-cyan-300">{rm.match_acl}</strong></div>}
                    {rm.set_local_pref !== null && <div>set local-preference <strong className="text-indigo-600 dark:text-indigo-300">{rm.set_local_pref}</strong></div>}
                    {rm.set_metric !== null && <div>set metric <strong className="text-indigo-600 dark:text-indigo-300">{rm.set_metric}</strong></div>}
                    {rm.set_as_path_prepend && <div>set as-path prepend <strong className="text-amber-600 dark:text-amber-300">{rm.set_as_path_prepend}</strong></div>}
                  </div>
                </div>
                {canManage && (
                  <button
                    onClick={() => callApply('route-map/delete', { name: rm.name, seq: rm.seq })}
                    className="rounded-lg border border-slate-300 bg-white p-1.5 text-slate-500 hover:border-rose-300 hover:text-rose-600 dark:border-slate-700 dark:bg-transparent dark:text-slate-400"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
