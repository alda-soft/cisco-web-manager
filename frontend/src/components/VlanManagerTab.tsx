import React, { useState } from 'react';
import { AlertTriangle, Eye, Layers, Play, Plus, Terminal, Trash2 } from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import { hasNonAsciiChars, TURKISH_CHAR_WARNING } from '../lib/asciiCheck';
import { useAuth } from '../context/AuthContext';
import type { VlanItem } from '../types';
import { StatusBadge } from './StatusBadge';

interface VlanManagerTabProps {
  deviceId: number;
  vlans: VlanItem[];
  onUpdated: () => void;
}

const RESERVED = new Set([1, 1002, 1003, 1004, 1005]);

export const VlanManagerTab: React.FC<VlanManagerTabProps> = ({ deviceId, vlans, onUpdated }) => {
  const { hasPermission } = useAuth();
  const canManage = hasPermission('manage_vlans');

  const [vlanId, setVlanId] = useState('');
  const [name, setName] = useState('');
  const [dryRunCmds, setDryRunCmds] = useState<string[] | null>(null);
  const [dryRunSummary, setDryRunSummary] = useState<string>('');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const hasNonAsciiName = hasNonAsciiChars(name);

  const handleDryRun = async () => {
    if (!vlanId || !name.trim()) return;
    setBusy(true);
    setError(null);
    setDryRunCmds(null);
    try {
      const res = await apiRequest<{ allowed: boolean; blocked_reason?: string; commands: string[]; summary: string }>(
        `/api/devices/${deviceId}/vlans/dry-run`,
        {
          method: 'POST',
          body: JSON.stringify({ vlan_id: Number(vlanId), name: name.trim() }),
        }
      );
      if (!res.allowed) {
        setError(res.blocked_reason || 'İşlem engellendi.');
      } else {
        setDryRunCmds(res.commands);
        setDryRunSummary(res.summary);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Önizleme alınamadı.');
    } finally {
      setBusy(false);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ message: string }>(`/api/devices/${deviceId}/vlans`, {
        method: 'POST',
        body: JSON.stringify({ vlan_id: Number(vlanId), name: name.trim() }),
      });
      setNotice(res.message);
      setVlanId('');
      setName('');
      setDryRunCmds(null);
      onUpdated();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'VLAN oluşturulamadı.');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (v: VlanItem) => {
    if (!window.confirm(`VLAN ${v.vlan_id} (${v.name}) cihazdan silinsin mi?`)) return;
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ message: string }>(`/api/devices/${deviceId}/vlans/${v.vlan_id}`, {
        method: 'DELETE',
      });
      setNotice(res.message);
      onUpdated();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'VLAN silinemedi.');
    }
  };

  return (
    <div className="space-y-5">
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

      {canManage && (
        <form
          onSubmit={handleCreate}
          className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
        >
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
            <Plus className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> Yeni VLAN Oluştur / Yeniden Adlandır (L3 / Admin)
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <input
              required
              type="number"
              min={2}
              max={4094}
              value={vlanId}
              onChange={(e) => {
                setVlanId(e.target.value);
                setDryRunCmds(null);
              }}
              placeholder="VLAN ID (2–4094)"
              className="w-40 rounded-xl border border-slate-300 bg-slate-50 px-3 py-2 text-xs text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
            />
            <input
              required
              value={name}
              onChange={(e) => {
                setName(e.target.value);
                setDryRunCmds(null);
              }}
              placeholder="VLAN Adı (örn. CCTV_CAMERAS)"
              className="min-w-[220px] flex-1 rounded-xl border border-slate-300 bg-slate-50 px-3 py-2 text-xs text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
            />
            <button
              type="button"
              disabled={busy || !vlanId || !name.trim() || hasNonAsciiName}
              onClick={handleDryRun}
              className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-300 bg-cyan-50 px-3.5 py-2 text-xs font-semibold text-cyan-700 hover:bg-cyan-100 disabled:opacity-50 dark:border-cyan-500/40 dark:bg-cyan-500/10 dark:text-cyan-300 dark:hover:bg-cyan-500/20"
            >
              <Eye className="h-3.5 w-3.5" /> CLI Önizle
            </button>
            <button
              type="submit"
              disabled={busy || !vlanId || !name.trim() || hasNonAsciiName}
              className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 px-4 py-2 text-xs font-semibold text-white shadow-lg shadow-cyan-600/20 hover:bg-cyan-500 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" /> {busy ? 'Uygulanıyor...' : 'VLAN Uygula'}
            </button>
          </div>

          {hasNonAsciiName && (
            <p className="flex items-center gap-1.5 rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-700 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-300">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
              {TURKISH_CHAR_WARNING}
            </p>
          )}

          {dryRunCmds && (
            <div className="rounded-xl border border-cyan-300 bg-cyan-50/50 p-3 dark:border-cyan-500/30 dark:bg-slate-950">
              <div className="mb-1.5 flex items-center justify-between text-xs">
                <span className="flex items-center gap-1.5 font-bold text-cyan-800 dark:text-cyan-300">
                  <Terminal className="h-3.5 w-3.5" /> Dry-Run CLI Önizlemesi
                </span>
                <span className="text-slate-600 dark:text-slate-400">{dryRunSummary}</span>
              </div>
              <pre className="rounded-lg bg-slate-950 p-2.5 font-mono text-xs text-emerald-300">
                {dryRunCmds.join('\n')}
              </pre>
            </div>
          )}
        </form>
      )}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {vlans.map((v) => {
          const isReserved = RESERVED.has(v.vlan_id);
          return (
            <div
              key={v.vlan_id}
              className="flex flex-col justify-between rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
            >
              <div>
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-1.5 font-mono text-lg font-bold text-cyan-700 dark:text-cyan-300">
                    <Layers className="h-4 w-4" /> VLAN {v.vlan_id}
                  </span>
                  <StatusBadge status="online" label={v.status} />
                </div>
                <div className="mt-1 text-sm font-semibold text-slate-900 dark:text-white">{v.name}</div>
                <div className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                  {v.port_count} erişim portu atanmış
                </div>
              </div>

              {canManage && !isReserved && (
                <div className="mt-3 flex justify-end border-t border-slate-100 pt-2.5 dark:border-slate-800">
                  <button
                    type="button"
                    onClick={() => handleDelete(v)}
                    disabled={v.port_count > 0}
                    title={v.port_count > 0 ? 'Aktif portlarda kullanılan VLAN silinemez' : 'VLAN Sil'}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-600 hover:border-rose-300 hover:text-rose-600 disabled:cursor-not-allowed disabled:opacity-40 dark:border-slate-700 dark:bg-transparent dark:text-slate-400 dark:hover:border-rose-500/40 dark:hover:text-rose-400"
                  >
                    <Trash2 className="h-3 w-3" /> Sil
                  </button>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
