import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  Lock,
  Play,
  Shield,
  ShieldOff,
  Terminal,
  X,
  Zap,
} from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import { hasNonAsciiChars, TURKISH_CHAR_WARNING } from '../lib/asciiCheck';
import type { DryRunResponse, PortActionResult, PortItem, VlanItem } from '../types';
import { useAuth } from '../context/AuthContext';
import { StatusBadge } from './StatusBadge';

interface PortEditModalProps {
  deviceId: number;
  hostname: string;
  port: PortItem;
  vlans: VlanItem[];
  onClose: () => void;
  onUpdated: () => void;
}

export const PortEditModal: React.FC<PortEditModalProps> = ({
  deviceId,
  hostname,
  port,
  vlans,
  onClose,
  onUpdated,
}) => {
  const { hasPermission } = useAuth();
  const canEdit = hasPermission('edit_access_ports');
  const canEditProtected = hasPermission('edit_protected_ports');
  const canManageProtected = hasPermission('manage_protected_ports');
  const canResetPoe = hasPermission('reset_poe');

  const isBlockedForUser =
    !canEdit ||
    (!canEditProtected &&
      (port.is_protected || port.mode === 'trunk' || port.mode === 'routed' || port.media_type === 'sfp'));

  const [description, setDescription] = useState(port.description);
  const [vlanId, setVlanId] = useState<string>(port.mode === 'access' ? port.vlan : '');
  const [adminState, setAdminState] = useState<'up' | 'down'>(port.admin_status);
  const [saveConfig, setSaveConfig] = useState(true);

  const [dryRun, setDryRun] = useState<DryRunResponse | null>(null);
  const [execResult, setExecResult] = useState<PortActionResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [protectReason, setProtectReason] = useState(port.protected_reason || 'Kritik Sunucu / Uplink Portu');
  const hasNonAsciiDesc = description !== port.description && hasNonAsciiChars(description);

  useEffect(() => {
    setDryRun(null);
    setExecResult(null);
    setError(null);
  }, [description, vlanId, adminState, saveConfig]);

  const buildPayload = () => {
    const payload: Record<string, unknown> = {
      admin_state: adminState,
      save_config: saveConfig,
    };
    // Only send the description when edited: an existing non-ASCII description would be rejected otherwise.
    if (description !== port.description) {
      payload.description = description;
    }
    if (vlanId.trim() !== '' && !Number.isNaN(Number(vlanId))) {
      payload.vlan_id = Number(vlanId);
    }
    return payload;
  };

  const handleDryRun = async () => {
    setBusy(true);
    setError(null);
    try {
      const encoded = encodeURIComponent(port.name);
      const res = await apiRequest<DryRunResponse>(`/api/devices/${deviceId}/ports/${encoded}/dry-run`, {
        method: 'POST',
        body: JSON.stringify(buildPayload()),
      });
      setDryRun(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Önizleme alınamadı.');
    } finally {
      setBusy(false);
    }
  };

  const handleApply = async () => {
    setBusy(true);
    setError(null);
    try {
      const encoded = encodeURIComponent(port.name);
      const res = await apiRequest<PortActionResult>(`/api/devices/${deviceId}/ports/${encoded}`, {
        method: 'PATCH',
        body: JSON.stringify(buildPayload()),
      });
      setExecResult(res);
      onUpdated();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Değişiklik uygulanamadı.');
    } finally {
      setBusy(false);
    }
  };

  const handlePoeReset = async () => {
    setBusy(true);
    setError(null);
    try {
      const encoded = encodeURIComponent(port.name);
      const res = await apiRequest<PortActionResult>(`/api/devices/${deviceId}/ports/${encoded}/poe-reset`, {
        method: 'POST',
      });
      setExecResult(res);
      onUpdated();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'PoE reset başarısız.');
    } finally {
      setBusy(false);
    }
  };

  const handleToggleProtect = async () => {
    setBusy(true);
    setError(null);
    try {
      const encoded = encodeURIComponent(port.name);
      await apiRequest(`/api/devices/${deviceId}/ports/${encoded}/protect`, {
        method: 'PUT',
        body: JSON.stringify({
          is_protected: !port.is_protected,
          reason: protectReason,
        }),
      });
      onUpdated();
      onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Koruma durumu değiştirilemedi.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4 backdrop-blur-sm dark:bg-black/70">
      <div className="flex max-h-[92vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-slate-700/80 dark:bg-slate-900">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4 dark:border-slate-800">
          <div>
            <div className="flex items-center gap-2.5">
              <h3 className="text-lg font-bold text-slate-900 dark:text-white">{port.short_name}</h3>
              <StatusBadge status={port.status} />
              {port.is_protected && (
                <span className="inline-flex items-center gap-1 rounded-full border border-cyan-200 bg-cyan-50 px-2.5 py-0.5 text-xs font-medium text-cyan-700 dark:border-cyan-500/40 dark:bg-cyan-500/15 dark:text-cyan-300">
                  <Shield className="h-3 w-3" /> Korumalı Port
                </span>
              )}
            </div>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              {hostname} • {port.name} • Mod:{' '}
              <span className="uppercase text-slate-800 dark:text-slate-200">{port.mode}</span> • Hız: {port.speed}
            </p>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-5 overflow-y-auto p-6">
          {isBlockedForUser && (
            <div className="flex items-start gap-3 rounded-xl border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-200">
              <Lock className="mt-0.5 h-5 w-5 shrink-0 text-amber-600 dark:text-amber-400" />
              <div>
                <div className="font-semibold">Bu Port Değişikliğe Korumalıdır</div>
                <p className="mt-1 text-xs opacity-90">
                  {!canEdit
                    ? 'Rolünüz yalnızca okuma yetkisine sahiptir.'
                    : port.is_protected
                      ? `Korumalı Port Etiketi: "${port.protected_reason}". Helpdesk rolü kritik/uplink portlarda değişiklik yapamaz.`
                      : 'Uplink / Trunk portları Helpdesk kullanıcılarının müdahalesine kapalıdır.'}
                </p>
              </div>
            </div>
          )}

          {/* Live Info Strip */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Mevcut VLAN</div>
              <div className="mt-1 font-mono text-sm font-bold text-slate-900 dark:text-white">{port.vlan}</div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
              <div className="text-[11px] text-slate-500 dark:text-slate-400">PoE Durumu</div>
              <div className="mt-1 flex items-center gap-1 text-sm font-bold text-slate-900 dark:text-white">
                {port.poe_status === 'on' ? (
                  <>
                    <Zap className="h-3.5 w-3.5 fill-amber-500 text-amber-500 dark:fill-amber-400 dark:text-amber-400" />{' '}
                    {port.poe_watts} W
                  </>
                ) : port.poe_supported ? (
                  <span className="text-slate-500 dark:text-slate-400">Kapalı</span>
                ) : (
                  <span className="text-slate-400 dark:text-slate-500">Desteksiz</span>
                )}
              </div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Bağlı MAC</div>
              <div className="mt-1 font-mono text-xs text-cyan-700 dark:text-cyan-300">
                {port.connected_macs.length > 0 ? port.connected_macs[0] : 'Yok'}
              </div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Medya / Duplex</div>
              <div className="mt-1 text-xs font-semibold uppercase text-slate-800 dark:text-slate-200">
                {port.media_type} / {port.duplex}
              </div>
            </div>
          </div>

          {/* Configuration Form */}
          <div className="space-y-4 rounded-xl border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-950/40">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Port Açıklaması (Description)
                </label>
                <input
                  type="text"
                  disabled={isBlockedForUser || busy}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Örn: PC-AHMET-MUHASEBE"
                  maxLength={200}
                  className={`w-full rounded-lg border bg-white px-3 py-2 text-sm text-slate-900 placeholder-slate-400 focus:outline-none disabled:opacity-50 dark:bg-slate-900 dark:text-white dark:placeholder-slate-500 ${
                    hasNonAsciiDesc
                      ? 'border-rose-400 focus:border-rose-500 dark:border-rose-500'
                      : 'border-slate-300 focus:border-cyan-500 dark:border-slate-700'
                  }`}
                />
                {hasNonAsciiDesc ? (
                  <p className="mt-1.5 flex items-center gap-1.5 rounded-lg border border-rose-300 bg-rose-50 px-2.5 py-1.5 text-xs font-semibold text-rose-700 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-300">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                    {TURKISH_CHAR_WARNING}
                  </p>
                ) : (
                  <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                    Yalnızca yazdırılabilir ASCII karakterler kabul edilir (en fazla 200); ş, ı, ğ gibi Türkçe karakterler ve
                    “?” switch CLI yolunda desteklenmez.
                  </p>
                )}
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">Access VLAN</label>
                <select
                  disabled={isBlockedForUser || busy || port.mode === 'trunk'}
                  value={vlanId}
                  onChange={(e) => setVlanId(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-cyan-500 focus:outline-none disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                >
                  {port.mode === 'trunk' && <option value="">Trunk Port (VLAN değiştirilemez)</option>}
                  {vlans.map((v) => (
                    <option key={v.vlan_id} value={String(v.vlan_id)}>
                      VLAN {v.vlan_id} — {v.name}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Port İdari Durumu
                </label>
                <div className="inline-flex rounded-lg border border-slate-300 bg-white p-0.5 dark:border-slate-700 dark:bg-slate-900">
                  <button
                    type="button"
                    disabled={isBlockedForUser || busy}
                    onClick={() => setAdminState('up')}
                    className={`rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                      adminState === 'up'
                        ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300'
                        : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
                    }`}
                  >
                    Açık (no shut)
                  </button>
                  <button
                    type="button"
                    disabled={isBlockedForUser || busy}
                    onClick={() => setAdminState('down')}
                    className={`rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                      adminState === 'down'
                        ? 'bg-rose-100 text-rose-800 dark:bg-rose-500/20 dark:text-rose-300'
                        : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
                    }`}
                  >
                    Kapalı (shutdown)
                  </button>
                </div>
              </div>

              <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  disabled={isBlockedForUser || busy}
                  checked={saveConfig}
                  onChange={(e) => setSaveConfig(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 accent-cyan-600 dark:border-slate-600 dark:bg-slate-800 dark:accent-cyan-500"
                />
                İşlem sonrası{' '}
                <code className="rounded bg-slate-200 px-1 py-0.5 text-cyan-700 dark:bg-slate-800 dark:text-cyan-300">
                  write memory
                </code>{' '}
                çalıştır
              </label>
            </div>

            {port.poe_supported && canResetPoe && !isBlockedForUser && (
              <div className="flex items-center justify-between border-t border-slate-200 pt-3 dark:border-slate-800">
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  IP Telefon / Access Point donduysa PoE gücünü kapatıp açabilirsiniz.
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={handlePoeReset}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-800 transition hover:bg-amber-100 disabled:opacity-50 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-300 dark:hover:bg-amber-500/20"
                >
                  <Zap className="h-3.5 w-3.5" /> PoE Reset
                </button>
              </div>
            )}
          </div>

          {/* Protected Port Manager */}
          {canManageProtected && (
            <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-950/40">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex-1">
                  <div className="text-xs font-semibold text-cyan-700 dark:text-cyan-300">
                    Korumalı Port (Protected Port) Ayarı
                  </div>
                  <input
                    type="text"
                    value={protectReason}
                    onChange={(e) => setProtectReason(e.target.value)}
                    placeholder="Koruma nedeni (örn. Core Uplink)"
                    className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleToggleProtect}
                  className={`mt-5 inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-semibold transition ${
                    port.is_protected
                      ? 'border-slate-300 bg-white text-slate-700 hover:bg-slate-100 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700'
                      : 'border-cyan-300 bg-cyan-50 text-cyan-700 hover:bg-cyan-100 dark:border-cyan-500/40 dark:bg-cyan-500/15 dark:text-cyan-300 dark:hover:bg-cyan-500/25'
                  }`}
                >
                  {port.is_protected ? (
                    <>
                      <ShieldOff className="h-3.5 w-3.5" /> Korumayı Kaldır
                    </>
                  ) : (
                    <>
                      <Shield className="h-3.5 w-3.5" /> Korumalı İşaretle
                    </>
                  )}
                </button>
              </div>
            </div>
          )}

          {error && (
            <div className="flex items-center gap-2 rounded-xl border border-rose-300 bg-rose-50 p-3 text-xs text-rose-700 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-300">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              {error}
            </div>
          )}

          {dryRun && (
            <div className="rounded-xl border border-cyan-300 bg-cyan-50/60 p-4 dark:border-cyan-500/30 dark:bg-slate-950">
              <div className="mb-2 flex items-center justify-between">
                <span className="flex items-center gap-2 text-xs font-bold text-cyan-800 dark:text-cyan-300">
                  <Terminal className="h-4 w-4" /> Dry-Run CLI Komut Önizlemesi
                </span>
                <span className="text-[11px] text-slate-600 dark:text-slate-400">{dryRun.summary}</span>
              </div>
              {!dryRun.allowed ? (
                <div className="text-xs text-amber-700 dark:text-amber-300">{dryRun.blocked_reason}</div>
              ) : dryRun.commands.length === 0 ? (
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  Değişiklik yok — gönderilecek CLI komutu oluşmadı.
                </div>
              ) : (
                <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-emerald-300">
                  {dryRun.commands.join('\n')}
                </pre>
              )}
            </div>
          )}

          {execResult && (
            <div className="rounded-xl border border-emerald-300 bg-emerald-50 p-4 dark:border-emerald-500/30 dark:bg-emerald-500/5">
              <div className="mb-2 flex items-center gap-2 text-xs font-bold text-emerald-800 dark:text-emerald-300">
                <CheckCircle2 className="h-4 w-4" /> {execResult.message}
              </div>
              {execResult.output && (
                <pre className="max-h-40 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-200">
                  {execResult.output}
                </pre>
              )}
            </div>
          )}
        </div>

        {/* Footer Actions */}
        <div className="flex items-center justify-end gap-2.5 border-t border-slate-200 bg-slate-50 px-6 py-4 dark:border-slate-800 dark:bg-slate-900/90">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-transparent dark:text-slate-300 dark:hover:bg-slate-800"
          >
            Kapat
          </button>
          {!isBlockedForUser && (
            <>
              <button
                type="button"
                disabled={busy || hasNonAsciiDesc}
                onClick={handleDryRun}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-300 bg-cyan-50 px-4 py-2 text-xs font-semibold text-cyan-700 transition hover:bg-cyan-100 disabled:opacity-50 dark:border-cyan-500/40 dark:bg-cyan-500/10 dark:text-cyan-300 dark:hover:bg-cyan-500/20"
              >
                <Eye className="h-3.5 w-3.5" /> CLI Önizle (Dry-Run)
              </button>
              <button
                type="button"
                disabled={busy || hasNonAsciiDesc}
                onClick={handleApply}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white shadow-lg shadow-cyan-600/20 transition hover:bg-cyan-500 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" /> {busy ? 'Uygulanıyor...' : 'Değişiklikleri Uygula'}
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
