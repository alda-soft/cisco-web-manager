import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  FileCheck2,
  Plus,
  RefreshCw,
  ShieldAlert,
  Terminal,
  X,
  XCircle,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import { hasNonAsciiChars, TURKISH_CHAR_WARNING } from '../lib/asciiCheck';
import { useAuth } from '../context/AuthContext';

interface TargetDev {
  id: number;
  hostname: string;
  ip_address: string;
}

interface ExecItem {
  device_id: number;
  hostname: string;
  ip: string;
  status: string;
  output: string;
  duration_ms: number;
}

interface ChangeReq {
  id: number;
  title: string;
  change_type: string;
  risk_level: string;
  device_ids: number[];
  targets: TargetDev[];
  commands: string[];
  commands_text: string;
  save_config: boolean;
  justification: string;
  status: string;
  requested_by_id: number | null;
  requested_by_username: string;
  requested_by_role: string;
  requested_at: string | null;
  reviewed_by_username: string | null;
  review_comment: string | null;
  reviewed_at: string | null;
  execution_result: {
    succeeded: number;
    failed: number;
    skipped: number;
    items: ExecItem[];
  } | null;
}

interface ApprovalsResp {
  items: ChangeReq[];
  summary: {
    total: number;
    pending: number;
    executed: number;
    rejected: number;
    failed: number;
    executing?: number;
  };
}

interface DeviceBrief {
  id: number;
  hostname: string;
  ip_address: string;
  location: string;
  status: string;
}

export const ApprovalsPage: React.FC = () => {
  const { user } = useAuth();
  const [data, setData] = useState<ApprovalsResp | null>(null);
  const [statusFilter, setStatusFilter] = useState('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [toast, setToast] = useState('');
  const [reviewComments, setReviewComments] = useState<Record<number, string>>({});
  const [busyId, setBusyId] = useState<number | null>(null);

  // Create modal
  const [createOpen, setCreateOpen] = useState(false);
  const [devices, setDevices] = useState<DeviceBrief[]>([]);
  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [title, setTitle] = useState('');
  const [riskLevel, setRiskLevel] = useState('medium');
  const [commandsText, setCommandsText] = useState('');
  const [justification, setJustification] = useState('');
  const [saveConfig, setSaveConfig] = useState(true);
  const [creating, setCreating] = useState(false);

  const loadList = async () => {
    try {
      setLoading(true);
      setError('');
      const qs = statusFilter !== 'all' ? `?status=${statusFilter}` : '';
      const res = await apiRequest<ApprovalsResp>(`/api/approvals${qs}`);
      setData(res);
    } catch (err: any) {
      setError(err?.message || 'Onay kuyruğu yüklenemedi.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadList();
  }, [statusFilter]);

  const openCreateModal = async () => {
    try {
      const devs = await apiRequest<DeviceBrief[]>('/api/devices');
      setDevices(devs);
      setSelectedIds(devs.filter((d) => d.status === 'online').slice(0, 1).map((d) => d.id));
      setTitle('');
      setCommandsText('');
      setJustification('');
      setRiskLevel('medium');
      setSaveConfig(true);
      setCreateOpen(true);
    } catch (err: any) {
      setError(err?.message || 'Cihaz listesi alınamadı.');
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const cmds = commandsText
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);
    if (selectedIds.length === 0 || cmds.length === 0 || !title.trim()) {
      setError('Başlık, en az bir hedef cihaz ve en az bir CLI komutu gereklidir.');
      return;
    }
    try {
      setCreating(true);
      setError('');
      const created = await apiRequest<ChangeReq>('/api/approvals', {
        method: 'POST',
        body: JSON.stringify({
          title: title.trim(),
          change_type: 'config_change',
          risk_level: riskLevel,
          device_ids: selectedIds,
          commands: cmds,
          save_config: saveConfig,
          justification: justification.trim(),
        }),
      });
      setCreateOpen(false);
      setToast(`CHG#${created.id} numaralı 4-Göz değişiklik talebi oluşturuldu.`);
      await loadList();
      window.dispatchEvent(new Event('cwm:approvals-updated'));
    } catch (err: any) {
      setError(err?.message || 'Talep oluşturulamadı.');
    } finally {
      setCreating(false);
    }
  };

  const handleAction = async (id: number, action: 'approve' | 'reject' | 'cancel') => {
    try {
      setBusyId(id);
      setError('');
      const body = action === 'cancel' ? undefined : JSON.stringify({ comment: reviewComments[id] || '' });
      await apiRequest(`/api/approvals/${id}/${action}`, { method: 'POST', body });
      setToast(
        action === 'approve'
          ? `CHG#${id} onaylandı ve hedef cihazlarda otomatik uygulandı.`
          : action === 'reject'
            ? `CHG#${id} reddedildi.`
            : `CHG#${id} iptal edildi.`
      );
      await loadList();
      window.dispatchEvent(new Event('cwm:approvals-updated'));
    } catch (err: any) {
      setError(err?.message || 'İşlem başarısız.');
    } finally {
      setBusyId(null);
    }
  };

  const riskBadge = (risk: string) => {
    if (risk === 'critical') return 'bg-rose-100 text-rose-700 dark:bg-rose-500/20 dark:text-rose-300';
    if (risk === 'high') return 'bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300';
    if (risk === 'medium') return 'bg-cyan-100 text-cyan-800 dark:bg-cyan-500/20 dark:text-cyan-300';
    return 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300';
  };

  const statusBadge = (st: string) => {
    if (st === 'pending') return { cls: 'bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300', label: 'Onay Bekliyor' };
    if (st === 'executed') return { cls: 'bg-emerald-100 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300', label: 'Onaylandı & Uygulandı' };
    if (st === 'executing') return { cls: 'bg-cyan-100 text-cyan-800 dark:bg-cyan-500/20 dark:text-cyan-300', label: 'Uygulanıyor' };
    if (st === 'rejected') return { cls: 'bg-rose-100 text-rose-700 dark:bg-rose-500/20 dark:text-rose-300', label: 'Reddedildi' };
    if (st === 'cancelled') return { cls: 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400', label: 'İptal Edildi' };
    if (st === 'failed') return { cls: 'bg-rose-100 text-rose-700 dark:bg-rose-500/20 dark:text-rose-300', label: 'Uygulama Hatası' };
    return { cls: 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400', label: st };
  };

  const formatDate = (iso: string | null) => {
    if (!iso) return '-';
    try {
      return new Date(iso).toLocaleString('tr-TR');
    } catch {
      return iso;
    }
  };

  const isSuperAdmin = user?.role === 'super_admin';

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            4-Göz Değişiklik Onay Kuyruğu (Change Approval)
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Kritik konfigürasyon ve toplu CLI değişiklikleri için çift göz (Four-Eyes) onay, otomatik yedekleme ve yürütme
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={loadList}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <RefreshCw className="h-4 w-4" />
            Yenile
          </button>
          {user && user.role !== 'read_only' && (
            <button
              onClick={openCreateModal}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-3.5 py-2 text-sm font-semibold text-white shadow-sm hover:bg-cyan-700"
            >
              <Plus className="h-4 w-4" />
              Yeni Değişiklik Talebi
            </button>
          )}
        </div>
      </div>

      {/* 4-Eyes Policy Banner */}
      <div className="flex items-start gap-3 rounded-xl border border-indigo-200 bg-indigo-50/70 px-4 py-3 text-xs text-indigo-900 dark:border-indigo-500/30 dark:bg-indigo-500/10 dark:text-indigo-200">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-indigo-600 dark:text-indigo-400" />
        <div>
          <strong>4-Göz (Four-Eyes) Güvenlik Kuralı Aktif:</strong> Bir kullanıcı kendi oluşturduğu değişiklik talebini onaylayamaz.
          Talep yalnızca farklı bir <strong>Super Admin</strong> tarafından onaylandığında, önce cihazların otomatik <code>pre_change</code> yedeği alınır, komutlar uygulanır ve tüm çıktılar Denetim Loglarına işlenir.
        </div>
      </div>

      {toast && (
        <div className="flex items-center justify-between rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300">
          <span>{toast}</span>
          <button onClick={() => setToast('')}>
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-300">
          {error}
        </div>
      )}

      {/* Filter Pills */}
      <div className="flex flex-wrap items-center gap-2">
        {[
          { key: 'all', label: `Tümü (${data?.summary.total ?? 0})` },
          { key: 'pending', label: `Bekleyenler (${data?.summary.pending ?? 0})` },
          { key: 'executed', label: `Uygulananlar (${data?.summary.executed ?? 0})` },
          { key: 'executing', label: `Uygulanıyor (${data?.summary.executing ?? 0})` },
          { key: 'failed', label: `Hatalılar (${data?.summary.failed ?? 0})` },
          { key: 'rejected', label: `Reddedilenler (${data?.summary.rejected ?? 0})` },
        ].map((tab) => (
          <button
            key={tab.key}
            onClick={() => setStatusFilter(tab.key)}
            className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
              statusFilter === tab.key
                ? 'bg-cyan-600 text-white shadow-sm'
                : 'border border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* Request Cards */}
      {loading ? (
        <div className="space-y-3">
          {[1, 2].map((i) => (
            <div key={i} className="h-40 animate-pulse rounded-2xl bg-slate-200/70 dark:bg-slate-800/60" />
          ))}
        </div>
      ) : !data || data.items.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-300 bg-white p-10 text-center text-sm text-slate-500 dark:border-slate-700 dark:bg-slate-900/50 dark:text-slate-400">
          <FileCheck2 className="mx-auto mb-2 h-8 w-8 text-slate-400" />
          Bu filtrede değişiklik talebi bulunmuyor.
        </div>
      ) : (
        <div className="space-y-4">
          {data.items.map((req) => {
            const st = statusBadge(req.status);
            const isSelf = req.requested_by_id !== null && user?.id === req.requested_by_id;
            return (
              <div
                key={req.id}
                className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs font-bold text-cyan-700 dark:text-cyan-400">CHG#{req.id}</span>
                      <span className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${st.cls}`}>{st.label}</span>
                      <span className={`rounded px-2 py-0.5 text-[10px] font-bold uppercase ${riskBadge(req.risk_level)}`}>
                        Risk: {req.risk_level}
                      </span>
                      <span className="rounded bg-slate-100 px-2 py-0.5 text-[10px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                        {req.change_type}
                      </span>
                    </div>
                    <h3 className="mt-1.5 text-base font-bold text-slate-900 dark:text-white">{req.title}</h3>
                    {req.justification && (
                      <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">{req.justification}</p>
                    )}
                  </div>

                  <div className="text-right text-xs text-slate-500 dark:text-slate-400">
                    <div>
                      Talep Eden: <strong className="text-slate-800 dark:text-slate-200">@{req.requested_by_username}</strong>
                    </div>
                    <div className="mt-0.5 flex items-center justify-end gap-1">
                      <Clock className="h-3 w-3" /> {formatDate(req.requested_at)}
                    </div>
                    {req.reviewed_by_username && (
                      <div className="mt-1 text-indigo-600 dark:text-indigo-400">
                        İnceleyen: <strong>@{req.reviewed_by_username}</strong>
                      </div>
                    )}
                  </div>
                </div>

                {/* Targets */}
                <div className="mt-3 flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] font-semibold text-slate-500">Hedef Cihazlar:</span>
                  {req.targets.map((t) => (
                    <span
                      key={t.id}
                      className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                    >
                      {t.hostname} ({t.ip_address})
                    </span>
                  ))}
                  {req.save_config && (
                    <span className="rounded-md bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300">
                      + write memory
                    </span>
                  )}
                </div>

                {/* Commands */}
                <pre className="mt-3 overflow-x-auto rounded-xl bg-slate-950 p-3 font-mono text-xs text-cyan-300">
                  {req.commands_text}
                </pre>

                {/* Review Comment / Execution Result */}
                {req.review_comment && (
                  <div className="mt-3 rounded-lg bg-slate-50 px-3 py-2 text-xs text-slate-700 dark:bg-slate-950/60 dark:text-slate-300">
                    <strong>İnceleme Notu:</strong> {req.review_comment}
                  </div>
                )}

                {req.execution_result && req.execution_result.items.length > 0 && (
                  <div className="mt-3 space-y-2">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-slate-300">
                      <Terminal className="h-3.5 w-3.5 text-emerald-500" />
                      Uygulama Sonuçları ({req.execution_result.succeeded} Başarılı, {req.execution_result.failed} Hatalı)
                    </div>
                    {req.execution_result.items.map((it, idx) => (
                      <div key={idx} className="rounded-xl border border-slate-200 bg-slate-50 p-2.5 dark:border-slate-800 dark:bg-slate-950/60">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-bold text-slate-800 dark:text-slate-200">
                            {it.hostname} ({it.ip})
                          </span>
                          <span className={it.status === 'success' ? 'font-semibold text-emerald-600' : 'font-semibold text-rose-600'}>
                            {it.status.toUpperCase()} • {it.duration_ms} ms
                          </span>
                        </div>
                        <pre className="mt-1.5 max-h-32 overflow-y-auto whitespace-pre-wrap font-mono text-[11px] text-slate-600 dark:text-slate-400">
                          {it.output}
                        </pre>
                      </div>
                    ))}
                  </div>
                )}

                {/* Pending Actions */}
                {req.status === 'pending' && (
                  <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-4 dark:border-slate-800">
                    {isSuperAdmin ? (
                      <>
                        <input
                          value={reviewComments[req.id] || ''}
                          onChange={(e) => setReviewComments((p) => ({ ...p, [req.id]: e.target.value }))}
                          placeholder="Onay / Red notu (opsiyonel)..."
                          className="min-w-[220px] flex-1 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-800 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
                        />
                        <div className="flex items-center gap-2">
                          <button
                            onClick={() => handleAction(req.id, 'approve')}
                            disabled={isSelf || busyId === req.id}
                            title={isSelf ? '4-Göz Kuralı: Kendi talebinizi onaylayamazsınız' : 'Onayla ve hedef cihazlara uygula'}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-emerald-700 disabled:cursor-not-allowed disabled:opacity-45"
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            {isSelf ? '4-Göz: Başka Admin Onaylamalı' : busyId === req.id ? 'Uygulanıyor...' : 'Onayla & Uygula'}
                          </button>
                          <button
                            onClick={() => handleAction(req.id, 'reject')}
                            disabled={busyId === req.id}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-rose-700 disabled:opacity-50"
                          >
                            <XCircle className="h-3.5 w-3.5" />
                            Reddet
                          </button>
                        </div>
                      </>
                    ) : (
                      <div className="flex w-full items-center justify-between">
                        <span className="text-xs text-amber-600 dark:text-amber-400">
                          Super Admin onayı bekleniyor...
                        </span>
                        {isSelf && (
                          <button
                            onClick={() => handleAction(req.id, 'cancel')}
                            disabled={busyId === req.id}
                            className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-semibold text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300"
                          >
                            Talebi İptal Et
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Create Request Modal */}
      {createOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 backdrop-blur-sm">
          <form
            onSubmit={handleCreate}
            className="w-full max-w-xl rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl dark:border-slate-800 dark:bg-slate-900"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-lg font-bold text-slate-900 dark:text-white">Yeni 4-Göz Değişiklik Talebi</h3>
              <button type="button" onClick={() => setCreateOpen(false)} className="text-slate-400 hover:text-slate-600">
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="mt-4 space-y-3">
              <div className="grid grid-cols-3 gap-3">
                <div className="col-span-2">
                  <label className="text-xs font-semibold text-slate-700 dark:text-slate-300">Değişiklik Başlığı</label>
                  <input
                    required
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    placeholder="Örn: Kat 1 Switch'lerde VLAN 120 ve NTP Ayarı"
                    className="mt-1 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                  />
                </div>
                <div>
                  <label className="text-xs font-semibold text-slate-700 dark:text-slate-300">Risk Seviyesi</label>
                  <select
                    value={riskLevel}
                    onChange={(e) => setRiskLevel(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                  >
                    <option value="low">Düşük</option>
                    <option value="medium">Orta</option>
                    <option value="high">Yüksek</option>
                    <option value="critical">Kritik</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Hedef Cihazlar ({selectedIds.length} seçili)
                </label>
                <div className="mt-1.5 grid max-h-32 grid-cols-2 gap-1.5 overflow-y-auto rounded-lg border border-slate-200 p-2 dark:border-slate-800">
                  {devices.map((d) => {
                    const checked = selectedIds.includes(d.id);
                    return (
                      <label key={d.id} className="flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-xs hover:bg-slate-50 dark:hover:bg-slate-800">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) =>
                            setSelectedIds((prev) =>
                              e.target.checked ? [...prev, d.id] : prev.filter((id) => id !== d.id)
                            )
                          }
                        />
                        <span className="truncate font-medium text-slate-800 dark:text-slate-200">{d.hostname}</span>
                      </label>
                    );
                  })}
                </div>
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Cisco CLI Komutları (her satıra bir komut)
                </label>
                <textarea
                  required
                  rows={4}
                  value={commandsText}
                  onChange={(e) => setCommandsText(e.target.value)}
                  placeholder={'vlan 120\nname YENI_BOLUM\nexit'}
                  className="mt-1 w-full rounded-lg border border-slate-200 bg-slate-950 p-3 font-mono text-xs text-cyan-300 dark:border-slate-700"
                />
                {hasNonAsciiChars(commandsText) && (
                  <p className="mt-1.5 flex items-center gap-1.5 rounded-lg border border-rose-300 bg-rose-50 px-2.5 py-1.5 text-xs font-semibold text-rose-700 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-300">
                    <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                    {TURKISH_CHAR_WARNING}
                  </p>
                )}
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Gerekçe / Ticket Numarası
                </label>
                <input
                  value={justification}
                  onChange={(e) => setJustification(e.target.value)}
                  placeholder="Örn: CHG-2026-1099 — Yeni çağrı merkezi VLAN talebi"
                  className="mt-1 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                />
              </div>

              <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
                <input type="checkbox" checked={saveConfig} onChange={(e) => setSaveConfig(e.target.checked)} />
                Onay sonrası otomatik <code>write memory</code> çalıştır
              </label>
            </div>

            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setCreateOpen(false)}
                className="rounded-lg border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-700 dark:border-slate-700 dark:text-slate-300"
              >
                İptal
              </button>
              <button
                type="submit"
                disabled={creating || hasNonAsciiChars(commandsText)}
                className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-700 disabled:opacity-60"
              >
                {creating ? 'Gönderiliyor...' : 'Onay Kuyruğuna Gönder'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
