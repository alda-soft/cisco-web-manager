import React, { useCallback, useEffect, useState } from 'react';
import {
  Camera,
  CheckCircle2,
  Download,
  EyeOff,
  GitCompare,
  History,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import { apiRequest, ApiError, downloadFile } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import type { ConfigBackupItem, ConfigDiffResponse } from '../types';

interface ConfigBackupDiffTabProps {
  deviceId: number;
  hostname: string;
}

const TRIGGER_LABELS: Record<string, { label: string; cls: string }> = {
  scheduled: {
    label: 'Zamanlanmış',
    cls: 'bg-indigo-50 text-indigo-700 border-indigo-200 dark:bg-indigo-500/15 dark:text-indigo-300 dark:border-indigo-500/30',
  },
  manual: {
    label: 'Manuel',
    cls: 'bg-cyan-50 text-cyan-700 border-cyan-200 dark:bg-cyan-500/15 dark:text-cyan-300 dark:border-cyan-500/30',
  },
  pre_change: {
    label: 'Değişiklik Öncesi',
    cls: 'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-500/30',
  },
};

export const ConfigBackupDiffTab: React.FC<ConfigBackupDiffTabProps> = ({ deviceId, hostname }) => {
  const { hasPermission } = useAuth();
  const canManage = hasPermission('manage_backups');

  const [backups, setBackups] = useState<ConfigBackupItem[]>([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [triggerFilter, setTriggerFilter] = useState('');
  const [onlyChangedBackups, setOnlyChangedBackups] = useState(false);

  const [leftId, setLeftId] = useState<string>('');
  const [rightId, setRightId] = useState<string>('');
  const [diff, setDiff] = useState<ConfigDiffResponse | null>(null);
  const [onlyChanges, setOnlyChanges] = useState(true);

  const [note, setNote] = useState('');
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [diffLoading, setDiffLoading] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadBackups = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await apiRequest<ConfigBackupItem[]>(`/api/devices/${deviceId}/backups`);
      setBackups(list);
      if (list.length >= 2) {
        setRightId((prev) => prev || String(list[0].id));
        setLeftId((prev) => prev || String(list[1].id));
      } else if (list.length === 1) {
        setRightId(String(list[0].id));
        setLeftId(String(list[0].id));
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Yedekler yüklenemedi.');
    } finally {
      setLoading(false);
    }
  }, [deviceId]);

  useEffect(() => {
    loadBackups();
  }, [loadBackups]);

  const runDiff = useCallback(async () => {
    if (!leftId || !rightId) return;
    setDiffLoading(true);
    setError(null);
    try {
      const res = await apiRequest<ConfigDiffResponse>(
        `/api/devices/${deviceId}/backups/diff?left_id=${leftId}&right_id=${rightId}`
      );
      setDiff(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Diff karşılaştırması alınamadı.');
    } finally {
      setDiffLoading(false);
    }
  }, [deviceId, leftId, rightId]);

  useEffect(() => {
    if (leftId && rightId && backups.length >= 2) {
      runDiff();
    }
  }, [leftId, rightId, backups.length, runDiff]);

  const handleCreateBackup = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    setNotice(null);
    setError(null);
    try {
      const created = await apiRequest<ConfigBackupItem>(`/api/devices/${deviceId}/backups`, {
        method: 'POST',
        body: JSON.stringify({ note: note.trim() }),
      });
      setNote('');
      setNotice(`Yeni yedek (#${created.id}) alındı — ${created.line_count} satır.`);
      const list = await apiRequest<ConfigBackupItem[]>(`/api/devices/${deviceId}/backups`);
      setBackups(list);
      if (list.length >= 2) {
        setRightId(String(list[0].id));
        setLeftId(String(list[1].id));
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Yedek alınamadı.');
    } finally {
      setCreating(false);
    }
  };

  const handleDeleteBackup = async (bk: ConfigBackupItem) => {
    if (!window.confirm(`Yedek #${bk.id} kaydını silmek istediğinize emin misiniz?`)) return;
    await apiRequest(`/api/backups/${bk.id}`, { method: 'DELETE' });
    setNotice(`Yedek #${bk.id} silindi.`);
    setLeftId('');
    setRightId('');
    setDiff(null);
    loadBackups();
  };

  const filteredBackups = backups.filter((bk) => {
    if (triggerFilter && bk.trigger_type !== triggerFilter) return false;
    if (onlyChangedBackups && !bk.has_changes) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.trim().toLowerCase();
      const dateStr = new Date(bk.created_at).toLocaleString('tr-TR');
      const hay = `#${bk.id} ${bk.note} ${bk.created_by} ${bk.config_hash} ${dateStr}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const hasFilters = Boolean(searchQuery || triggerFilter || onlyChangedBackups);

  const visibleRows = diff
    ? onlyChanges
      ? diff.rows.filter((r) => r.kind !== 'equal')
      : diff.rows
    : [];

  return (
    <div className="space-y-4">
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

      {/* Top Action Bar: Manual Snapshot */}
      {canManage && (
        <form
          onSubmit={handleCreateBackup}
          className="flex flex-wrap items-center gap-3 rounded-2xl border border-slate-200 bg-white p-3.5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
        >
          <input
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="Yedek notu (opsiyonel, örn. VLAN değişikliği sonrası)"
            className="min-w-[240px] flex-1 rounded-xl border border-slate-300 bg-slate-50 px-3 py-2 text-xs text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
          />
          <button
            type="submit"
            disabled={creating}
            className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 px-4 py-2 text-xs font-semibold text-white shadow-lg shadow-cyan-600/20 hover:bg-cyan-500 disabled:opacity-50"
          >
            <Camera className="h-3.5 w-3.5" /> {creating ? 'Yedekleniyor...' : 'Anlık Config Yedeği Al'}
          </button>
        </form>
      )}

      {/* Compact Scrollable Backup History with Search & Quick Diff Selectors */}
      <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3 dark:border-slate-800">
          <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
            <History className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
            Konfigürasyon Yedek Geçmişi ({filteredBackups.length}
            {filteredBackups.length !== backups.length ? ` / ${backups.length}` : ''})
          </h3>

          {/* Backup Search & Filters */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[200px]">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
              <input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Not, #ID, kullanıcı, tarih ara..."
                className="w-full rounded-lg border border-slate-300 bg-slate-50 py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              />
            </div>

            <select
              value={triggerFilter}
              onChange={(e) => setTriggerFilter(e.target.value)}
              className="rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-800 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
            >
              <option value="">Tüm Tetikleyiciler</option>
              <option value="manual">Manuel</option>
              <option value="scheduled">Zamanlanmış</option>
              <option value="pre_change">Değişiklik Öncesi</option>
            </select>

            <label className="flex cursor-pointer items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300">
              <input
                type="checkbox"
                checked={onlyChangedBackups}
                onChange={(e) => setOnlyChangedBackups(e.target.checked)}
                className="accent-cyan-600 dark:accent-cyan-500"
              />
              Sadece değişenler
            </label>

            {hasFilters && (
              <button
                type="button"
                onClick={() => {
                  setSearchQuery('');
                  setTriggerFilter('');
                  setOnlyChangedBackups(false);
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2 py-1 text-xs text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
              >
                <X className="h-3 w-3" /> Temizle
              </button>
            )}
          </div>
        </div>

        {/* Fixed max-height scrollable list so Diff stays visible right below! */}
        <div className="max-h-[260px] overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 z-10 border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-400">
              <tr>
                <th className="px-4 py-2.5">ID & Tarih</th>
                <th className="px-4 py-2.5">Tetikleyici</th>
                <th className="px-4 py-2.5">Kullanıcı</th>
                <th className="px-4 py-2.5">Not</th>
                <th className="px-4 py-2.5">Boyut / Hash</th>
                <th className="px-4 py-2.5 text-center">Diff Seç</th>
                <th className="px-4 py-2.5 text-right">İşlem</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
              {loading ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500">
                    Yedekler yükleniyor...
                  </td>
                </tr>
              ) : filteredBackups.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500">
                    {backups.length === 0
                      ? 'Henüz kayıtlı yedek bulunmuyor.'
                      : 'Arama kriterinize uyan yedek bulunamadı.'}
                  </td>
                </tr>
              ) : (
                filteredBackups.map((bk) => {
                  const trg = TRIGGER_LABELS[bk.trigger_type] || TRIGGER_LABELS.manual;
                  const isLeft = String(bk.id) === leftId;
                  const isRight = String(bk.id) === rightId;
                  return (
                    <tr
                      key={bk.id}
                      className={`hover:bg-slate-50 dark:hover:bg-slate-800/30 ${
                        isLeft || isRight ? 'bg-cyan-50/40 dark:bg-cyan-500/5' : ''
                      }`}
                    >
                      <td className="whitespace-nowrap px-4 py-2">
                        <span className="font-mono font-bold text-slate-900 dark:text-white">#{bk.id}</span>
                        <div className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
                          {new Date(bk.created_at).toLocaleString('tr-TR')}
                        </div>
                      </td>
                      <td className="px-4 py-2">
                        <span className={`inline-block rounded-full border px-2 py-0.5 text-[10px] font-medium ${trg.cls}`}>
                          {trg.label}
                        </span>
                      </td>
                      <td className="px-4 py-2 text-slate-700 dark:text-slate-300">@{bk.created_by}</td>
                      <td className="max-w-xs truncate px-4 py-2 text-slate-600 dark:text-slate-300" title={bk.note}>
                        {bk.note || <span className="text-slate-400">—</span>}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {bk.line_count} satır • {bk.config_hash.slice(0, 8)}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2 text-center">
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => setLeftId(String(bk.id))}
                            className={`rounded px-2 py-0.5 text-[10px] font-semibold transition ${
                              isLeft
                                ? 'bg-amber-500 text-white shadow-xs'
                                : 'border border-slate-300 bg-white text-slate-600 hover:border-amber-400 hover:text-amber-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400'
                            }`}
                          >
                            Eski
                          </button>
                          <button
                            type="button"
                            onClick={() => setRightId(String(bk.id))}
                            className={`rounded px-2 py-0.5 text-[10px] font-semibold transition ${
                              isRight
                                ? 'bg-cyan-600 text-white shadow-xs'
                                : 'border border-slate-300 bg-white text-slate-600 hover:border-cyan-400 hover:text-cyan-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400'
                            }`}
                          >
                            Yeni
                          </button>
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-2 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            onClick={() => downloadFile(`/api/backups/${bk.id}/download`, `${hostname}_backup_${bk.id}.cfg`)}
                            title=".cfg İndir"
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:border-cyan-400 hover:text-cyan-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:border-cyan-500/40 dark:hover:text-cyan-300"
                          >
                            <Download className="h-3 w-3" /> İndir
                          </button>
                          {canManage && (
                            <button
                              onClick={() => handleDeleteBackup(bk)}
                              title="Sil"
                              className="rounded-lg border border-slate-300 bg-white p-1 text-slate-500 hover:border-rose-300 hover:text-rose-600 dark:border-slate-700 dark:bg-transparent dark:text-slate-400 dark:hover:border-rose-500/40 dark:hover:text-rose-400"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Side-by-Side Colorized Diff Viewer — always immediately visible right below */}
      {backups.length >= 2 && (
        <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <div className="flex items-center gap-2">
              <GitCompare className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                Konfigürasyon Karşılaştırma (Diff Görüntüleyici)
              </h3>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              <select
                value={leftId}
                onChange={(e) => setLeftId(e.target.value)}
                className="rounded-lg border border-amber-300 bg-amber-50/50 px-2.5 py-1.5 text-xs text-slate-800 dark:border-amber-500/40 dark:bg-slate-950 dark:text-slate-200"
              >
                {backups.map((b) => (
                  <option key={b.id} value={String(b.id)}>
                    Eski: #{b.id} ({new Date(b.created_at).toLocaleString('tr-TR')})
                  </option>
                ))}
              </select>
              <span className="text-slate-400">vs</span>
              <select
                value={rightId}
                onChange={(e) => setRightId(e.target.value)}
                className="rounded-lg border border-cyan-300 bg-cyan-50/50 px-2.5 py-1.5 text-xs text-slate-800 dark:border-cyan-500/40 dark:bg-slate-950 dark:text-slate-200"
              >
                {backups.map((b) => (
                  <option key={b.id} value={String(b.id)}>
                    Yeni: #{b.id} ({new Date(b.created_at).toLocaleString('tr-TR')})
                  </option>
                ))}
              </select>

              <label className="ml-2 flex cursor-pointer items-center gap-1.5 text-xs text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={onlyChanges}
                  onChange={(e) => setOnlyChanges(e.target.checked)}
                  className="accent-cyan-600 dark:accent-cyan-500"
                />
                Sadece farkları göster
              </label>
            </div>
          </div>

          {diffLoading ? (
            <div className="py-10 text-center text-xs text-slate-500">Farklar hesaplanıyor...</div>
          ) : diff ? (
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-5 py-2.5 text-xs dark:border-slate-800 dark:bg-slate-950/60">
                <div className="flex items-center gap-3">
                  {diff.identical ? (
                    <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-700 dark:text-emerald-400">
                      <CheckCircle2 className="h-4 w-4" /> İki yedek birebir aynı (fark yok).
                    </span>
                  ) : (
                    <>
                      <span className="rounded bg-emerald-100 px-2 py-0.5 font-mono font-semibold text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300">
                        +{diff.added_lines} eklenen
                      </span>
                      <span className="rounded bg-rose-100 px-2 py-0.5 font-mono font-semibold text-rose-800 dark:bg-rose-500/20 dark:text-rose-300">
                        -{diff.removed_lines} silinen
                      </span>
                    </>
                  )}
                </div>

                {diff.masked && (
                  <span className="inline-flex items-center gap-1 text-[11px] text-amber-700 dark:text-amber-300">
                    <EyeOff className="h-3.5 w-3.5" /> Parolalar maskelendi
                  </span>
                )}
              </div>

              {!diff.identical && (
                <div className="max-h-[460px] overflow-auto bg-slate-950 font-mono text-[11px] leading-5">
                  <table className="w-full border-collapse">
                    <tbody>
                      {visibleRows.map((row, idx) => {
                        const leftBg =
                          row.kind === 'removed' || row.kind === 'changed'
                            ? 'bg-rose-500/15 text-rose-200'
                            : 'text-slate-400';
                        const rightBg =
                          row.kind === 'added' || row.kind === 'changed'
                            ? 'bg-emerald-500/15 text-emerald-200'
                            : 'text-slate-400';

                        return (
                          <tr key={idx} className="border-b border-slate-900/80">
                            <td className={`w-10 select-none border-r border-slate-800 px-2 text-right text-slate-600 ${leftBg}`}>
                              {row.left_line_no ?? ''}
                            </td>
                            <td className={`w-1/2 whitespace-pre-wrap break-all border-r border-slate-800 px-3 py-0.5 ${leftBg}`}>
                              {row.kind === 'removed' || row.kind === 'changed' ? `- ${row.left_text}` : row.left_text}
                            </td>
                            <td className={`w-10 select-none border-r border-slate-800 px-2 text-right text-slate-600 ${rightBg}`}>
                              {row.right_line_no ?? ''}
                            </td>
                            <td className={`w-1/2 whitespace-pre-wrap break-all px-3 py-0.5 ${rightBg}`}>
                              {row.kind === 'added' || row.kind === 'changed' ? `+ ${row.right_text}` : row.right_text}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          ) : null}
        </div>
      )}
    </div>
  );
};
