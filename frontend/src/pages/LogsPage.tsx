import React, { useCallback, useEffect, useState } from 'react';
import { Download, FileText, KeyRound, Search, Terminal, X } from 'lucide-react';
import { apiRequest, downloadFile } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import type { AuditLogItem, AuthLogItem, CommandLogItem } from '../types';
import { StatusBadge } from '../components/StatusBadge';

export const LogsPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const canExport = hasPermission('export_logs');

  const [tab, setTab] = useState<'audit' | 'auth' | 'commands'>('audit');
  const [searchQuery, setSearchQuery] = useState('');
  const [searchUser, setSearchUser] = useState('');
  const [searchDevice, setSearchDevice] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [authLogs, setAuthLogs] = useState<AuthLogItem[]>([]);
  const [commandLogs, setCommandLogs] = useState<CommandLogItem[]>([]);
  const [loading, setLoading] = useState(true);

  const fetchLogs = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (searchQuery.trim()) params.set('q', searchQuery.trim());
      if (searchUser.trim()) params.set('username', searchUser.trim());
      if (searchDevice.trim() && tab !== 'auth') params.set('device', searchDevice.trim());
      if (statusFilter && tab === 'audit') params.set('status', statusFilter);
      const qs = params.toString() ? `?${params.toString()}` : '';

      if (tab === 'audit') {
        setAuditLogs(await apiRequest<AuditLogItem[]>(`/api/logs/audit${qs}`));
      } else if (tab === 'auth') {
        setAuthLogs(await apiRequest<AuthLogItem[]>(`/api/logs/auth${qs}`));
      } else {
        setCommandLogs(await apiRequest<CommandLogItem[]>(`/api/logs/commands${qs}`));
      }
    } finally {
      setLoading(false);
    }
  }, [tab, searchQuery, searchUser, searchDevice, statusFilter]);

  useEffect(() => {
    fetchLogs();
  }, [fetchLogs]);

  const hasFilters = Boolean(searchQuery || searchUser || searchDevice || statusFilter);
  const queryPlaceholder =
    tab === 'audit'
      ? 'İşlem, özet veya hedef ara... (örn. VLAN 557, bulk)'
      : tab === 'auth'
        ? 'Olay, detay veya IP ara... (örn. 2fa, locked)'
        : 'CLI komutu veya çıktı ara... (örn. switchport, ntp)';

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            3 Katmanlı Denetim ve Loglar
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Kullanıcı değişiklikleri (Audit), oturum/2FA erişim kayıtları (Auth) ve ham Cisco CLI komut logları
          </p>
        </div>

        {canExport && (
          <div className="flex items-center gap-2">
            <button
              onClick={() => downloadFile(`/api/logs/export/${tab}?fmt=csv`, `cisco_${tab}_logs.csv`)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" /> CSV İndir
            </button>
            <button
              onClick={() => downloadFile(`/api/logs/export/${tab}?fmt=json`, `cisco_${tab}_logs.json`)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" /> JSON İndir
            </button>
          </div>
        )}
      </div>

      {/* Tabs + Filters */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
        <div className="inline-flex rounded-xl border border-slate-200 bg-slate-100 p-1 text-xs dark:border-slate-800 dark:bg-slate-950">
          <button
            onClick={() => setTab('audit')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 font-semibold transition ${
              tab === 'audit'
                ? 'bg-white text-cyan-700 shadow-sm dark:bg-cyan-500/20 dark:text-cyan-300 dark:shadow-none'
                : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            <FileText className="h-3.5 w-3.5" /> Audit Logları
          </button>
          <button
            onClick={() => setTab('auth')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 font-semibold transition ${
              tab === 'auth'
                ? 'bg-white text-cyan-700 shadow-sm dark:bg-cyan-500/20 dark:text-cyan-300 dark:shadow-none'
                : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            <KeyRound className="h-3.5 w-3.5" /> Erişim (Auth) Logları
          </button>
          <button
            onClick={() => setTab('commands')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 font-semibold transition ${
              tab === 'commands'
                ? 'bg-white text-cyan-700 shadow-sm dark:bg-cyan-500/20 dark:text-cyan-300 dark:shadow-none'
                : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            <Terminal className="h-3.5 w-3.5" /> Cihaz CLI Komut Logları
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[240px] flex-1">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-400 dark:text-slate-500" />
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={queryPlaceholder}
              className="w-full rounded-xl border border-slate-300 bg-slate-50 py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-500 dark:focus:bg-slate-950"
            />
          </div>
          <input
            value={searchUser}
            onChange={(e) => setSearchUser(e.target.value)}
            placeholder="Kullanıcı..."
            className="w-32 rounded-xl border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-500 dark:focus:bg-slate-950"
          />
          {tab !== 'auth' && (
            <input
              value={searchDevice}
              onChange={(e) => setSearchDevice(e.target.value)}
              placeholder="Cihaz hostname..."
              className="w-40 rounded-xl border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-500 dark:focus:bg-slate-950"
            />
          )}
          {tab === 'audit' && (
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="rounded-xl border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-800 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
            >
              <option value="">Tüm Durumlar</option>
              <option value="success">Başarılı</option>
              <option value="blocked">Engellendi</option>
              <option value="failed">Hatalı</option>
            </select>
          )}
          {hasFilters && (
            <button
              type="button"
              onClick={() => {
                setSearchQuery('');
                setSearchUser('');
                setSearchDevice('');
                setStatusFilter('');
              }}
              className="inline-flex items-center gap-1 rounded-xl border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              <X className="h-3.5 w-3.5" /> Temizle
            </button>
          )}
        </div>
      </div>

      {/* Table Area */}
      <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
        {loading ? (
          <div className="py-14 text-center text-xs text-slate-500 dark:text-slate-400">Log kayıtları yükleniyor...</div>
        ) : tab === 'audit' ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/70 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">Zaman</th>
                  <th className="px-4 py-3">Kullanıcı & IP</th>
                  <th className="px-4 py-3">Cihaz / Hedef</th>
                  <th className="px-4 py-3">İşlem & Özet</th>
                  <th className="px-4 py-3">Önce → Sonra</th>
                  <th className="px-4 py-3">Durum</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                {auditLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {new Date(log.created_at).toLocaleString('tr-TR')}
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-semibold text-slate-900 dark:text-white">@{log.username}</div>
                      <div className="font-mono text-[10px] text-slate-500">{log.ip_address}</div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-mono text-cyan-700 dark:text-cyan-300">{log.device_hostname || '—'}</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">{log.target}</div>
                    </td>
                    <td className="max-w-md px-4 py-3">
                      <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">{log.action}</div>
                      <div className="mt-0.5 text-slate-800 dark:text-slate-200">{log.summary}</div>
                    </td>
                    <td className="max-w-xs px-4 py-3 font-mono text-[10px]">
                      {log.before_state || log.after_state ? (
                        <div className="space-y-1">
                          {log.before_state && (
                            <div className="truncate rounded bg-rose-50 px-1.5 py-0.5 text-rose-700 dark:bg-rose-500/10 dark:text-rose-300">
                              - {log.before_state}
                            </div>
                          )}
                          {log.after_state && (
                            <div className="truncate rounded bg-emerald-50 px-1.5 py-0.5 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-300">
                              + {log.after_state}
                            </div>
                          )}
                        </div>
                      ) : (
                        <span className="text-slate-400 dark:text-slate-600">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={log.status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : tab === 'auth' ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/70 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">Zaman</th>
                  <th className="px-4 py-3">Kullanıcı</th>
                  <th className="px-4 py-3">Kaynak</th>
                  <th className="px-4 py-3">Olay</th>
                  <th className="px-4 py-3">IP Adresi</th>
                  <th className="px-4 py-3">Detay</th>
                  <th className="px-4 py-3">Sonuç</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                {authLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {new Date(log.created_at).toLocaleString('tr-TR')}
                    </td>
                    <td className="px-4 py-3 font-semibold text-slate-900 dark:text-white">@{log.username}</td>
                    <td className="px-4 py-3 uppercase text-slate-500 dark:text-slate-400">{log.auth_source}</td>
                    <td className="px-4 py-3 font-mono text-cyan-700 dark:text-cyan-300">{log.event_type}</td>
                    <td className="px-4 py-3 font-mono text-slate-500 dark:text-slate-400">{log.ip_address}</td>
                    <td className="px-4 py-3 text-slate-700 dark:text-slate-300">{log.details}</td>
                    <td className="px-4 py-3">
                      <StatusBadge status={log.success ? 'success' : 'failed'} label={log.success ? 'Başarılı' : 'Başarısız'} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {commandLogs.length === 0 ? (
              <div className="py-12 text-center text-xs text-slate-500">Henüz cihaz komut kaydı yok.</div>
            ) : (
              commandLogs.map((log) => (
                <div key={log.id} className="space-y-2 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-bold text-cyan-700 dark:text-cyan-300">{log.device_hostname}</span>
                      <span className="text-slate-500 dark:text-slate-400">@{log.username}</span>
                      <StatusBadge status={log.success ? 'success' : 'failed'} />
                      <span className="font-mono text-[11px] text-slate-500">{log.duration_ms} ms</span>
                    </div>
                    <span className="font-mono text-[11px] text-slate-500">
                      {new Date(log.created_at).toLocaleString('tr-TR')}
                    </span>
                  </div>
                  <div className="grid grid-cols-1 gap-2 lg:grid-cols-2">
                    <div>
                      <div className="mb-1 text-[10px] font-semibold uppercase text-slate-500 dark:text-slate-400">
                        Gönderilen CLI Komutları
                      </div>
                      <pre className="max-h-36 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] text-emerald-300">
                        {log.commands}
                      </pre>
                    </div>
                    <div>
                      <div className="mb-1 text-[10px] font-semibold uppercase text-slate-500 dark:text-slate-400">
                        Cihaz Çıktısı
                      </div>
                      <pre className="max-h-36 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-200">
                        {log.output || '(çıktı yok)'}
                      </pre>
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        )}
      </div>
    </div>
  );
};
