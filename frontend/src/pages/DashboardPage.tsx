import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bell,
  CheckCircle2,
  Cpu,
  MapPin,
  Server,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type { DashboardSummary } from '../types';
import { StatusBadge } from '../components/StatusBadge';

export const DashboardPage: React.FC = () => {
  const [data, setData] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiRequest<DashboardSummary>('/api/dashboard/summary')
      .then(setData)
      .finally(() => setLoading(false));
  }, []);

  if (loading || !data) {
    return (
      <div className="space-y-6 animate-pulse">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-2">
            <div className="h-7 w-56 rounded-lg bg-slate-200 dark:bg-slate-800" />
            <div className="h-4 w-80 rounded bg-slate-200/70 dark:bg-slate-800/70" />
          </div>
          <div className="h-10 w-44 rounded-xl bg-slate-200 dark:bg-slate-800" />
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {Array.from({ length: 4 }).map((_, idx) => (
            <div
              key={idx}
              className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
            >
              <div className="flex items-start justify-between">
                <div className="space-y-3">
                  <div className="h-3.5 w-28 rounded bg-slate-200 dark:bg-slate-800" />
                  <div className="h-8 w-14 rounded-lg bg-slate-200 dark:bg-slate-800" />
                </div>
                <div className="h-10 w-10 rounded-xl bg-slate-200 dark:bg-slate-800" />
              </div>
              <div className="mt-4 h-3 w-36 rounded bg-slate-200/70 dark:bg-slate-800/70" />
            </div>
          ))}
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
            <div className="h-4 w-40 rounded bg-slate-200 dark:bg-slate-800" />
            {Array.from({ length: 4 }).map((_, idx) => (
              <div key={idx} className="space-y-2">
                <div className="flex justify-between">
                  <div className="h-3 w-28 rounded bg-slate-200 dark:bg-slate-800" />
                  <div className="h-3 w-16 rounded bg-slate-200 dark:bg-slate-800" />
                </div>
                <div className="h-2 w-full rounded-full bg-slate-200 dark:bg-slate-800" />
              </div>
            ))}
          </div>
          <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70 lg:col-span-2">
            <div className="h-4 w-52 rounded bg-slate-200 dark:bg-slate-800" />
            {Array.from({ length: 5 }).map((_, idx) => (
              <div
                key={idx}
                className="flex items-center justify-between gap-4 border-t border-slate-100 py-3 dark:border-slate-800/70"
              >
                <div className="space-y-2 flex-1">
                  <div className="h-3.5 w-44 rounded bg-slate-200 dark:bg-slate-800" />
                  <div className="h-3 w-3/4 rounded bg-slate-200/70 dark:bg-slate-800/70" />
                </div>
                <div className="h-6 w-16 rounded bg-slate-200 dark:bg-slate-800" />
              </div>
            ))}
          </div>
        </div>
      </div>
    );
  }

  const kpis = [
    {
      label: 'Toplam Cisco Cihaz',
      value: data.kpis.total_devices,
      sub: `${data.kpis.online_devices} çevrimiçi`,
      icon: Server,
      accent:
        'text-cyan-600 bg-cyan-50 border-cyan-200 dark:text-cyan-400 dark:bg-cyan-500/10 dark:border-cyan-500/20',
    },
    {
      label: 'Çevrimdışı Cihaz',
      value: data.kpis.offline_devices,
      sub: data.kpis.offline_devices > 0 ? 'İnceleme gerekiyor' : 'Tüm cihazlar erişilebilir',
      icon: AlertTriangle,
      accent:
        data.kpis.offline_devices > 0
          ? 'text-rose-600 bg-rose-50 border-rose-200 dark:text-rose-400 dark:bg-rose-500/10 dark:border-rose-500/20'
          : 'text-emerald-600 bg-emerald-50 border-emerald-200 dark:text-emerald-400 dark:bg-emerald-500/10 dark:border-emerald-500/20',
    },
    {
      label: 'Korumalı Portlar',
      value: data.kpis.protected_ports,
      sub: 'Uplink & Kritik Sunucu koruması',
      icon: Shield,
      accent:
        'text-indigo-600 bg-indigo-50 border-indigo-200 dark:text-indigo-400 dark:bg-indigo-500/10 dark:border-indigo-500/20',
    },
    {
      label: 'Son 24 Saat İşlem',
      value: data.kpis.changes_24h,
      sub: `${data.kpis.blocked_24h} engellenen • ${data.kpis.failed_logins_24h} hatalı giriş`,
      icon: Activity,
      accent:
        'text-amber-600 bg-amber-50 border-amber-200 dark:text-amber-400 dark:bg-amber-500/10 dark:border-amber-500/20',
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Ağ Operasyon Merkezi</h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Kurumsal Cisco envanter durumu, koruma metrikleri ve canlı denetim akışı
          </p>
        </div>
        <Link
          to="/devices"
          className="inline-flex items-center gap-2 rounded-xl bg-cyan-600 px-4 py-2.5 text-xs font-semibold text-white shadow-lg shadow-cyan-600/20 transition hover:bg-cyan-500"
        >
          Cihaz Envanterine Git <ArrowRight className="h-4 w-4" />
        </Link>
      </div>

      {/* Active Alerts Banner */}
      {data.kpis.active_alerts > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-300 bg-amber-50 px-5 py-3.5 text-xs text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-200">
          <div className="flex items-center gap-2.5">
            <Bell className="h-4 w-4 text-amber-600 dark:text-amber-400" />
            <span>
              Şu an onay bekleyen <strong>{data.kpis.active_alerts} aktif sağlık/erişim uyarısı</strong> bulunuyor.
            </span>
          </div>
          <Link
            to="/alerts"
            className="font-semibold text-amber-800 underline hover:text-amber-950 dark:text-amber-300 dark:hover:text-amber-100"
          >
            Uyarıları İncele →
          </Link>
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {kpis.map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div
              key={kpi.label}
              className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-slate-300 dark:border-slate-800/80 dark:bg-slate-900/70 dark:shadow-lg dark:hover:border-slate-700"
            >
              <div className="flex items-start justify-between">
                <div>
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400">{kpi.label}</div>
                  <div className="mt-2 text-3xl font-bold text-slate-900 dark:text-white">{kpi.value}</div>
                </div>
                <div className={`rounded-xl border p-2.5 ${kpi.accent}`}>
                  <Icon className="h-5 w-5" />
                </div>
              </div>
              <div className="mt-3 text-xs text-slate-500 dark:text-slate-400">{kpi.sub}</div>
            </div>
          );
        })}
      </div>

      {/* Lower Grid */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <MapPin className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> Lokasyon Bazlı Sağlık
            </h2>
          </div>
          <div className="space-y-4">
            {data.locations.map((loc) => {
              const pct = loc.total > 0 ? Math.round((loc.online / loc.total) * 100) : 0;
              return (
                <div key={loc.location} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-slate-800 dark:text-slate-200">{loc.location}</span>
                    <span className="text-slate-500 dark:text-slate-400">
                      <span className="font-semibold text-emerald-600 dark:text-emerald-400">{loc.online}</span> / {loc.total} Online
                    </span>
                  </div>
                  <div className="h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                    <div
                      className={`h-full rounded-full transition-all ${
                        pct === 100 ? 'bg-emerald-500' : pct > 0 ? 'bg-amber-500' : 'bg-rose-500'
                      }`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          {data.health_devices && data.health_devices.length > 0 && (
            <div className="mt-6 border-t border-slate-200 pt-4 dark:border-slate-800">
              <div className="mb-3 flex items-center justify-between">
                <h3 className="flex items-center gap-1.5 text-xs font-bold text-slate-900 dark:text-white">
                  <Cpu className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" /> CPU / RAM Özeti
                </h3>
                <Link to="/alerts" className="text-[11px] font-medium text-cyan-600 dark:text-cyan-400">
                  Detay →
                </Link>
              </div>
              <div className="space-y-2.5">
                {data.health_devices
                  .filter((d) => d.status !== 'offline')
                  .map((d) => (
                    <div key={d.device_id} className="flex items-center justify-between text-[11px]">
                      <span className="truncate font-mono font-semibold text-slate-700 dark:text-slate-200">
                        {d.hostname}
                      </span>
                      <div className="flex items-center gap-2 font-mono">
                        <span className={d.cpu_alert ? 'font-bold text-rose-600 dark:text-rose-400' : 'text-slate-500'}>
                          CPU %{d.cpu_percent}
                        </span>
                        <span className={d.memory_alert ? 'font-bold text-rose-600 dark:text-rose-400' : 'text-slate-500'}>
                          RAM %{d.memory_percent}
                        </span>
                      </div>
                    </div>
                  ))}
              </div>
            </div>
          )}
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70 lg:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <ShieldAlert className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> Son Kullanıcı İşlemleri (Audit Log)
            </h2>
            <Link to="/logs" className="text-xs font-medium text-cyan-600 hover:text-cyan-700 dark:text-cyan-400 dark:hover:text-cyan-300">
              Tüm Loglar →
            </Link>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800/80">
            {data.recent_audits.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-500">Henüz kayıtlı işlem yok.</div>
            ) : (
              data.recent_audits.map((log) => (
                <div key={log.id} className="flex items-start justify-between gap-4 py-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-bold text-slate-900 dark:text-white">@{log.username}</span>
                      {log.device_hostname && (
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-cyan-700 dark:bg-slate-800 dark:text-cyan-300">
                          {log.device_hostname}
                        </span>
                      )}
                      <StatusBadge status={log.status} />
                    </div>
                    <p className="mt-1 truncate text-xs text-slate-600 dark:text-slate-300">{log.summary}</p>
                  </div>
                  <div className="shrink-0 text-right text-[11px] text-slate-500">
                    <div>{new Date(log.created_at).toLocaleTimeString('tr-TR')}</div>
                    <div className="font-mono">{log.ip_address}</div>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-cyan-200 bg-cyan-50/70 px-5 py-3.5 text-xs text-slate-700 dark:border-cyan-500/20 dark:bg-cyan-500/5 dark:text-slate-300">
        <div className="flex items-center gap-2.5">
          <CheckCircle2 className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
          <span>
            Tüm cihaz şifreleri <strong>AES/Fernet Credential Vault</strong> ile şifrelenir; her port işlemi{' '}
            <strong>Dry-Run Önizleme</strong> ve <strong>3 Katmanlı Log</strong> ile denetlenir.
          </span>
        </div>
      </div>
    </div>
  );
};
