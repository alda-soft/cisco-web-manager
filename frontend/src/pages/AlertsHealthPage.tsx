import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  Bell,
  CheckCircle2,
  Cpu,
  HardDrive,
  RefreshCw,
  Thermometer,
  Zap,
} from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import type { AlertEventItem, HealthOverviewResponse } from '../types';
import { StatusBadge } from '../components/StatusBadge';

export const AlertsHealthPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const canManage = hasPermission('manage_alerts');

  const [health, setHealth] = useState<HealthOverviewResponse | null>(null);
  const [alerts, setAlerts] = useState<AlertEventItem[]>([]);
  const [showAllAlerts, setShowAllAlerts] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [h, a] = await Promise.all([
        apiRequest<HealthOverviewResponse>('/api/alerts/health-overview'),
        apiRequest<AlertEventItem[]>(`/api/alerts?only_active=${!showAllAlerts}`),
      ]);
      setHealth(h);
      setAlerts(a);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Veriler alınamadı.');
    } finally {
      setLoading(false);
    }
  }, [showAllAlerts]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleScanNow = async () => {
    setScanning(true);
    setNotice(null);
    setError(null);
    try {
      const res = await apiRequest<HealthOverviewResponse>('/api/alerts/scan-health', { method: 'POST' });
      setHealth(res);
      setNotice(
        `Sağlık & Config Drift taraması tamamlandı (${res.devices.length} cihaz kontrol edildi, ${res.new_alerts_created} yeni uyarı oluştu).`
      );
      const a = await apiRequest<AlertEventItem[]>(`/api/alerts?only_active=${!showAllAlerts}`);
      setAlerts(a);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Tarama başarısız.');
    } finally {
      setScanning(false);
    }
  };

  const handleAcknowledge = async (alert: AlertEventItem) => {
    try {
      await apiRequest(`/api/alerts/${alert.id}/acknowledge`, { method: 'POST' });
      setNotice(`Uyarı onaylandı: ${alert.title}`);
      loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Onaylanamadı.');
    }
  };

  const barColor = (val: number, threshold: number) =>
    val >= threshold ? 'bg-rose-500' : val >= threshold - 15 ? 'bg-amber-500' : 'bg-emerald-500';

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            <Activity className="h-6 w-6 text-cyan-600 dark:text-cyan-400" /> Sağlık İzleme (CPU / RAM) & Uyarılar
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Cihaz kaynak kullanımı, Config Drift tespiti ve Microsoft Teams / Slack / E-posta uyarı akışı
          </p>
        </div>

        {canManage && (
          <button
            onClick={handleScanNow}
            disabled={scanning}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-600 px-4 py-2.5 text-xs font-semibold text-white shadow-lg shadow-cyan-600/20 hover:bg-cyan-500 disabled:opacity-50"
          >
            <RefreshCw className={`h-4 w-4 ${scanning ? 'animate-spin' : ''}`} />
            {scanning ? 'Taranıyor...' : 'Şimdi Sağlık & Drift Tara'}
          </button>
        )}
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

      {/* Per-Device Health Grid */}
      <div>
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-bold text-slate-900 dark:text-white">
            Canlı Cihaz Sağlık Metrikleri
            {health && (
              <span className="ml-2 text-xs font-normal text-slate-500">
                (Eşikler: CPU %{health.cpu_threshold} • RAM %{health.memory_threshold})
              </span>
            )}
          </h2>
        </div>

        {loading && !health ? (
          <div className="py-12 text-center text-xs text-slate-500">Sağlık metrikleri toplanıyor...</div>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {health?.devices.map((dev) => (
              <div
                key={dev.device_id}
                className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <Link
                        to={`/devices/${dev.device_id}`}
                        className="text-sm font-bold text-slate-900 hover:text-cyan-600 dark:text-white dark:hover:text-cyan-300"
                      >
                        {dev.hostname}
                      </Link>
                      <StatusBadge status={dev.status} />
                      {dev.config_drift && (
                        <span className="rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 text-[10px] font-semibold text-amber-800 dark:border-amber-500/40 dark:bg-amber-500/15 dark:text-amber-300">
                          Config Drift
                        </span>
                      )}
                    </div>
                    <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                      {dev.ip_address} • {dev.model} • {dev.location}
                    </div>
                  </div>
                  <div className="text-right text-[11px] text-slate-500">
                    <div>Uptime</div>
                    <div className="font-mono font-semibold text-slate-700 dark:text-slate-300">{dev.uptime}</div>
                  </div>
                </div>

                {dev.status === 'offline' ? (
                  <div className="mt-4 rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs text-rose-700 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-300">
                    Cihaz erişilemiyor — sağlık metrikleri alınamıyor.
                  </div>
                ) : (
                  <div className="mt-4 space-y-3">
                    {/* CPU */}
                    <div>
                      <div className="mb-1 flex items-center justify-between text-xs">
                        <span className="flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
                          <Cpu className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" /> CPU Kullanımı
                        </span>
                        <span
                          className={`font-mono font-bold ${
                            dev.cpu_alert ? 'text-rose-600 dark:text-rose-400' : 'text-slate-800 dark:text-slate-200'
                          }`}
                        >
                          %{dev.cpu_percent}
                        </span>
                      </div>
                      <div className="h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                        <div
                          className={`h-full rounded-full ${barColor(dev.cpu_percent, health.cpu_threshold)}`}
                          style={{ width: `${dev.cpu_percent}%` }}
                        />
                      </div>
                    </div>

                    {/* Memory */}
                    <div>
                      <div className="mb-1 flex items-center justify-between text-xs">
                        <span className="flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
                          <HardDrive className="h-3.5 w-3.5 text-indigo-600 dark:text-indigo-400" /> RAM / Bellek
                        </span>
                        <span
                          className={`font-mono font-bold ${
                            dev.memory_alert ? 'text-rose-600 dark:text-rose-400' : 'text-slate-800 dark:text-slate-200'
                          }`}
                        >
                          %{dev.memory_percent}
                        </span>
                      </div>
                      <div className="h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                        <div
                          className={`h-full rounded-full ${barColor(dev.memory_percent, health.memory_threshold)}`}
                          style={{ width: `${dev.memory_percent}%` }}
                        />
                      </div>
                    </div>

                    {/* Bottom Pills */}
                    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-2.5 text-[11px] text-slate-600 dark:border-slate-800 dark:text-slate-400">
                      <span>
                        Aktif Port: <strong className="text-slate-900 dark:text-white">{dev.interfaces_up}</strong> /{' '}
                        {dev.interfaces_total}
                      </span>
                      <span className="inline-flex items-center gap-1">
                        <Zap className="h-3 w-3 text-amber-500" /> PoE: {dev.poe_used_watts}W / {dev.poe_budget_watts}W
                      </span>
                      <span className="inline-flex items-center gap-1">
                        <Thermometer className="h-3 w-3 text-cyan-500" /> {dev.temperature_c}°C
                      </span>
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Alerts Feed */}
      <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <h2 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
            <Bell className="h-4 w-4 text-amber-500" /> Uyarı Akışı ({alerts.length})
          </h2>
          <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
            <input
              type="checkbox"
              checked={showAllAlerts}
              onChange={(e) => setShowAllAlerts(e.target.checked)}
              className="accent-cyan-600 dark:accent-cyan-500"
            />
            Onaylanmış (Acknowledged) uyarıları da göster
          </label>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {alerts.length === 0 ? (
            <div className="py-12 text-center text-xs text-slate-500">
              <CheckCircle2 className="mx-auto mb-2 h-6 w-6 text-emerald-500" />
              Aktif uyarı bulunmuyor — sistem sağlıklı.
            </div>
          ) : (
            alerts.map((al) => (
              <div key={al.id} className="flex flex-wrap items-start justify-between gap-4 p-4">
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <AlertTriangle
                      className={`h-4 w-4 shrink-0 ${
                        al.severity === 'critical' ? 'text-rose-500' : 'text-amber-500'
                      }`}
                    />
                    <span className="text-sm font-bold text-slate-900 dark:text-white">{al.title}</span>
                    <StatusBadge
                      status={al.severity === 'critical' ? 'offline' : 'blocked'}
                      label={al.severity.toUpperCase()}
                    />
                    {al.notified_channels && (
                      <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-[10px] text-slate-600 dark:bg-slate-800 dark:text-slate-400">
                        Kanal: {al.notified_channels}
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-300">{al.message}</p>
                  <div className="font-mono text-[11px] text-slate-500">
                    {new Date(al.created_at).toLocaleString('tr-TR')}
                    {al.is_acknowledged && ` • Onaylayan: @${al.acknowledged_by}`}
                  </div>
                </div>

                {!al.is_acknowledged && canManage && (
                  <button
                    onClick={() => handleAcknowledge(al)}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-xs font-semibold text-emerald-700 hover:bg-emerald-100 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-300 dark:hover:bg-emerald-500/20"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" /> Onayla (Ack)
                  </button>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
