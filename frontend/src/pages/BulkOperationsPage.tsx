import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Eye,
  History,
  Layers,
  Play,
  Radio,
  Server,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import type { BulkDryRunResponse, BulkJob, DeviceItem } from '../types';
import { StatusBadge } from '../components/StatusBadge';

type TemplateType = 'create_vlan' | 'set_ntp' | 'set_syslog' | 'set_banner' | 'set_snmp' | 'custom_config';

const TEMPLATES: Array<{ id: TemplateType; label: string; desc: string }> = [
  { id: 'create_vlan', label: 'Toplu VLAN Oluştur', desc: 'Seçili tüm switchlerde aynı VLAN ID & adı tanımla' },
  { id: 'set_ntp', label: 'NTP Sunucusu', desc: 'Kurumsal zaman senkronizasyonu (ntp server)' },
  { id: 'set_syslog', label: 'Syslog / SIEM', desc: 'Merkezi log sunucusu ve trap seviyesi' },
  { id: 'set_banner', label: 'Kurumsal Banner', desc: 'Standart MOTD güvenlik uyarı metni' },
  { id: 'set_snmp', label: 'SNMP Ayarları', desc: 'Community, lokasyon ve contact güncellemesi' },
  { id: 'custom_config', label: 'Özel CLI Şablonu', desc: 'Çok satırlı global config komutları (güvenlik filtreli)' },
];

export const BulkOperationsPage: React.FC = () => {
  const [tab, setTab] = useState<'new' | 'history'>('new');
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [jobs, setJobs] = useState<BulkJob[]>([]);

  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [templateType, setTemplateType] = useState<TemplateType>('create_vlan');
  const [saveConfig, setSaveConfig] = useState(true);

  // Template parameters
  const [vlanId, setVlanId] = useState('210');
  const [vlanName, setVlanName] = useState('CORP_IOT_NEW');
  const [ntpPrimary, setNtpPrimary] = useState('10.10.1.10');
  const [ntpSecondary, setNtpSecondary] = useState('10.10.1.11');
  const [syslogIp, setSyslogIp] = useState('10.10.1.90');
  const [trapLevel, setTrapLevel] = useState('informational');
  const [bannerText, setBannerText] = useState('YETKISIZ ERISIM YASAKTIR. TUM ISLEMLER KAYIT ALTINDADIR.');
  const [snmpCommunity, setSnmpCommunity] = useState('CorpMonitorRO');
  const [snmpAccess, setSnmpAccess] = useState('RO');
  const [snmpContact, setSnmpContact] = useState('netops@corp.local');
  const [customCommands, setCustomCommands] = useState('service password-encryption\nip ssh version 2');

  const [dryRun, setDryRun] = useState<BulkDryRunResponse | null>(null);
  const [lastJob, setLastJob] = useState<BulkJob | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const inputCls =
    'w-full rounded-xl border border-slate-300 bg-slate-50 px-3 py-2 text-xs text-slate-900 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:focus:bg-slate-950';

  const loadAll = useCallback(async () => {
    const [devs, jobList] = await Promise.all([
      apiRequest<DeviceItem[]>('/api/devices'),
      apiRequest<BulkJob[]>('/api/bulk/jobs'),
    ]);
    setDevices(devs);
    setJobs(jobList);
    setSelectedIds((prev) => (prev.length > 0 ? prev : devs.filter((d) => d.status === 'online').map((d) => d.id)));
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const toggleDevice = (id: number) => {
    setDryRun(null);
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const buildParams = (): Record<string, unknown> => {
    switch (templateType) {
      case 'create_vlan':
        return { vlan_id: Number(vlanId), name: vlanName };
      case 'set_ntp':
        return { primary_ip: ntpPrimary, secondary_ip: ntpSecondary };
      case 'set_syslog':
        return { syslog_ip: syslogIp, trap_level: trapLevel };
      case 'set_banner':
        return { banner_text: bannerText };
      case 'set_snmp':
        return { community: snmpCommunity, access: snmpAccess, contact: snmpContact };
      case 'custom_config':
        return { commands: customCommands };
    }
  };

  const handleDryRun = async () => {
    if (selectedIds.length === 0) return;
    setBusy(true);
    setError(null);
    setDryRun(null);
    try {
      const res = await apiRequest<BulkDryRunResponse>('/api/bulk/dry-run', {
        method: 'POST',
        body: JSON.stringify({
          template_type: templateType,
          device_ids: selectedIds,
          params: buildParams(),
          save_config: saveConfig,
        }),
      });
      setDryRun(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Dry-Run önizlemesi alınamadı.');
    } finally {
      setBusy(false);
    }
  };

  const handleExecute = async () => {
    if (selectedIds.length === 0) return;
    setBusy(true);
    setError(null);
    setLastJob(null);
    try {
      const job = await apiRequest<BulkJob>('/api/bulk/execute', {
        method: 'POST',
        body: JSON.stringify({
          template_type: templateType,
          device_ids: selectedIds,
          params: buildParams(),
          save_config: saveConfig,
        }),
      });
      setLastJob(job);
      setJobs((prev) => [job, ...prev]);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Toplu işlem başarısız.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            <Layers className="h-6 w-6 text-cyan-600 dark:text-cyan-400" /> Toplu İşlem Motoru (Bulk Operations)
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Birden fazla Cisco switch'e aynı anda standart VLAN, NTP, Syslog, Banner, SNMP veya özel konfigürasyon uygulayın
          </p>
        </div>

        <div className="inline-flex rounded-xl border border-slate-200 bg-slate-100 p-1 text-xs dark:border-slate-800 dark:bg-slate-900">
          <button
            onClick={() => setTab('new')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-4 py-2 font-semibold transition ${
              tab === 'new'
                ? 'bg-white text-cyan-700 shadow-sm dark:bg-cyan-500/20 dark:text-cyan-300 dark:shadow-none'
                : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
            }`}
          >
            <Play className="h-3.5 w-3.5" /> Yeni Toplu İşlem
          </button>
          <button
            onClick={() => setTab('history')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-4 py-2 font-semibold transition ${
              tab === 'history'
                ? 'bg-white text-cyan-700 shadow-sm dark:bg-cyan-500/20 dark:text-cyan-300 dark:shadow-none'
                : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
            }`}
          >
            <History className="h-3.5 w-3.5" /> İşlem Geçmişi ({jobs.length})
          </button>
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-xs text-rose-700 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-200">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          {error}
        </div>
      )}

      {tab === 'new' ? (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          {/* Left: Target Devices Selection */}
          <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
            <div className="flex items-center justify-between">
              <h2 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
                <Server className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> Hedef Cihazlar ({selectedIds.length}/{devices.length})
              </h2>
              <div className="flex gap-1.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => setSelectedIds(devices.filter((d) => d.status === 'online').map((d) => d.id))}
                  className="text-cyan-600 hover:underline dark:text-cyan-400"
                >
                  Online'lar
                </button>
                <span className="text-slate-400">•</span>
                <button
                  type="button"
                  onClick={() => setSelectedIds(devices.map((d) => d.id))}
                  className="text-cyan-600 hover:underline dark:text-cyan-400"
                >
                  Tümü
                </button>
                <span className="text-slate-400">•</span>
                <button
                  type="button"
                  onClick={() => setSelectedIds([])}
                  className="text-slate-500 hover:underline"
                >
                  Temizle
                </button>
              </div>
            </div>

            <div className="space-y-2">
              {devices.map((dev) => {
                const checked = selectedIds.includes(dev.id);
                return (
                  <label
                    key={dev.id}
                    className={`flex cursor-pointer items-center justify-between gap-3 rounded-xl border p-3 transition ${
                      checked
                        ? 'border-cyan-400 bg-cyan-50/70 dark:border-cyan-500/50 dark:bg-cyan-500/10'
                        : 'border-slate-200 bg-slate-50/60 hover:bg-slate-100/70 dark:border-slate-800 dark:bg-slate-950/60 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center gap-2.5">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleDevice(dev.id)}
                        className="h-4 w-4 accent-cyan-600 dark:accent-cyan-500"
                      />
                      <div>
                        <div className="text-xs font-bold text-slate-900 dark:text-white">{dev.hostname}</div>
                        <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {dev.ip_address} • {dev.location}
                        </div>
                      </div>
                    </div>
                    <StatusBadge status={dev.status} />
                  </label>
                );
              })}
            </div>
          </div>

          {/* Right: Template Selector + Form + Dry-Run + Live Output */}
          <div className="space-y-5 lg:col-span-2">
            {/* Template Cards */}
            <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
              <h2 className="mb-3 text-sm font-bold text-slate-900 dark:text-white">1. İşlem Şablonu Seçin</h2>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                {TEMPLATES.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => {
                      setTemplateType(t.id);
                      setDryRun(null);
                      setError(null);
                    }}
                    className={`rounded-xl border p-3 text-left transition ${
                      templateType === t.id
                        ? 'border-cyan-500 bg-cyan-50 text-cyan-900 dark:bg-cyan-500/15 dark:text-white'
                        : 'border-slate-200 bg-slate-50/70 text-slate-700 hover:border-slate-300 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300 dark:hover:border-slate-700'
                    }`}
                  >
                    <div className="text-xs font-bold">{t.label}</div>
                    <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">{t.desc}</div>
                  </button>
                ))}
              </div>
            </div>

            {/* Parameters Form */}
            <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
              <h2 className="text-sm font-bold text-slate-900 dark:text-white">2. Parametreleri Yapılandırın</h2>

              {templateType === 'create_vlan' && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">VLAN ID (2–4094)</label>
                    <input type="number" min={2} max={4094} value={vlanId} onChange={(e) => setVlanId(e.target.value)} className={inputCls} />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">VLAN Adı</label>
                    <input value={vlanName} onChange={(e) => setVlanName(e.target.value)} className={inputCls} />
                  </div>
                </div>
              )}

              {templateType === 'set_ntp' && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Birincil NTP Sunucu IP *</label>
                    <input value={ntpPrimary} onChange={(e) => setNtpPrimary(e.target.value)} className={inputCls} />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">İkincil NTP Sunucu IP (opsiyonel)</label>
                    <input value={ntpSecondary} onChange={(e) => setNtpSecondary(e.target.value)} className={inputCls} />
                  </div>
                </div>
              )}

              {templateType === 'set_syslog' && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Syslog Sunucu IP *</label>
                    <input value={syslogIp} onChange={(e) => setSyslogIp(e.target.value)} className={inputCls} />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Trap Seviyesi</label>
                    <select value={trapLevel} onChange={(e) => setTrapLevel(e.target.value)} className={inputCls}>
                      <option value="informational">informational</option>
                      <option value="notifications">notifications</option>
                      <option value="warnings">warnings</option>
                      <option value="errors">errors</option>
                    </select>
                  </div>
                </div>
              )}

              {templateType === 'set_banner' && (
                <div>
                  <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">MOTD Banner Metni</label>
                  <textarea rows={3} value={bannerText} onChange={(e) => setBannerText(e.target.value)} className={inputCls} />
                </div>
              )}

              {templateType === 'set_snmp' && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div>
                    <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">SNMP Community</label>
                    <input value={snmpCommunity} onChange={(e) => setSnmpCommunity(e.target.value)} className={inputCls} />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Yetki</label>
                    <select value={snmpAccess} onChange={(e) => setSnmpAccess(e.target.value)} className={inputCls}>
                      <option value="RO">Read-Only (RO)</option>
                      <option value="RW">Read-Write (RW)</option>
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Contact E-posta</label>
                    <input value={snmpContact} onChange={(e) => setSnmpContact(e.target.value)} className={inputCls} />
                  </div>
                </div>
              )}

              {templateType === 'custom_config' && (
                <div>
                  <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">
                    Cisco Global Configuration Komutları (satır satır — <code>reload/erase/format</code> güvenlik filtresiyle engellenir)
                  </label>
                  <textarea
                    rows={4}
                    value={customCommands}
                    onChange={(e) => setCustomCommands(e.target.value)}
                    className={`${inputCls} font-mono`}
                  />
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-4 dark:border-slate-800">
                <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={saveConfig}
                    onChange={(e) => setSaveConfig(e.target.checked)}
                    className="accent-cyan-600 dark:accent-cyan-500"
                  />
                  Her cihazda işlem sonrası <code className="text-cyan-700 dark:text-cyan-300">write memory</code> uygula
                </label>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={busy || selectedIds.length === 0}
                    onClick={handleDryRun}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-300 bg-cyan-50 px-4 py-2 text-xs font-semibold text-cyan-700 hover:bg-cyan-100 disabled:opacity-50 dark:border-cyan-500/40 dark:bg-cyan-500/10 dark:text-cyan-300 dark:hover:bg-cyan-500/20"
                  >
                    <Eye className="h-3.5 w-3.5" /> CLI Önizle (Dry-Run)
                  </button>
                  <button
                    type="button"
                    disabled={busy || selectedIds.length === 0 || (dryRun !== null && !dryRun.allowed)}
                    onClick={handleExecute}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 px-5 py-2 text-xs font-semibold text-white shadow-lg shadow-cyan-600/20 hover:bg-cyan-500 disabled:opacity-50"
                  >
                    <Play className="h-3.5 w-3.5" /> {busy ? 'Yürütülüyor...' : `${selectedIds.length} Cihaza Uygula`}
                  </button>
                </div>
              </div>
            </div>

            {/* Dry-Run Preview */}
            {dryRun && (
              <div className="space-y-3 rounded-2xl border border-cyan-300 bg-cyan-50/50 p-5 dark:border-cyan-500/30 dark:bg-slate-900">
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-2 text-xs font-bold text-cyan-800 dark:text-cyan-300">
                    <Terminal className="h-4 w-4" /> Dry-Run Önizleme: {dryRun.title}
                  </span>
                </div>

                {!dryRun.allowed ? (
                  <div className="flex items-center gap-2 rounded-xl border border-rose-300 bg-rose-50 p-3 text-xs font-semibold text-rose-700 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-300">
                    <ShieldAlert className="h-4 w-4 shrink-0" /> {dryRun.blocked_reason}
                  </div>
                ) : (
                  <>
                    <pre className="rounded-xl bg-slate-950 p-3 font-mono text-xs text-emerald-300">
                      {dryRun.commands.join('\n')}
                    </pre>
                    <div className="flex flex-wrap gap-2">
                      {dryRun.targets.map((t) => (
                        <span
                          key={t.device_id}
                          className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-medium ${
                            t.will_skip
                              ? 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300'
                              : 'border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300'
                          }`}
                        >
                          {t.hostname} {t.will_skip ? '(Atlanacak - Offline)' : '(Uygulanacak)'}
                        </span>
                      ))}
                    </div>
                  </>
                )}
              </div>
            )}

            {/* Execution Result */}
            {lastJob && (
              <div className="space-y-3 rounded-2xl border border-emerald-300 bg-white p-5 shadow-sm dark:border-emerald-500/30 dark:bg-slate-900/80">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-sm font-bold text-emerald-700 dark:text-emerald-300">
                    <CheckCircle2 className="h-4 w-4" /> Toplu İşlem #{lastJob.id} Tamamlandı — {lastJob.title}
                  </div>
                  <div className="flex items-center gap-2 text-xs">
                    <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                      {lastJob.succeeded_count} Başarılı
                    </span>
                    <span className="text-amber-600 dark:text-amber-400">{lastJob.skipped_count} Atlandı</span>
                    <span className="text-rose-600 dark:text-rose-400">{lastJob.failed_count} Hatalı</span>
                  </div>
                </div>

                <div className="space-y-2">
                  {lastJob.items.map((item) => (
                    <div
                      key={item.id}
                      className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60"
                    >
                      <div className="flex items-center justify-between text-xs">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-bold text-slate-900 dark:text-white">
                            {item.device_hostname}
                          </span>
                          <span className="font-mono text-slate-500">{item.device_ip}</span>
                          <StatusBadge
                            status={item.status === 'skipped' ? 'blocked' : item.status}
                            label={item.status === 'skipped' ? 'Atlandı' : item.status}
                          />
                        </div>
                        <span className="font-mono text-[11px] text-slate-500">{item.duration_ms} ms</span>
                      </div>
                      <pre className="mt-2 max-h-28 overflow-auto rounded-lg bg-slate-950 p-2 font-mono text-[11px] text-slate-200">
                        {item.output}
                      </pre>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      ) : (
        /* History Tab */
        <div className="space-y-4">
          {jobs.length === 0 ? (
            <div className="rounded-2xl border border-slate-200 bg-white py-14 text-center text-xs text-slate-500 dark:border-slate-800 dark:bg-slate-900/70">
              Henüz çalıştırılmış toplu işlem bulunmuyor.
            </div>
          ) : (
            jobs.map((job) => (
              <div
                key={job.id}
                className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <span className="font-mono text-xs font-bold text-cyan-700 dark:text-cyan-300">#{job.id}</span>
                    <span className="text-sm font-bold text-slate-900 dark:text-white">{job.title}</span>
                    <StatusBadge
                      status={job.status === 'completed' ? 'success' : job.status === 'partial' ? 'blocked' : 'failed'}
                    />
                  </div>
                  <div className="flex items-center gap-3 text-xs text-slate-500">
                    <span>@{job.created_by}</span>
                    <span className="flex items-center gap-1 font-mono">
                      <Clock className="h-3.5 w-3.5" /> {new Date(job.created_at).toLocaleString('tr-TR')}
                    </span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 text-xs">
                  {job.items.map((it) => (
                    <span
                      key={it.id}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 dark:border-slate-800 dark:bg-slate-950"
                    >
                      <Radio className="h-3 w-3 text-cyan-500" />
                      <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                        {it.device_hostname}
                      </span>
                      <StatusBadge
                        status={it.status === 'skipped' ? 'blocked' : it.status}
                        label={it.status}
                      />
                    </span>
                  ))}
                </div>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
};
