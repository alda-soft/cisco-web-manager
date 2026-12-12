import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ClipboardCheck,
  Download,
  RefreshCw,
  Send,
  SlidersHorizontal,
  X,
  XCircle,
} from 'lucide-react';
import { apiRequest, downloadFile } from '../lib/api';
import { useAuth } from '../context/AuthContext';

interface RuleCheck {
  rule_id: string;
  title: string;
  category: string;
  severity: string;
  passed: boolean;
  detail: string;
  remediation: string[];
}

interface ComplianceDevice {
  device_id: number;
  hostname: string;
  ip_address: string;
  model: string;
  location: string;
  status: string;
  score: number;
  passed_count: number;
  failed_count: number;
  config_source: string;
  checks: RuleCheck[];
  remediation_commands: string[];
  error: string | null;
}

interface RuleSummary {
  rule_id: string;
  title: string;
  category: string;
  severity: string;
  passed_devices: number;
  failed_devices: number;
}

interface ComplianceAuditResp {
  fleet_score: number;
  total_devices: number;
  evaluated_devices: number;
  compliant_devices: number;
  critical_failures: number;
  high_failures: number;
  locations: string[];
  rule_summary: RuleSummary[];
  devices: ComplianceDevice[];
  config: {
    ntp_server: string;
    syslog_server: string;
    disabled_rules: string[];
  };
}

interface RuleMeta {
  id: string;
  title: string;
  category: string;
  severity: string;
  description: string;
  enabled: boolean;
}

export const CompliancePage: React.FC = () => {
  const { user, hasPermission } = useAuth();
  const [data, setData] = useState<ComplianceAuditResp | null>(null);
  const [locationFilter, setLocationFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [expanded, setExpanded] = useState<Record<number, boolean>>({});
  const [error, setError] = useState('');
  const [toast, setToast] = useState('');

  // Remediation -> 4-Eyes Approval Modal
  const [remedTarget, setRemedTarget] = useState<ComplianceDevice | null>(null);
  const [remedJustif, setRemedJustif] = useState('');
  const [submittingRemed, setSubmittingRemed] = useState(false);

  // Rules config modal
  const [rulesModalOpen, setRulesModalOpen] = useState(false);
  const [allRules, setAllRules] = useState<RuleMeta[]>([]);
  const [ntpServer, setNtpServer] = useState('10.10.1.10');
  const [syslogServer, setSyslogServer] = useState('10.10.1.20');
  const [savingRules, setSavingRules] = useState(false);

  const loadAudit = async (forceRefresh = false) => {
    try {
      if (forceRefresh) setRefreshing(true);
      else setLoading(true);
      setError('');
      const q = new URLSearchParams();
      if (locationFilter) q.set('location', locationFilter);
      if (forceRefresh) q.set('refresh', 'true');
      const qs = q.toString() ? `?${q.toString()}` : '';
      const res = await apiRequest<ComplianceAuditResp>(`/api/compliance/audit${qs}`);
      setData(res);
    } catch (err: any) {
      setError(err?.message || 'Uyumluluk denetimi yüklenemedi.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadAudit(false);
  }, [locationFilter]);

  const openRulesModal = async () => {
    try {
      const res = await apiRequest<{ ntp_server: string; syslog_server: string; rules: RuleMeta[] }>('/api/compliance/rules');
      setAllRules(res.rules);
      setNtpServer(res.ntp_server);
      setSyslogServer(res.syslog_server);
      setRulesModalOpen(true);
    } catch (err: any) {
      setError(err?.message || 'Kurallar yüklenemedi.');
    }
  };

  const saveRulesConfig = async () => {
    try {
      setSavingRules(true);
      const disabled_rules = allRules.filter((r) => !r.enabled).map((r) => r.id);
      await apiRequest('/api/compliance/rules', {
        method: 'PUT',
        body: JSON.stringify({ ntp_server: ntpServer, syslog_server: syslogServer, disabled_rules }),
      });
      setRulesModalOpen(false);
      setToast('Uyumluluk kuralları güncellendi.');
      await loadAudit(true);
    } catch (err: any) {
      setError(err?.message || 'Kurallar kaydedilemedi.');
    } finally {
      setSavingRules(false);
    }
  };

  const submitRemediationApproval = async () => {
    if (!remedTarget || remedTarget.remediation_commands.length === 0) return;
    try {
      setSubmittingRemed(true);
      const res = await apiRequest<{ id: number }>('/api/approvals', {
        method: 'POST',
        body: JSON.stringify({
          title: `Güvenlik Uyumluluk Düzeltmesi — ${remedTarget.hostname}`,
          change_type: 'compliance_remediation',
          risk_level: remedTarget.checks.some((c) => !c.passed && c.severity === 'critical') ? 'high' : 'medium',
          device_ids: [remedTarget.device_id],
          commands: remedTarget.remediation_commands,
          save_config: true,
          justification:
            remedJustif.trim() ||
            `Golden Config denetiminde tespit edilen ${remedTarget.failed_count} eksik güvenlik kuralının giderilmesi.`,
        }),
      });
      setRemedTarget(null);
      setRemedJustif('');
      setToast(`CHG#${res.id} numaralı 4-Göz onay talebi oluşturuldu! Onay Kuyruğu'ndan takip edebilirsiniz.`);
    } catch (err: any) {
      setError(err?.message || 'Onay talebi oluşturulamadı.');
    } finally {
      setSubmittingRemed(false);
    }
  };

  const sevBadge = (sev: string) => {
    if (sev === 'critical') return 'bg-rose-100 text-rose-700 dark:bg-rose-500/20 dark:text-rose-300';
    if (sev === 'high') return 'bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300';
    if (sev === 'medium') return 'bg-cyan-100 text-cyan-800 dark:bg-cyan-500/20 dark:text-cyan-300';
    return 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300';
  };

  const scoreColor = (score: number) => {
    if (score >= 90) return 'text-emerald-600 dark:text-emerald-400';
    if (score >= 70) return 'text-amber-600 dark:text-amber-400';
    return 'text-rose-600 dark:text-rose-400';
  };

  const canCreateApproval = user && user.role !== 'read_only';

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Güvenlik & Golden Config Uyumluluk Denetimi
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Kurumsal Cisco güvenlik standartlarına göre otomatik denetim, puanlama ve 4-Göz onaylı düzeltme
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={locationFilter}
            onChange={(e) => setLocationFilter(e.target.value)}
            className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-sm text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
          >
            <option value="">Tüm Lokasyonlar</option>
            {(data?.locations || []).map((loc) => (
              <option key={loc} value={loc}>
                {loc}
              </option>
            ))}
          </select>

          {hasPermission('manage_settings') && (
            <button
              onClick={openRulesModal}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <SlidersHorizontal className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
              Kuralları Yönet
            </button>
          )}

          <button
            onClick={() =>
              downloadFile(
                `/api/compliance/export.csv${locationFilter ? `?location=${encodeURIComponent(locationFilter)}` : ''}`,
                'cisco_guvenlik_uyumluluk_raporu.csv'
              )
            }
            className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Download className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
            CSV Rapor
          </button>

          {hasPermission('manage_devices') && (
          <button
            onClick={() => loadAudit(true)}
            disabled={refreshing}
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-3.5 py-2 text-sm font-medium text-white shadow-sm transition hover:bg-cyan-700 disabled:opacity-60"
          >
            <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
            {refreshing ? 'Denetleniyor...' : 'Yeniden Tara'}
          </button>
          )}
        </div>
      </div>

      {toast && (
        <div className="flex items-center justify-between rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300">
          <span>{toast}</span>
          <div className="flex items-center gap-3">
            <Link to="/approvals" className="font-semibold underline">
              Onay Kuyruğuna Git →
            </Link>
            <button onClick={() => setToast('')}>
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-300">
          {error}
        </div>
      )}

      {loading || !data ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-24 animate-pulse rounded-xl bg-slate-200/70 dark:bg-slate-800/60" />
          ))}
        </div>
      ) : (
        <>
          {/* KPIs */}
          <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Genel Uyumluluk Skoru</div>
              <div className={`mt-1 text-3xl font-extrabold ${scoreColor(data.fleet_score)}`}>%{data.fleet_score}</div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Tam Uyumlu Cihaz (%100)</div>
              <div className="mt-1 text-2xl font-bold text-emerald-600 dark:text-emerald-400">
                {data.compliant_devices} / {data.evaluated_devices}
              </div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Kritik İhlal</div>
              <div className="mt-1 text-2xl font-bold text-rose-600 dark:text-rose-400">{data.critical_failures}</div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Yüksek Önemli İhlal</div>
              <div className="mt-1 text-2xl font-bold text-amber-600 dark:text-amber-400">{data.high_failures}</div>
            </div>
          </div>

          {/* Rule Summary Grid */}
          <div className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
            <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
              <ClipboardCheck className="h-4 w-4 text-cyan-600" />
              Golden Config Kural Özeti ({data.rule_summary.length} Aktif Kural)
            </h2>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {data.rule_summary.map((r) => {
                const total = r.passed_devices + r.failed_devices;
                const pct = total > 0 ? Math.round((r.passed_devices / total) * 100) : 100;
                return (
                  <div
                    key={r.rule_id}
                    className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-950/40"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">{r.title}</span>
                      <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${sevBadge(r.severity)}`}>
                        {r.severity}
                      </span>
                    </div>
                    <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                      <div
                        className={`h-full rounded-full ${pct === 100 ? 'bg-emerald-500' : pct >= 50 ? 'bg-amber-500' : 'bg-rose-500'}`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                    <div className="mt-1.5 flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                      <span>{r.category}</span>
                      <span>
                        <strong className="text-emerald-600 dark:text-emerald-400">{r.passed_devices}</strong> Uyumlu •{' '}
                        <strong className="text-rose-600 dark:text-rose-400">{r.failed_devices}</strong> Eksik
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Device Compliance List */}
          <div className="space-y-3">
            {data.devices.map((dev) => {
              const isOpen = !!expanded[dev.device_id];
              return (
                <div
                  key={dev.device_id}
                  className="overflow-hidden rounded-2xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/70"
                >
                  <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                    <button
                      onClick={() => setExpanded((p) => ({ ...p, [dev.device_id]: !p[dev.device_id] }))}
                      className="flex items-center gap-3 text-left"
                    >
                      {isOpen ? <ChevronDown className="h-4 w-4 text-slate-400" /> : <ChevronRight className="h-4 w-4 text-slate-400" />}
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-bold text-slate-900 dark:text-white">{dev.hostname}</span>
                          <span className="font-mono text-xs text-slate-500">{dev.ip_address}</span>
                          <span className="rounded bg-slate-100 px-2 py-0.5 text-[10px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                            {dev.config_source === 'live' ? 'Canlı Config' : dev.config_source === 'backup' ? 'Son Yedek' : 'Yok'}
                          </span>
                        </div>
                        <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                          {dev.model} • {dev.location}
                        </div>
                      </div>
                    </button>

                    <div className="flex flex-wrap items-center gap-3">
                      {!dev.error ? (
                        <>
                          <div className="text-right">
                            <div className={`text-lg font-extrabold ${scoreColor(dev.score)}`}>%{dev.score}</div>
                            <div className="text-[11px] text-slate-500">
                              {dev.passed_count} geçti / {dev.failed_count} eksik
                            </div>
                          </div>

                          {dev.failed_count > 0 && canCreateApproval && (
                            <button
                              onClick={() => {
                                setRemedTarget(dev);
                                setRemedJustif('');
                              }}
                              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-2 text-xs font-semibold text-white transition hover:bg-indigo-700"
                            >
                              <Send className="h-3.5 w-3.5" />
                              4-Göz Onayına Gönder ({dev.failed_count})
                            </button>
                          )}
                        </>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-lg bg-rose-50 px-2.5 py-1 text-xs font-medium text-rose-700 dark:bg-rose-500/15 dark:text-rose-300">
                          <AlertTriangle className="h-3.5 w-3.5" /> {dev.error}
                        </span>
                      )}
                    </div>
                  </div>

                  {isOpen && !dev.error && (
                    <div className="border-t border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-950/40">
                      <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                        {dev.checks.map((chk) => (
                          <div
                            key={chk.rule_id}
                            className={`flex items-start gap-2.5 rounded-xl border p-3 text-xs ${
                              chk.passed
                                ? 'border-emerald-200/70 bg-white dark:border-emerald-500/20 dark:bg-slate-900'
                                : 'border-rose-200 bg-rose-50/40 dark:border-rose-500/30 dark:bg-rose-950/20'
                            }`}
                          >
                            {chk.passed ? (
                              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                            ) : (
                              <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
                            )}
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-semibold text-slate-900 dark:text-white">{chk.title}</span>
                                <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${sevBadge(chk.severity)}`}>
                                  {chk.severity}
                                </span>
                              </div>
                              <div className="mt-0.5 text-slate-600 dark:text-slate-400">{chk.detail}</div>
                              {!chk.passed && chk.remediation.length > 0 && (
                                <pre className="mt-1.5 overflow-x-auto rounded bg-slate-900 px-2 py-1 font-mono text-[11px] text-cyan-300">
                                  {chk.remediation.join('\n')}
                                </pre>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </>
      )}

      {/* Remediation -> 4-Eyes Approval Modal */}
      {remedTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 backdrop-blur-sm">
          <div className="w-full max-w-lg rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <h3 className="text-lg font-bold text-slate-900 dark:text-white">
                4-Göz Onay Talebi Oluştur
              </h3>
              <button onClick={() => setRemedTarget(null)} className="text-slate-400 hover:text-slate-600">
                <X className="h-5 w-5" />
              </button>
            </div>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              <strong>{remedTarget.hostname}</strong> ({remedTarget.ip_address}) cihazındaki {remedTarget.failed_count} eksik kural için aşağıdaki Cisco CLI komutları Super Admin onayına gönderilecektir.
            </p>

            <div className="mt-4">
              <label className="text-xs font-semibold text-slate-700 dark:text-slate-300">Uygulanacak Düzeltme Komutları</label>
              <pre className="mt-1.5 max-h-48 overflow-y-auto rounded-xl bg-slate-950 p-3 font-mono text-xs text-emerald-300">
                {remedTarget.remediation_commands.join('\n')}
              </pre>
            </div>

            <div className="mt-4">
              <label className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                Gerekçe / Değişiklik Kaydı (Ticket No)
              </label>
              <input
                value={remedJustif}
                onChange={(e) => setRemedJustif(e.target.value)}
                placeholder="Örn: CHG-2026-1088 — Güvenlik denetimi eksikleri"
                className="mt-1 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              />
            </div>

            <div className="mt-6 flex justify-end gap-2">
              <button
                onClick={() => setRemedTarget(null)}
                className="rounded-lg border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-700 dark:border-slate-700 dark:text-slate-300"
              >
                Vazgeç
              </button>
              <button
                onClick={submitRemediationApproval}
                disabled={submittingRemed}
                className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-60"
              >
                <Send className="h-3.5 w-3.5" />
                {submittingRemed ? 'Gönderiliyor...' : 'Onay Kuyruğuna Gönder'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Rules Config Modal */}
      {rulesModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 backdrop-blur-sm">
          <div className="w-full max-w-xl rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <h3 className="text-lg font-bold text-slate-900 dark:text-white">Golden Config Kurallarını Yapılandır</h3>
              <button onClick={() => setRulesModalOpen(false)} className="text-slate-400 hover:text-slate-600">
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="mt-4 grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs font-semibold text-slate-700 dark:text-slate-300">Kurumsal NTP Sunucusu</label>
                <input
                  value={ntpServer}
                  onChange={(e) => setNtpServer(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                />
              </div>
              <div>
                <label className="text-xs font-semibold text-slate-700 dark:text-slate-300">Kurumsal Syslog Sunucusu</label>
                <input
                  value={syslogServer}
                  onChange={(e) => setSyslogServer(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                />
              </div>
            </div>

            <div className="mt-4 max-h-72 space-y-2 overflow-y-auto pr-1">
              {allRules.map((r) => (
                <label
                  key={r.id}
                  className="flex cursor-pointer items-start gap-3 rounded-xl border border-slate-200 p-3 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/50"
                >
                  <input
                    type="checkbox"
                    checked={r.enabled}
                    onChange={(e) =>
                      setAllRules((prev) => prev.map((x) => (x.id === r.id ? { ...x, enabled: e.target.checked } : x)))
                    }
                    className="mt-0.5 h-4 w-4 rounded border-slate-300 text-cyan-600"
                  />
                  <div className="flex-1 text-xs">
                    <div className="font-semibold text-slate-900 dark:text-white">{r.title}</div>
                    <div className="text-slate-500 dark:text-slate-400">{r.description}</div>
                  </div>
                </label>
              ))}
            </div>

            <div className="mt-5 flex justify-end gap-2">
              <button
                onClick={() => setRulesModalOpen(false)}
                className="rounded-lg border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-700 dark:border-slate-700 dark:text-slate-300"
              >
                İptal
              </button>
              <button
                onClick={saveRulesConfig}
                disabled={savingRules}
                className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-700 disabled:opacity-60"
              >
                {savingRules ? 'Kaydediliyor...' : 'Kaydet ve Yeniden Tara'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
