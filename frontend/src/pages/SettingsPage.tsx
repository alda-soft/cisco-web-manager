import React, { useEffect, useState } from 'react';
import {
  Bell,
  Building2,
  CheckCircle2,
  Clock,
  KeyRound,
  Mail,
  PlugZap,
  Plus,
  Radio,
  Save,
  Send,
  Shield,
  Trash2,
  XCircle,
} from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import type { AllSystemSettings } from '../types';

type SettingsTab = 'ad' | 'radius' | 'security' | 'smtp' | 'backup_alerts' | 'syslog';

export const SettingsPage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<SettingsTab>('ad');
  const [cfg, setCfg] = useState<AllSystemSettings | null>(null);
  const [groupRows, setGroupRows] = useState<{ group: string; role: string }[]>([]);
  const [radiusGroupRows, setRadiusGroupRows] = useState<{ group: string; role: string }[]>([]);
  const [saving, setSaving] = useState(false);
  const [testingAlert, setTestingAlert] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // AD / LDAP inline test state
  const [adTestUser, setAdTestUser] = useState('');
  const [adTestPass, setAdTestPass] = useState('');
  const [testingAd, setTestingAd] = useState(false);
  const [adTestResult, setAdTestResult] = useState<{
    success: boolean;
    message: string;
    matched_role?: string | null;
    full_name?: string | null;
    email?: string | null;
    groups?: string[];
    category?: string;
    detail?: string;
  } | null>(null);

  // RADIUS inline test state (supports 2-step Access-Challenge OTP)
  const [radTestUser, setRadTestUser] = useState('');
  const [radTestPass, setRadTestPass] = useState('');
  const [radChallengeState, setRadChallengeState] = useState('');
  const [radChallengeCode, setRadChallengeCode] = useState('');
  const [testingRadius, setTestingRadius] = useState(false);
  const [radTestResult, setRadTestResult] = useState<{
    success: boolean;
    status: string;
    message: string;
    matched_role?: string | null;
    attributes?: string[];
    category?: string;
    detail?: string;
  } | null>(null);

  // SMTP inline test state
  const [smtpTestEmail, setSmtpTestEmail] = useState('');
  const [testingSmtp, setTestingSmtp] = useState(false);
  const [smtpTestResult, setSmtpTestResult] = useState<{
    success: boolean;
    message: string;
    category?: string;
    detail?: string;
  } | null>(null);

  const inputCls =
    'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white';

  useEffect(() => {
    apiRequest<AllSystemSettings>('/api/settings').then((res) => {
      setCfg(res);
      setGroupRows(
        Object.entries(res.ad.group_role_mapping || {}).map(([group, role]) => ({ group, role }))
      );
      setRadiusGroupRows(
        Object.entries(res.radius?.group_role_mapping || {}).map(([group, role]) => ({ group, role }))
      );
    });
  }, []);

  if (!cfg) {
    return <div className="py-16 text-center text-sm text-slate-500 dark:text-slate-400">Sistem ayarları yükleniyor...</div>;
  }

  const buildRadiusMapping = () => {
    const m: Record<string, string> = {};
    for (const row of radiusGroupRows) {
      const g = row.group.trim();
      if (g) m[g] = row.role;
    }
    return m;
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setNotice(null);
    setError(null);
    try {
      const mapping: Record<string, string> = {};
      for (const row of groupRows) {
        const g = row.group.trim();
        if (g) mapping[g] = row.role;
      }
      const urlLower = cfg.ad.server_url.trim().toLowerCase();
      const payload: AllSystemSettings = {
        ...cfg,
        ad: {
          ...cfg.ad,
          use_ssl: urlLower.startsWith('ldaps://') ? true : urlLower.startsWith('ldap://') ? false : cfg.ad.use_ssl,
          group_role_mapping: mapping,
        },
        radius: {
          ...cfg.radius,
          group_role_mapping: buildRadiusMapping(),
        },
      };
      const updated = await apiRequest<AllSystemSettings>('/api/settings', {
        method: 'PUT',
        body: JSON.stringify(payload),
      });
      setCfg(updated);
      setGroupRows(
        Object.entries(updated.ad.group_role_mapping || {}).map(([group, role]) => ({ group, role }))
      );
      setRadiusGroupRows(
        Object.entries(updated.radius?.group_role_mapping || {}).map(([group, role]) => ({ group, role }))
      );
      setNotice('Sistem ayarları başarıyla kaydedildi.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Ayarlar kaydedilemedi.');
    } finally {
      setSaving(false);
    }
  };

  const handleTestRadius = async (useChallenge = false) => {
    if (!radTestUser.trim() || (!useChallenge && !radTestPass) || (useChallenge && !radChallengeCode.trim())) {
      setRadTestResult({
        success: false,
        status: 'error',
        message: useChallenge
          ? 'Lütfen RADIUS 2FA / OTP doğrulama kodunu giriniz.'
          : 'RADIUS testi için kullanıcı adı ve şifre giriniz.',
      });
      return;
    }
    setTestingRadius(true);
    setRadTestResult(null);
    try {
      const res = await apiRequest<{
        success: boolean;
        status: string;
        message: string;
        matched_role?: string | null;
        challenge_state?: string;
        attributes?: string[];
        category?: string;
        detail?: string;
      }>('/api/settings/test-radius', {
        method: 'POST',
        body: JSON.stringify({
          radius: {
            ...cfg.radius,
            group_role_mapping: buildRadiusMapping(),
          },
          test_username: radTestUser.trim(),
          test_password: useChallenge ? radChallengeCode.trim() : radTestPass,
          challenge_state: useChallenge ? radChallengeState : '',
        }),
      });
      setRadTestResult(res);
      if (res.status === 'challenge' && res.challenge_state) {
        setRadChallengeState(res.challenge_state);
        setRadChallengeCode('');
      } else {
        setRadChallengeState('');
        setRadChallengeCode('');
      }
    } catch (err) {
      setRadTestResult({
        success: false,
        status: 'error',
        message: err instanceof ApiError ? err.message : 'RADIUS testi çalıştırılamadı.',
      });
    } finally {
      setTestingRadius(false);
    }
  };

  const handleTestAd = async () => {
    setTestingAd(true);
    setAdTestResult(null);
    try {
      const mapping: Record<string, string> = {};
      for (const row of groupRows) {
        const g = row.group.trim();
        if (g) mapping[g] = row.role;
      }
      const urlLower = cfg.ad.server_url.trim().toLowerCase();
      const res = await apiRequest<{
        success: boolean;
        message: string;
        matched_role?: string | null;
        full_name?: string | null;
        email?: string | null;
        groups?: string[];
        category?: string;
        detail?: string;
      }>('/api/settings/test-ad', {
        method: 'POST',
        body: JSON.stringify({
          ad: {
            ...cfg.ad,
            use_ssl: urlLower.startsWith('ldaps://') ? true : urlLower.startsWith('ldap://') ? false : cfg.ad.use_ssl,
            group_role_mapping: mapping,
          },
          test_username: adTestUser,
          test_password: adTestPass,
        }),
      });
      setAdTestResult(res);
    } catch (err) {
      setAdTestResult({
        success: false,
        message: err instanceof ApiError ? err.message : 'AD testi çalıştırılamadı.',
      });
    } finally {
      setTestingAd(false);
    }
  };

  const handleTestSmtp = async () => {
    if (!smtpTestEmail.trim()) {
      setSmtpTestResult({ success: false, message: 'Lütfen test e-postasının gönderileceği alıcı adresini yazın.' });
      return;
    }
    setTestingSmtp(true);
    setSmtpTestResult(null);
    try {
      const res = await apiRequest<{ success: boolean; message: string; category?: string; detail?: string }>('/api/settings/test-smtp', {
        method: 'POST',
        body: JSON.stringify({
          smtp: cfg.smtp,
          to_email: smtpTestEmail.trim(),
        }),
      });
      setSmtpTestResult(res);
    } catch (err) {
      setSmtpTestResult({
        success: false,
        message: err instanceof ApiError ? err.message : 'SMTP testi çalıştırılamadı.',
      });
    } finally {
      setTestingSmtp(false);
    }
  };

  const handleTestAlert = async () => {
    setTestingAlert(true);
    setNotice(null);
    setError(null);
    try {
      const res = await apiRequest<{ details: string[] }>('/api/alerts/test-notification', { method: 'POST' });
      setNotice(`Test Bildirimi: ${res.details.join(' | ')}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Test bildirimi gönderilemedi.');
    } finally {
      setTestingAlert(false);
    }
  };

  return (
    <form onSubmit={handleSave} className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Sistem Ayarları</h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Active Directory (LDAP/LDAPS), E-posta 2FA SMTP sunucusu, güvenlik politikaları ve SIEM Syslog aktarımı
          </p>
        </div>
        <button
          type="submit"
          disabled={saving}
          className="inline-flex items-center gap-2 rounded-xl bg-cyan-600 px-5 py-2.5 text-xs font-semibold text-white shadow-lg shadow-cyan-600/20 hover:bg-cyan-500 disabled:opacity-50"
        >
          <Save className="h-4 w-4" /> {saving ? 'Kaydediliyor...' : 'Tüm Ayarları Kaydet'}
        </button>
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

      {/* Horizontal Top Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 rounded-2xl border border-slate-200 bg-white p-1.5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
        {(
          [
            { key: 'ad', label: 'Active Directory', icon: Building2, activeDot: cfg.ad.enabled },
            { key: 'radius', label: 'RADIUS (2FA)', icon: KeyRound, activeDot: cfg.radius.enabled },
            { key: 'security', label: 'Güvenlik & 2FA', icon: Shield, activeDot: cfg.security.enforce_2fa_globally },
            { key: 'smtp', label: 'SMTP E-posta', icon: Mail, activeDot: cfg.smtp.enabled },
            { key: 'backup_alerts', label: 'Yedekleme & Uyarılar', icon: Bell, activeDot: cfg.backup.scheduled_enabled || cfg.alerts.enabled },
            { key: 'syslog', label: 'SIEM / Syslog', icon: Radio, activeDot: cfg.syslog.enabled },
          ] as Array<{ key: SettingsTab; label: string; icon: React.ComponentType<{ className?: string }>; activeDot?: boolean }>
        ).map((t) => {
          const Icon = t.icon;
          const isSelected = activeTab === t.key;
          return (
            <button
              key={t.key}
              type="button"
              onClick={() => setActiveTab(t.key)}
              className={`inline-flex items-center gap-2 rounded-xl px-3.5 py-2 text-xs font-semibold transition ${
                isSelected
                  ? 'bg-cyan-50 text-cyan-700 ring-1 ring-cyan-200 shadow-sm dark:bg-cyan-500/20 dark:text-cyan-300 dark:ring-cyan-500/30 dark:shadow-none'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/70 dark:hover:text-white'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              <span>{t.label}</span>
              {t.activeDot && (
                <span
                  title="Aktif"
                  className="h-2 w-2 rounded-full bg-emerald-500 shadow-sm shadow-emerald-500/50"
                />
              )}
            </button>
          );
        })}
      </div>

      <div className="max-w-4xl space-y-6">
        {/* Active Directory */}
        {activeTab === 'ad' && (
        <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
          <div className="flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <Building2 className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> Active Directory (LDAP / LDAPS)
            </h2>
            <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={cfg.ad.enabled}
                onChange={(e) => setCfg({ ...cfg, ad: { ...cfg.ad, enabled: e.target.checked } })}
                className="accent-cyan-600 dark:accent-cyan-500"
              />
              Aktif
            </label>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">LDAP Sunucu URL</label>
              <input
                value={cfg.ad.server_url}
                onChange={(e) => setCfg({ ...cfg, ad: { ...cfg.ad, server_url: e.target.value } })}
                className={inputCls}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Domain</label>
              <input
                value={cfg.ad.domain}
                onChange={(e) => setCfg({ ...cfg, ad: { ...cfg.ad, domain: e.target.value } })}
                className={inputCls}
              />
            </div>
            <div className="sm:col-span-2">
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Base DN</label>
              <input
                value={cfg.ad.base_dn}
                onChange={(e) => setCfg({ ...cfg, ad: { ...cfg.ad, base_dn: e.target.value } })}
                className={inputCls}
              />
            </div>

            <div className="sm:col-span-2 grid grid-cols-1 gap-3 rounded-xl border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-950/50 sm:grid-cols-2">
              <label className="flex cursor-pointer items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={cfg.ad.require_starttls ?? true}
                  onChange={(e) => setCfg({ ...cfg, ad: { ...cfg.ad, require_starttls: e.target.checked } })}
                  className="mt-0.5 accent-cyan-600 dark:accent-cyan-500"
                />
                <span>
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    ldap:// (Port 389) bağlantılarında StartTLS zorunlu
                  </span>
                  <span className="mt-0.5 block text-[11px] text-slate-500 dark:text-slate-400">
                    Sertifikası olmayan dahili Windows DC&apos;lerde ldap://...:389 bağlantı hatası alıyorsanız bu işareti kaldırın.
                  </span>
                </span>
              </label>

              <label className="flex cursor-pointer items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={cfg.ad.verify_cert}
                  onChange={(e) => setCfg({ ...cfg, ad: { ...cfg.ad, verify_cert: e.target.checked } })}
                  className="mt-0.5 accent-cyan-600 dark:accent-cyan-500"
                />
                <span>
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    SSL / TLS sunucu sertifikasını doğrula
                  </span>
                  <span className="mt-0.5 block text-[11px] text-slate-500 dark:text-slate-400">
                    Kurum içi self-signed DC sertifikası kullanıyorsanız kapatabilirsiniz.
                  </span>
                </span>
              </label>

              {cfg.ad.server_url.trim().toLowerCase().startsWith('ldap://') && cfg.ad.require_starttls === false && (
                <div className="sm:col-span-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-[11px] text-amber-800 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-200">
                  <strong>Uyarı:</strong> StartTLS kapalıyken <code>ldap://</code> (389) oturum bilgileri şifresiz iletilir. Yalnızca izole yönetim ağındaki dahili DC&apos;ler için kullanın; kalıcı çözüm için DC&apos;ye LDAPS/StartTLS sertifikası kurun.
                </div>
              )}
            </div>
          </div>

          <div>
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                AD Güvenlik Grubu → Rol Eşleştirme
              </span>
              <button
                type="button"
                onClick={() => setGroupRows((prev) => [...prev, { group: '', role: 'helpdesk' }])}
                className="inline-flex items-center gap-1 rounded-lg border border-cyan-300 bg-cyan-50 px-2 py-1 text-[11px] font-semibold text-cyan-700 hover:bg-cyan-100 dark:border-cyan-500/40 dark:bg-cyan-500/15 dark:text-cyan-300"
              >
                <Plus className="h-3 w-3" /> Grup Ekle
              </button>
            </div>
            <div className="space-y-2">
              {groupRows.map((row, idx) => (
                <div key={idx} className="flex items-center gap-2">
                  <input
                    value={row.group}
                    onChange={(e) =>
                      setGroupRows((prev) =>
                        prev.map((r, i) => (i === idx ? { ...r, group: e.target.value } : r))
                      )
                    }
                    placeholder="AD Grup Adı (örn. Domain Admins)"
                    className="flex-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-cyan-800 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-cyan-300"
                  />
                  <select
                    value={row.role}
                    onChange={(e) =>
                      setGroupRows((prev) =>
                        prev.map((r, i) => (i === idx ? { ...r, role: e.target.value } : r))
                      )
                    }
                    className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
                  >
                    <option value="super_admin">super_admin</option>
                    <option value="network_engineer">network_engineer</option>
                    <option value="helpdesk">helpdesk</option>
                    <option value="read_only">read_only</option>
                  </select>
                  <button
                    type="button"
                    onClick={() => setGroupRows((prev) => prev.filter((_, i) => i !== idx))}
                    title="Satırı kaldır"
                    className="rounded-lg border border-slate-300 bg-white p-1.5 text-slate-500 hover:border-rose-300 hover:text-rose-600 dark:border-slate-700 dark:bg-transparent dark:text-slate-400 dark:hover:border-rose-500/40 dark:hover:text-rose-400"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </div>

          {/* Inline AD / LDAP Connection & Group Test */}
          <div className="rounded-xl border border-slate-200 bg-slate-50/80 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
              AD / LDAP Bağlantı & Grup Eşleştirme Testi
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-12">
              <input
                value={adTestUser}
                onChange={(e) => setAdTestUser(e.target.value)}
                placeholder="Test AD Kullanıcısı (opsiyonel)"
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white sm:col-span-4"
              />
              <input
                type="password"
                value={adTestPass}
                onChange={(e) => setAdTestPass(e.target.value)}
                placeholder="Test Şifresi"
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white sm:col-span-4"
              />
              <button
                type="button"
                onClick={handleTestAd}
                disabled={testingAd}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-cyan-300 bg-cyan-50 px-3 py-1.5 text-xs font-semibold text-cyan-800 hover:bg-cyan-100 disabled:opacity-50 dark:border-cyan-500/40 dark:bg-cyan-500/15 dark:text-cyan-300 sm:col-span-4"
              >
                <PlugZap className="h-3.5 w-3.5" /> {testingAd ? 'Test Ediliyor...' : 'AD / LDAP Test Et'}
              </button>
            </div>
            {adTestResult && (
              <div
                className={`mt-2.5 rounded-lg border p-2.5 text-xs ${
                  adTestResult.success
                    ? 'border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-200'
                    : 'border-rose-300 bg-rose-50 text-rose-700 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-200'
                }`}
              >
                <div className="flex items-start gap-2">
                  {adTestResult.success ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                  ) : (
                    <XCircle className="mt-0.5 h-4 w-4 shrink-0" />
                  )}
                  <div className="min-w-0 flex-1 space-y-1">
                    <div>{adTestResult.message}</div>
                    {!adTestResult.success && (adTestResult.category || adTestResult.detail) && (
                      <div className="pt-1 text-[11px] opacity-90">
                        {adTestResult.category && <span className="font-semibold">[{adTestResult.category}] </span>}
                        {adTestResult.detail}
                      </div>
                    )}
                    {adTestResult.groups && adTestResult.groups.length > 0 && (
                      <div className="pt-1 text-[11px] opacity-90">
                        <span className="font-semibold">Kullanıcının AD Grupları:</span>{' '}
                        <span className="font-mono">{adTestResult.groups.join(', ')}</span>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
        )}

        {/* Security & 2FA Policy */}
        {activeTab === 'security' && (
        <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
          <h2 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
            <Shield className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> Güvenlik ve Oturum Politikaları
          </h2>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Idle Timeout (dk)</label>
              <input
                type="number"
                min={5}
                max={240}
                value={cfg.security.idle_timeout_minutes}
                onChange={(e) =>
                  setCfg({ ...cfg, security: { ...cfg.security, idle_timeout_minutes: Number(e.target.value) } })
                }
                className={inputCls}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Brute-Force Limiti</label>
              <input
                type="number"
                min={3}
                max={20}
                value={cfg.security.max_failed_logins}
                onChange={(e) =>
                  setCfg({ ...cfg, security: { ...cfg.security, max_failed_logins: Number(e.target.value) } })
                }
                className={inputCls}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Kilit Süresi (dk)</label>
              <input
                type="number"
                min={1}
                max={120}
                value={cfg.security.lockout_minutes}
                onChange={(e) =>
                  setCfg({ ...cfg, security: { ...cfg.security, lockout_minutes: Number(e.target.value) } })
                }
                className={inputCls}
              />
            </div>
          </div>

          <div className="space-y-2.5 pt-2 text-xs text-slate-700 dark:text-slate-300">
            <label className="flex cursor-pointer items-center gap-2.5">
              <input
                type="checkbox"
                checked={cfg.security.enforce_2fa_globally}
                onChange={(e) =>
                  setCfg({ ...cfg, security: { ...cfg.security, enforce_2fa_globally: e.target.checked } })
                }
                className="accent-cyan-600 dark:accent-cyan-500"
              />
              Sistem genelinde tüm kullanıcılar için E-posta 2FA zorunlu olsun
            </label>
            <label className="flex cursor-pointer items-center gap-2.5 pl-5">
              <input
                type="checkbox"
                checked={cfg.security.exempt_local_admin_from_2fa}
                onChange={(e) =>
                  setCfg({ ...cfg, security: { ...cfg.security, exempt_local_admin_from_2fa: e.target.checked } })
                }
                className="accent-cyan-600 dark:accent-cyan-500"
              />
              Yerel <code className="text-cyan-700 dark:text-cyan-300">admin</code> (acil durum) hesabını Global 2FA
              zorunluluğundan muaf tut (önerilir)
            </label>
            <label className="flex cursor-pointer items-center gap-2.5">
              <input
                type="checkbox"
                checked={cfg.security.auto_enable_2fa_for_ad}
                onChange={(e) =>
                  setCfg({ ...cfg, security: { ...cfg.security, auto_enable_2fa_for_ad: e.target.checked } })
                }
                className="accent-cyan-600 dark:accent-cyan-500"
              />
              AD ile ilk kez giriş yapan kullanıcılarda E-posta 2FA varsayılan aktif başlasın
            </label>
            <label className="flex cursor-pointer items-center gap-2.5">
              <input
                type="checkbox"
                checked={cfg.security.auto_write_memory}
                onChange={(e) =>
                  setCfg({ ...cfg, security: { ...cfg.security, auto_write_memory: e.target.checked } })
                }
                className="accent-cyan-600 dark:accent-cyan-500"
              />
              Başarılı port değişiklikleri sonrası varsayılan olarak{' '}
              <code className="text-cyan-700 dark:text-cyan-300">write memory</code> çalıştır
            </label>

            <div className="pt-2">
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">
                Varsayılan Giriş Ekranı Sekmesi
              </label>
              <select
                value={cfg.security.default_login_method}
                onChange={(e) =>
                  setCfg({
                    ...cfg,
                    security: {
                      ...cfg.security,
                      default_login_method: e.target.value as 'local' | 'ad' | 'radius',
                    },
                  })
                }
                className={inputCls}
              >
                <option value="local">Yerel Hesap</option>
                <option value="ad">Active Directory (LDAP)</option>
                <option value="radius">RADIUS (2FA)</option>
              </select>
            </div>
          </div>
        </div>
        )}

        {/* RADIUS Auth & 2FA */}
        {activeTab === 'radius' && (
        <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
          <div className="flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <KeyRound className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> RADIUS Kimlik Doğrulama &amp; 2FA (UDP 1812)
            </h2>
            <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={cfg.radius.enabled}
                onChange={(e) => setCfg({ ...cfg, radius: { ...cfg.radius, enabled: e.target.checked } })}
                className="accent-cyan-600 dark:accent-cyan-500"
              />
              Aktif
            </label>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-6">
            <div className="sm:col-span-4">
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Birincil RADIUS Sunucu IP / Host</label>
              <input
                value={cfg.radius.server_host}
                onChange={(e) => setCfg({ ...cfg, radius: { ...cfg.radius, server_host: e.target.value } })}
                placeholder="10.10.1.50"
                className={inputCls}
              />
            </div>
            <div className="sm:col-span-2">
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Port (UDP)</label>
              <input
                type="number"
                value={cfg.radius.server_port}
                onChange={(e) => setCfg({ ...cfg, radius: { ...cfg.radius, server_port: Number(e.target.value) } })}
                className={inputCls}
              />
            </div>

            <div className="sm:col-span-4">
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">İkincil (Yedek) RADIUS IP (opsiyonel)</label>
              <input
                value={cfg.radius.secondary_host}
                onChange={(e) => setCfg({ ...cfg, radius: { ...cfg.radius, secondary_host: e.target.value } })}
                placeholder="10.10.1.51"
                className={inputCls}
              />
            </div>
            <div className="sm:col-span-2">
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Yedek Port</label>
              <input
                type="number"
                value={cfg.radius.secondary_port}
                onChange={(e) =>
                  setCfg({ ...cfg, radius: { ...cfg.radius, secondary_port: Number(e.target.value) } })
                }
                className={inputCls}
              />
            </div>

            <div className="sm:col-span-3">
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Shared Secret (Fernet Şifreli)</label>
              <input
                type="password"
                value={cfg.radius.shared_secret}
                onChange={(e) => setCfg({ ...cfg, radius: { ...cfg.radius, shared_secret: e.target.value } })}
                placeholder="••••••••"
                className={inputCls}
              />
            </div>
            <div className="sm:col-span-2">
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">NAS Identifier</label>
              <input
                value={cfg.radius.nas_identifier}
                onChange={(e) => setCfg({ ...cfg, radius: { ...cfg.radius, nas_identifier: e.target.value } })}
                className={inputCls}
              />
            </div>
            <div className="sm:col-span-1">
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Timeout (sn)</label>
              <input
                type="number"
                min={2}
                max={30}
                value={cfg.radius.timeout_seconds}
                onChange={(e) =>
                  setCfg({ ...cfg, radius: { ...cfg.radius, timeout_seconds: Number(e.target.value) } })
                }
                className={inputCls}
              />
            </div>

            <div className="sm:col-span-6">
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Rol Belirleme Politikası</label>
              <select
                value={cfg.radius.role_source}
                onChange={(e) =>
                  setCfg({
                    ...cfg,
                    radius: {
                      ...cfg.radius,
                      role_source: e.target.value as 'attribute_only' | 'attribute_or_existing',
                    },
                  })
                }
                className={inputCls}
              >
                <option value="attribute_or_existing">
                  RADIUS Attribute (Filter-Id/Class/VSA) eşleştir — yoksa mevcut tanımlı kullanıcı rolünü kullan
                </option>
                <option value="attribute_only">
                  Sıkı Mod: Yalnızca RADIUS Attribute eşleşen kullanıcılar girebilsin
                </option>
              </select>
            </div>
          </div>

          <div>
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                RADIUS Attribute / Grup → Rol Eşleştirme
              </span>
              <button
                type="button"
                onClick={() => setRadiusGroupRows((prev) => [...prev, { group: '', role: 'helpdesk' }])}
                className="inline-flex items-center gap-1 rounded-lg border border-cyan-300 bg-cyan-50 px-2 py-1 text-[11px] font-semibold text-cyan-700 hover:bg-cyan-100 dark:border-cyan-500/40 dark:bg-cyan-500/15 dark:text-cyan-300"
              >
                <Plus className="h-3 w-3" /> Grup Ekle
              </button>
            </div>
            <div className="space-y-2">
              {radiusGroupRows.map((row, idx) => (
                <div key={idx} className="flex items-center gap-2">
                  <input
                    value={row.group}
                    onChange={(e) =>
                      setRadiusGroupRows((prev) =>
                        prev.map((r, i) => (i === idx ? { ...r, group: e.target.value } : r))
                      )
                    }
                    placeholder="Filter-Id / Class / VSA (örn. SG_Helpdesk)"
                    className="flex-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-cyan-800 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-cyan-300"
                  />
                  <select
                    value={row.role}
                    onChange={(e) =>
                      setRadiusGroupRows((prev) =>
                        prev.map((r, i) => (i === idx ? { ...r, role: e.target.value } : r))
                      )
                    }
                    className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
                  >
                    <option value="super_admin">super_admin</option>
                    <option value="network_engineer">network_engineer</option>
                    <option value="helpdesk">helpdesk</option>
                    <option value="read_only">read_only</option>
                  </select>
                  <button
                    type="button"
                    onClick={() => setRadiusGroupRows((prev) => prev.filter((_, i) => i !== idx))}
                    title="Satırı kaldır"
                    className="rounded-lg border border-slate-300 bg-white p-1.5 text-slate-500 hover:border-rose-300 hover:text-rose-600 dark:border-slate-700 dark:bg-transparent dark:text-slate-400 dark:hover:border-rose-500/40 dark:hover:text-rose-400"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </div>

          {/* Inline RADIUS Connection & Access-Challenge 2FA Test */}
          <div className="rounded-xl border border-slate-200 bg-slate-50/80 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
              RADIUS Bağlantı &amp; 2FA (Access-Challenge) Testi
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-12">
              <input
                value={radTestUser}
                onChange={(e) => setRadTestUser(e.target.value)}
                placeholder="Test RADIUS Kullanıcısı"
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white sm:col-span-4"
              />
              <input
                type="password"
                value={radTestPass}
                onChange={(e) => setRadTestPass(e.target.value)}
                placeholder="Şifre (veya Şifre+OTP)"
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white sm:col-span-4"
              />
              <button
                type="button"
                onClick={() => handleTestRadius(false)}
                disabled={testingRadius}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-cyan-300 bg-cyan-50 px-3 py-1.5 text-xs font-semibold text-cyan-800 hover:bg-cyan-100 disabled:opacity-50 dark:border-cyan-500/40 dark:bg-cyan-500/15 dark:text-cyan-300 sm:col-span-4"
              >
                <PlugZap className="h-3.5 w-3.5" /> {testingRadius ? 'Test Ediliyor...' : 'RADIUS Test Et'}
              </button>
            </div>

            {radChallengeState && (
              <div className="mt-2.5 flex flex-wrap items-center gap-2 rounded-lg border border-amber-300 bg-amber-50 p-2.5 dark:border-amber-500/40 dark:bg-amber-500/10">
                <input
                  value={radChallengeCode}
                  onChange={(e) => setRadChallengeCode(e.target.value)}
                  placeholder="Access-Challenge OTP / Token kodu..."
                  className="min-w-[180px] flex-1 rounded-lg border border-amber-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-amber-500/40 dark:bg-slate-900 dark:text-white"
                />
                <button
                  type="button"
                  onClick={() => handleTestRadius(true)}
                  disabled={testingRadius}
                  className="rounded-lg bg-amber-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-amber-500 disabled:opacity-50"
                >
                  2FA Kodunu Doğrula
                </button>
              </div>
            )}

            {radTestResult && (
              <div
                className={`mt-2.5 rounded-lg border p-2.5 text-xs ${
                  radTestResult.status === 'challenge'
                    ? 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-200'
                    : radTestResult.success
                    ? 'border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-200'
                    : 'border-rose-300 bg-rose-50 text-rose-700 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-200'
                }`}
              >
                <div className="flex items-start gap-2">
                  {radTestResult.success ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                  ) : (
                    <XCircle className="mt-0.5 h-4 w-4 shrink-0" />
                  )}
                  <div className="min-w-0 flex-1 space-y-1">
                    <div>{radTestResult.message}</div>
                    {!radTestResult.success && (radTestResult.category || radTestResult.detail) && (
                      <div className="pt-1 text-[11px] opacity-90">
                        {radTestResult.category && <span className="font-semibold">[{radTestResult.category}] </span>}
                        {radTestResult.detail}
                      </div>
                    )}
                    {radTestResult.attributes && radTestResult.attributes.length > 0 && (
                      <div className="pt-1 text-[11px] opacity-90">
                        <span className="font-semibold">Dönen RADIUS Öznitelikleri:</span>{' '}
                        <span className="font-mono">{radTestResult.attributes.join(', ')}</span>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
        )}

        {/* SMTP Email 2FA */}
        {activeTab === 'smtp' && (
        <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
          <div className="flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <Mail className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> SMTP E-posta (2FA OTP Gönderimi)
            </h2>
            <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={cfg.smtp.enabled}
                onChange={(e) => setCfg({ ...cfg, smtp: { ...cfg.smtp, enabled: e.target.checked } })}
                className="accent-cyan-600 dark:accent-cyan-500"
              />
              Aktif
            </label>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">SMTP Host</label>
              <input
                value={cfg.smtp.host}
                onChange={(e) => setCfg({ ...cfg, smtp: { ...cfg.smtp, host: e.target.value } })}
                placeholder="smtp.office365.com"
                className={inputCls}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Port</label>
              <input
                type="number"
                value={cfg.smtp.port}
                onChange={(e) => setCfg({ ...cfg, smtp: { ...cfg.smtp, port: Number(e.target.value) } })}
                className={inputCls}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Kullanıcı Adı</label>
              <input
                value={cfg.smtp.username}
                onChange={(e) => setCfg({ ...cfg, smtp: { ...cfg.smtp, username: e.target.value } })}
                className={inputCls}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Şifre (Şifreli saklanır)</label>
              <input
                type="password"
                value={cfg.smtp.password}
                onChange={(e) => setCfg({ ...cfg, smtp: { ...cfg.smtp, password: e.target.value } })}
                className={inputCls}
              />
            </div>
            <div className="sm:col-span-2">
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Gönderici E-posta (From)</label>
              <input
                value={cfg.smtp.from_email}
                onChange={(e) => setCfg({ ...cfg, smtp: { ...cfg.smtp, from_email: e.target.value } })}
                className={inputCls}
              />
            </div>
          </div>

          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
            <input
              type="checkbox"
              checked={cfg.smtp.use_tls}
              onChange={(e) => setCfg({ ...cfg, smtp: { ...cfg.smtp, use_tls: e.target.checked } })}
              className="accent-cyan-600 dark:accent-cyan-500"
            />
            STARTTLS / TLS şifrelemesi kullan (Port 587 için açık, şifresiz dahili Port 25 relay için kapalı)
          </label>

          {/* Inline SMTP Email Test */}
          <div className="rounded-xl border border-slate-200 bg-slate-50/80 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
              SMTP E-posta Gönderim Testi
            </div>
            <div className="flex flex-wrap gap-2">
              <input
                type="email"
                value={smtpTestEmail}
                onChange={(e) => setSmtpTestEmail(e.target.value)}
                placeholder="Test alıcı e-posta (örn. ad.soyad@kurum.com)"
                className="min-w-[200px] flex-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
              />
              <button
                type="button"
                onClick={handleTestSmtp}
                disabled={testingSmtp}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-300 bg-cyan-50 px-3.5 py-1.5 text-xs font-semibold text-cyan-800 hover:bg-cyan-100 disabled:opacity-50 dark:border-cyan-500/40 dark:bg-cyan-500/15 dark:text-cyan-300"
              >
                <Send className="h-3.5 w-3.5" /> {testingSmtp ? 'Gönderiliyor...' : 'Test Maili Gönder'}
              </button>
            </div>
            {smtpTestResult && (
              <div
                className={`mt-2.5 flex items-start gap-2 rounded-lg border p-2.5 text-xs ${
                  smtpTestResult.success
                    ? 'border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-200'
                    : 'border-rose-300 bg-rose-50 text-rose-700 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-200'
                }`}
              >
                {smtpTestResult.success ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                ) : (
                  <XCircle className="mt-0.5 h-4 w-4 shrink-0" />
                )}
                <span>
                  {smtpTestResult.message}
                  {!smtpTestResult.success && (smtpTestResult.category || smtpTestResult.detail) && (
                    <span className="block pt-1 text-[11px] opacity-90">
                      {smtpTestResult.category && <span className="font-semibold">[{smtpTestResult.category}] </span>}
                      {smtpTestResult.detail}
                    </span>
                  )}
                </span>
              </div>
            )}
          </div>
        </div>
        )}

        {/* Syslog SIEM */}
        {activeTab === 'syslog' && (
        <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
          <div className="flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <Radio className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> SIEM / Syslog Anlık Aktarım
            </h2>
            <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={cfg.syslog.enabled}
                onChange={(e) => setCfg({ ...cfg, syslog: { ...cfg.syslog, enabled: e.target.checked } })}
                className="accent-cyan-600 dark:accent-cyan-500"
              />
              Aktif
            </label>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Audit, Auth ve CLI Command loglarını Graylog, Splunk veya QRadar sunucunuza anlık olarak gönderir.
          </p>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="sm:col-span-1">
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Syslog Sunucu IP</label>
              <input
                value={cfg.syslog.host}
                onChange={(e) => setCfg({ ...cfg, syslog: { ...cfg.syslog, host: e.target.value } })}
                placeholder="10.10.1.90"
                className={inputCls}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Port</label>
              <input
                type="number"
                value={cfg.syslog.port}
                onChange={(e) => setCfg({ ...cfg, syslog: { ...cfg.syslog, port: Number(e.target.value) } })}
                className={inputCls}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Protokol</label>
              <select
                value={cfg.syslog.protocol}
                onChange={(e) =>
                  setCfg({ ...cfg, syslog: { ...cfg.syslog, protocol: e.target.value as 'udp' | 'tcp' } })
                }
                className={inputCls}
              >
                <option value="udp">UDP</option>
                <option value="tcp">TCP</option>
              </select>
            </div>
          </div>
        </div>
        )}

        {/* Scheduled Config Backup Policy + Alerting & Webhook Channels */}
        {activeTab === 'backup_alerts' && (
        <>
        <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
          <div className="flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <Clock className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> Otomatik Konfigürasyon Yedekleme Zamanlayıcısı
            </h2>
            <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={cfg.backup.scheduled_enabled}
                onChange={(e) => setCfg({ ...cfg, backup: { ...cfg.backup, scheduled_enabled: e.target.checked } })}
                className="accent-cyan-600 dark:accent-cyan-500"
              />
              Günlük Otomatik Yedekleme Aktif
            </label>
          </div>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Günlük Yedekleme Saati (HH:MM)</label>
              <input
                type="time"
                value={cfg.backup.schedule_time}
                onChange={(e) => setCfg({ ...cfg, backup: { ...cfg.backup, schedule_time: e.target.value } })}
                className={inputCls}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Saklama Süresi (Gün)</label>
              <input
                type="number"
                min={7}
                max={3650}
                value={cfg.backup.retention_days}
                onChange={(e) => setCfg({ ...cfg, backup: { ...cfg.backup, retention_days: Number(e.target.value) } })}
                className={inputCls}
              />
            </div>
            <div className="flex items-end pb-2">
              <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={cfg.backup.pre_change_snapshot}
                  onChange={(e) =>
                    setCfg({ ...cfg, backup: { ...cfg.backup, pre_change_snapshot: e.target.checked } })
                  }
                  className="accent-cyan-600 dark:accent-cyan-500"
                />
                Her port/VLAN değişikliği öncesi otomatik snapshot al
              </label>
            </div>
          </div>
        </div>
        {/* Alerting & Webhook Channels */}
        <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <Bell className="h-4 w-4 text-amber-500" /> Sağlık Uyarı Eşikleri & Bildirim Kanalları (Teams / Slack / E-posta)
            </h2>
            <div className="flex items-center gap-3">
              <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={cfg.alerts.enabled}
                  onChange={(e) => setCfg({ ...cfg, alerts: { ...cfg.alerts, enabled: e.target.checked } })}
                  className="accent-cyan-600 dark:accent-cyan-500"
                />
                Uyarı Motoru Aktif
              </label>
              <button
                type="button"
                disabled={testingAlert}
                onClick={handleTestAlert}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-300 bg-cyan-50 px-3 py-1.5 text-xs font-semibold text-cyan-700 hover:bg-cyan-100 disabled:opacity-50 dark:border-cyan-500/40 dark:bg-cyan-500/10 dark:text-cyan-300"
              >
                <Send className="h-3.5 w-3.5" /> {testingAlert ? 'Gönderiliyor...' : 'Test Bildirimi Gönder'}
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">CPU Uyarı Eşiği (%)</label>
              <input
                type="number"
                min={50}
                max={99}
                value={cfg.alerts.cpu_threshold}
                onChange={(e) => setCfg({ ...cfg, alerts: { ...cfg.alerts, cpu_threshold: Number(e.target.value) } })}
                className={inputCls}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">RAM Uyarı Eşiği (%)</label>
              <input
                type="number"
                min={50}
                max={99}
                value={cfg.alerts.memory_threshold}
                onChange={(e) =>
                  setCfg({ ...cfg, alerts: { ...cfg.alerts, memory_threshold: Number(e.target.value) } })
                }
                className={inputCls}
              />
            </div>
            <div className="flex items-end pb-2">
              <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={cfg.alerts.detect_config_drift}
                  onChange={(e) =>
                    setCfg({ ...cfg, alerts: { ...cfg.alerts, detect_config_drift: e.target.checked } })
                  }
                  className="accent-cyan-600 dark:accent-cyan-500"
                />
                Yetkisiz Konfigürasyon Değişikliği (Config Drift) Algıla
              </label>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Microsoft Teams Webhook URL</label>
              <input
                value={cfg.alerts.teams_webhook_url}
                onChange={(e) => setCfg({ ...cfg, alerts: { ...cfg.alerts, teams_webhook_url: e.target.value } })}
                placeholder="https://outlook.office.com/webhook/..."
                className={inputCls}
              />
              <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">Yalnızca https:// adresleri kabul edilir.</p>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-600 dark:text-slate-400">Slack Incoming Webhook URL</label>
              <input
                value={cfg.alerts.slack_webhook_url}
                onChange={(e) => setCfg({ ...cfg, alerts: { ...cfg.alerts, slack_webhook_url: e.target.value } })}
                placeholder="https://hooks.slack.com/services/..."
                className={inputCls}
              />
              <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">Yalnızca https:// adresleri kabul edilir.</p>
            </div>
            <div>
              <label className="mb-1 flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
                <span>E-posta Alıcıları (virgülle)</span>
                <label className="inline-flex items-center gap-1">
                  <input
                    type="checkbox"
                    checked={cfg.alerts.email_enabled}
                    onChange={(e) => setCfg({ ...cfg, alerts: { ...cfg.alerts, email_enabled: e.target.checked } })}
                    className="accent-cyan-600"
                  />
                  E-posta
                </label>
              </label>
              <input
                value={cfg.alerts.email_recipients}
                onChange={(e) => setCfg({ ...cfg, alerts: { ...cfg.alerts, email_recipients: e.target.value } })}
                placeholder="noc@corp.local, netadmin@corp.local"
                className={inputCls}
              />
            </div>
          </div>
        </div>
        </>
        )}
      </div>
    </form>
  );
};
