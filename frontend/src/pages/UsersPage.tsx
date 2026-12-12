import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  CheckSquare,
  KeyRound,
  Lock,
  LockOpen,
  Plus,
  Search,
  Server,
  Shield,
  ShieldCheck,
  Trash2,
  Users,
  X,
} from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import type { CredentialProfile, DeviceItem, UserItem } from '../types';
import { StatusBadge } from '../components/StatusBadge';

const CORE_PATTERN =
  /(?:^|[\s_\-,/])(?:core|omurga|backbone|bb|spine|nexus|dist)(?:$|[\s_\-,/])|(?:core|omurga|backbone|spine|nexus)/i;

const isCoreDevice = (d: DeviceItem) => CORE_PATTERN.test(`${d.hostname} ${d.tags} ${d.location} ${d.model}`);

export const UsersPage: React.FC = () => {
  const [tab, setTab] = useState<'users' | 'vault'>('users');
  const [users, setUsers] = useState<UserItem[]>([]);
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [creds, setCreds] = useState<CredentialProfile[]>([]);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Per-user device scope modal state
  const [scopeUser, setScopeUser] = useState<UserItem | null>(null);
  const [scopeRestricted, setScopeRestricted] = useState(false);
  const [scopeSelectedIds, setScopeSelectedIds] = useState<number[]>([]);
  const [scopeSearch, setScopeSearch] = useState('');
  const [scopeSaving, setScopeSaving] = useState(false);

  const [uName, setUName] = useState('');
  const [uEmail, setUEmail] = useState('');
  const [uFull, setUFull] = useState('');
  const [uPass, setUPass] = useState('');
  const [uRole, setURole] = useState('helpdesk');
  const [u2fa, setU2fa] = useState(false);

  const [cName, setCName] = useState('');
  const [cDesc, setCDesc] = useState('');
  const [cUser, setCUser] = useState('');
  const [cPass, setCPass] = useState('');
  const [cEnable, setCEnable] = useState('');

  const inputCls =
    'rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-500';

  const loadAll = useCallback(async () => {
    const [uList, cList, dList] = await Promise.all([
      apiRequest<UserItem[]>('/api/users'),
      apiRequest<CredentialProfile[]>('/api/credentials'),
      apiRequest<DeviceItem[]>('/api/devices'),
    ]);
    setUsers(uList);
    setCreds(cList);
    setDevices(dList);
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiRequest('/api/users', {
        method: 'POST',
        body: JSON.stringify({
          username: uName,
          email: uEmail,
          full_name: uFull,
          password: uPass,
          role: uRole,
          two_factor_enabled: u2fa,
        }),
      });
      setUName('');
      setUEmail('');
      setUFull('');
      setUPass('');
      setNotice('Yeni kullanıcı oluşturuldu.');
      loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Kullanıcı oluşturulamadı.');
    }
  };

  const handleToggle2fa = async (u: UserItem) => {
    setError(null);
    setNotice(null);
    await apiRequest(`/api/users/${u.id}`, {
      method: 'PUT',
      body: JSON.stringify({ two_factor_enabled: !u.two_factor_enabled }),
    });
    loadAll();
  };

  const handleBulkEnable2fa = async () => {
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ message: string }>('/api/users/bulk-enable-2fa', { method: 'POST' });
      setNotice(res.message);
      loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Toplu 2FA açma başarısız.');
    }
  };

  const handleRoleChange = async (u: UserItem, newRole: string) => {
    setError(null);
    try {
      await apiRequest(`/api/users/${u.id}`, {
        method: 'PUT',
        body: JSON.stringify({ role: newRole }),
      });
      setNotice(`${u.username} rolü güncellendi.`);
      loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Rol değiştirilemedi.');
    }
  };

  const handleUnlock = async (u: UserItem) => {
    await apiRequest(`/api/users/${u.id}/unlock`, { method: 'POST' });
    setNotice(`${u.username} hesap kilidi kaldırıldı.`);
    loadAll();
  };

  const handleDeleteUser = async (u: UserItem) => {
    if (!window.confirm(`${u.username} kullanıcısını silmek istediğinize emin misiniz?`)) return;
    setError(null);
    try {
      await apiRequest(`/api/users/${u.id}`, { method: 'DELETE' });
      loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Silinemedi.');
    }
  };

  const openScopeModal = (u: UserItem) => {
    setScopeUser(u);
    setScopeRestricted(u.restrict_devices);
    setScopeSelectedIds(u.allowed_device_ids || []);
    setScopeSearch('');
    setError(null);
  };

  const toggleScopeDevice = (devId: number) => {
    setScopeSelectedIds((prev) => (prev.includes(devId) ? prev.filter((id) => id !== devId) : [...prev, devId]));
  };

  const selectNonCoreDevices = () => {
    const nonCore = devices.filter((d) => !isCoreDevice(d)).map((d) => d.id);
    setScopeSelectedIds(nonCore);
  };

  const handleSaveScope = async () => {
    if (!scopeUser) return;
    setScopeSaving(true);
    setError(null);
    setNotice(null);
    try {
      await apiRequest<UserItem>(`/api/users/${scopeUser.id}/device-scope`, {
        method: 'PUT',
        body: JSON.stringify({
          restrict_devices: scopeRestricted,
          allowed_device_ids: scopeRestricted ? scopeSelectedIds : [],
        }),
      });
      setNotice(
        scopeRestricted
          ? `${scopeUser.username} kullanıcısının erişimi ${scopeSelectedIds.length} seçili cihazla sınırlandırıldı.`
          : `${scopeUser.username} kullanıcısının cihaz erişim kısıtlaması kaldırıldı (Tüm Cihazlar).`
      );
      setScopeUser(null);
      loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Cihaz yetkisi güncellenemedi.');
    } finally {
      setScopeSaving(false);
    }
  };

  const handleCreateCred = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiRequest('/api/credentials', {
        method: 'POST',
        body: JSON.stringify({
          name: cName,
          description: cDesc,
          username: cUser,
          password: cPass,
          enable_secret: cEnable,
        }),
      });
      setCName('');
      setCDesc('');
      setCUser('');
      setCPass('');
      setCEnable('');
      setNotice('Şifreli kimlik profili Vault içine kaydedildi.');
      loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Profil eklenemedi.');
    }
  };

  const handleDeleteCred = async (c: CredentialProfile) => {
    if (!window.confirm(`${c.name} profilini silmek istediğinize emin misiniz?`)) return;
    await apiRequest(`/api/credentials/${c.id}`, { method: 'DELETE' });
    loadAll();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Kullanıcı Yönetimi, RBAC & Credential Vault
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Lokal kullanıcılar, rol atamaları, 2FA kontrolü ve AES/Fernet şifreli Cisco SSH kimlik profilleri
          </p>
        </div>

        <div className="inline-flex rounded-xl border border-slate-200 bg-slate-100 p-1 text-xs dark:border-slate-800 dark:bg-slate-900">
          <button
            onClick={() => setTab('users')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-4 py-2 font-semibold transition ${
              tab === 'users'
                ? 'bg-white text-cyan-700 shadow-sm dark:bg-cyan-500/20 dark:text-cyan-300 dark:shadow-none'
                : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
            }`}
          >
            <Users className="h-3.5 w-3.5" /> Kullanıcılar & RBAC
          </button>
          <button
            onClick={() => setTab('vault')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-4 py-2 font-semibold transition ${
              tab === 'vault'
                ? 'bg-white text-cyan-700 shadow-sm dark:bg-cyan-500/20 dark:text-cyan-300 dark:shadow-none'
                : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
            }`}
          >
            <KeyRound className="h-3.5 w-3.5" /> Credential Vault
          </button>
        </div>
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

      {tab === 'users' ? (
        <div className="space-y-5">
          {/* Global 2FA Policy Strip */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white px-5 py-3.5 text-xs shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
            <div className="flex items-center gap-2.5 text-slate-700 dark:text-slate-300">
              <ShieldCheck className="h-4 w-4 shrink-0 text-cyan-600 dark:text-cyan-400" />
              <span>
                {users.some((u) => u.global_2fa_enforced) ? (
                  <>
                    <strong className="text-emerald-700 dark:text-emerald-400">Global E-posta 2FA Zorunlu:</strong> Yerel{' '}
                    <code>admin</code> (muafiyet açıksa) hariç tüm Lokal &amp; AD kullanıcıları 2FA ile giriş yapar.
                  </>
                ) : (
                  <>
                    <strong>2FA Kullanıcı Bazlı Modda:</strong> Tüm kullanıcılar (ve yeni AD girişleri) için kalıcı 2FA
                    politikasını{' '}
                    <Link to="/settings" className="font-semibold text-cyan-600 underline dark:text-cyan-400">
                      Sistem Ayarları → Güvenlik Politikaları
                    </Link>
                    &apos;ndan açabilirsiniz.
                  </>
                )}
              </span>
            </div>
            <button
              type="button"
              onClick={handleBulkEnable2fa}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-[11px] font-semibold text-emerald-800 hover:bg-emerald-100 dark:border-emerald-500/40 dark:bg-emerald-500/15 dark:text-emerald-300"
            >
              <ShieldCheck className="h-3.5 w-3.5" /> Admin Hariç Tümünde 2FA Aç
            </button>
          </div>

          <form onSubmit={handleCreateUser} className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
            <h2 className="mb-3 flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <Plus className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> Yeni Lokal Kullanıcı Ekle
            </h2>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-6">
              <input required value={uName} onChange={(e) => setUName(e.target.value)} placeholder="Kullanıcı Adı" className={inputCls} />
              <input required type="email" value={uEmail} onChange={(e) => setUEmail(e.target.value)} placeholder="E-posta (2FA için)" className={inputCls} />
              <input value={uFull} onChange={(e) => setUFull(e.target.value)} placeholder="Ad Soyad" className={inputCls} />
              <input required type="password" minLength={10} maxLength={128} value={uPass} onChange={(e) => setUPass(e.target.value)} placeholder="Şifre (en az 10 karakter, 3 karakter sınıfı)" className={inputCls} />
              <select value={uRole} onChange={(e) => setURole(e.target.value)} className={inputCls}>
                <option value="super_admin">Super Admin</option>
                <option value="network_engineer">Network Engineer (L3)</option>
                <option value="helpdesk">Helpdesk / L2</option>
                <option value="read_only">Read-Only / Auditor</option>
              </select>
              <button type="submit" className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500">
                Kullanıcı Oluştur
              </button>
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Şifre kuralı: en az 10 karakter; küçük harf, büyük harf, rakam ve sembol sınıflarından en az 3 tanesi.
            </p>
            <label className="mt-3 inline-flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
              <input type="checkbox" checked={u2fa} onChange={(e) => setU2fa(e.target.checked)} className="accent-cyan-600 dark:accent-cyan-500" />
              Bu yeni kullanıcı için E-posta 2FA aktif olsun
            </label>
          </form>

          <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/70 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Kullanıcı</th>
                    <th className="px-4 py-3">Kaynak</th>
                    <th className="px-4 py-3">Rol (RBAC)</th>
                    <th className="px-4 py-3">Cihaz Yetkisi</th>
                    <th className="px-4 py-3">2FA</th>
                    <th className="px-4 py-3">Durum</th>
                    <th className="px-4 py-3 text-right">İşlem</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                  {users.map((u) => {
                    const isLocked = u.locked_until && new Date(u.locked_until) > new Date();
                    return (
                      <tr key={u.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                        <td className="px-4 py-3">
                          <div className="font-semibold text-slate-900 dark:text-white">{u.full_name || u.username}</div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">
                            @{u.username} • {u.email}
                          </div>
                        </td>
                        <td className="px-4 py-3 uppercase text-slate-500 dark:text-slate-400">{u.auth_source}</td>
                        <td className="px-4 py-3">
                          <select
                            value={u.role}
                            onChange={(e) => handleRoleChange(u, e.target.value)}
                            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-800 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
                          >
                            <option value="super_admin">Super Admin</option>
                            <option value="network_engineer">Network Engineer (L3)</option>
                            <option value="helpdesk">Helpdesk / L2</option>
                            <option value="read_only">Read-Only / Auditor</option>
                          </select>
                        </td>
                        <td className="px-4 py-3">
                          {u.role === 'super_admin' ? (
                            <span className="inline-flex items-center gap-1 rounded-full border border-slate-200 bg-slate-50 px-2.5 py-0.5 text-[11px] font-medium text-slate-600 dark:border-slate-700 dark:bg-slate-800/70 dark:text-slate-300">
                              <Shield className="h-3 w-3 text-cyan-600 dark:text-cyan-400" /> Tüm Cihazlar (Admin)
                            </span>
                          ) : (
                            <button
                              type="button"
                              onClick={() => openScopeModal(u)}
                              title={
                                u.restrict_devices
                                  ? `Yetkili cihazlar: ${u.allowed_device_hostnames.join(', ') || 'Hiçbiri'}`
                                  : 'Tüm cihazlara erişebilir — kısıtlamak için tıklayın'
                              }
                              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium transition ${
                                u.restrict_devices
                                  ? u.allowed_device_ids.length === 0
                                    ? 'border-rose-300 bg-rose-50 text-rose-700 hover:bg-rose-100 dark:border-rose-500/40 dark:bg-rose-500/15 dark:text-rose-300'
                                    : 'border-amber-300 bg-amber-50 text-amber-800 hover:bg-amber-100 dark:border-amber-500/40 dark:bg-amber-500/15 dark:text-amber-300'
                                  : 'border-cyan-200 bg-cyan-50 text-cyan-700 hover:bg-cyan-100 dark:border-cyan-500/30 dark:bg-cyan-500/10 dark:text-cyan-300'
                              }`}
                            >
                              {u.restrict_devices ? (
                                u.allowed_device_ids.length === 0 ? (
                                  <>
                                    <Lock className="h-3 w-3" /> 0 Cihaz (Onay Bekliyor)
                                  </>
                                ) : (
                                  <>
                                    <Lock className="h-3 w-3" /> {u.allowed_device_ids.length} /{' '}
                                    {u.role === 'helpdesk'
                                      ? devices.filter((d) => !isCoreDevice(d)).length
                                      : devices.length}{' '}
                                    Cihaz
                                  </>
                                )
                              ) : (
                                <>
                                  <Server className="h-3 w-3" />{' '}
                                  {u.role === 'helpdesk' ? "Tüm Kenar Switch'ler" : 'Tüm Cihazlar'}
                                </>
                              )}
                            </button>
                          )}
                        </td>
                        <td className="px-4 py-3">
                          {u.auth_source === 'radius' ? (
                            <span
                              title="2FA doğrulaması kurumsal RADIUS sunucusu üzerinden yönetilir"
                              className="inline-flex items-center gap-1 rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 text-[11px] font-medium text-indigo-700 dark:border-indigo-500/40 dark:bg-indigo-500/15 dark:text-indigo-300"
                            >
                              <ShieldCheck className="h-3 w-3" /> RADIUS 2FA
                            </span>
                          ) : u.global_2fa_enforced ? (
                            <span
                              title="Sistem Ayarları üzerinden tüm kullanıcılar için zorunlu"
                              className="inline-flex items-center gap-1 rounded-full border border-emerald-300 bg-emerald-50 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-500/15 dark:text-emerald-300"
                            >
                              <ShieldCheck className="h-3 w-3" /> Zorunlu (Global)
                            </span>
                          ) : (
                            <button
                              onClick={() => handleToggle2fa(u)}
                              title={
                                u.global_2fa_exempt
                                  ? 'Yerel admin hesabı Global 2FA zorunluluğundan muaftır; isterseniz manuel açabilirsiniz'
                                  : 'E-posta 2FA durumunu değiştir'
                              }
                              className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                                u.two_factor_enabled
                                  ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-500/15 dark:text-emerald-300'
                                  : 'border-slate-200 bg-slate-100 text-slate-500 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400'
                              }`}
                            >
                              <ShieldCheck className="h-3 w-3" />{' '}
                              {u.two_factor_enabled
                                ? 'Aktif'
                                : u.global_2fa_exempt
                                ? 'Kapalı (Muaf)'
                                : 'Kapalı'}
                            </button>
                          )}
                        </td>
                        <td className="px-4 py-3">
                          {isLocked ? (
                            <StatusBadge status="blocked" label="Kilitli" />
                          ) : (
                            <StatusBadge status={u.is_active ? 'online' : 'offline'} label={u.is_active ? 'Aktif' : 'Pasif'} />
                          )}
                        </td>
                        <td className="px-4 py-3 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            {isLocked && (
                              <button
                                onClick={() => handleUnlock(u)}
                                title="Kilidi Aç"
                                className="inline-flex items-center gap-1 rounded-lg border border-amber-300 bg-amber-50 px-2.5 py-1 text-[11px] text-amber-800 hover:bg-amber-100 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-300 dark:hover:bg-amber-500/20"
                              >
                                <LockOpen className="h-3 w-3" /> Kilidi Aç
                              </button>
                            )}
                            <button
                              onClick={() => handleDeleteUser(u)}
                              title="Sil"
                              className="rounded-lg border border-slate-300 bg-white p-1.5 text-slate-500 hover:border-rose-300 hover:text-rose-600 dark:border-slate-700 dark:bg-transparent dark:text-slate-400 dark:hover:border-rose-500/40 dark:hover:text-rose-400"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      ) : (
        <div className="space-y-5">
          <form onSubmit={handleCreateCred} className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
            <h2 className="mb-3 flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <KeyRound className="h-4 w-4 text-cyan-600 dark:text-cyan-400" /> Yeni Şifreli Cisco SSH Kimlik Profili (Vault)
            </h2>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-6">
              <input required value={cName} onChange={(e) => setCName(e.target.value)} placeholder="Profil Adı (örn. DC-Cisco-SSH)" className={inputCls} />
              <input value={cDesc} onChange={(e) => setCDesc(e.target.value)} placeholder="Açıklama" className={inputCls} />
              <input required value={cUser} onChange={(e) => setCUser(e.target.value)} placeholder="SSH Kullanıcı Adı" className={inputCls} />
              <input required type="password" value={cPass} onChange={(e) => setCPass(e.target.value)} placeholder="SSH Şifresi" className={inputCls} />
              <input type="password" value={cEnable} onChange={(e) => setCEnable(e.target.value)} placeholder="Enable Secret (opsiyonel)" className={inputCls} />
              <button type="submit" className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500">
                Vault'a Şifrele
              </button>
            </div>
          </form>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {creds.map((c) => (
              <div
                key={c.id}
                className="flex items-start justify-between rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900/70"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-bold text-slate-900 dark:text-white">{c.name}</span>
                    <span className="rounded bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300">
                      AES/Fernet Şifreli
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{c.description || 'Açıklama yok'}</p>
                  <div className="mt-3 flex flex-wrap gap-3 text-[11px] text-slate-600 dark:text-slate-300">
                    <span>
                      Kullanıcı: <strong className="font-mono text-cyan-700 dark:text-cyan-300">{c.username}</strong>
                    </span>
                    <span>Enable Secret: {c.has_enable_secret ? 'Tanımlı (Şifreli)' : 'Yok'}</span>
                    <span>Bağlı Cihaz: {c.device_count}</span>
                  </div>
                </div>
                <button
                  onClick={() => handleDeleteCred(c)}
                  className="rounded-lg border border-slate-300 bg-white p-1.5 text-slate-500 hover:border-rose-300 hover:text-rose-600 dark:border-slate-700 dark:bg-transparent dark:text-slate-400 dark:hover:border-rose-500/40 dark:hover:text-rose-400"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Per-User Device Scope Modal */}
      {scopeUser && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-4 backdrop-blur-sm dark:bg-slate-950/75">
          <div className="w-full max-w-2xl rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4 dark:border-slate-800">
              <div>
                <h3 className="flex items-center gap-2 text-base font-bold text-slate-900 dark:text-white">
                  <Server className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
                  Cihaz Erişim Yetkisi — @{scopeUser.username}
                </h3>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  {scopeUser.full_name || scopeUser.username} ({scopeUser.role_label}) kullanıcısının erişebileceği
                  switch'leri belirleyin.
                </p>
              </div>
              <button
                onClick={() => setScopeUser(null)}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 p-6">
              {/* Mode selector */}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <button
                  type="button"
                  onClick={() => setScopeRestricted(false)}
                  className={`rounded-xl border p-3.5 text-left transition ${
                    !scopeRestricted
                      ? 'border-cyan-500 bg-cyan-50/70 ring-1 ring-cyan-500/30 dark:border-cyan-500/60 dark:bg-cyan-500/10'
                      : 'border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-slate-950/50 dark:hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center gap-2 text-xs font-bold text-slate-900 dark:text-white">
                    <Server className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" />
                    {scopeUser.role === 'helpdesk'
                      ? "Tüm Kenar Switch'ler (Omurga Hariç)"
                      : 'Tüm Cihazlar (Kısıtlama Yok)'}
                  </div>
                  <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                    {scopeUser.role === 'helpdesk'
                      ? 'Tüm kenar (access) switchlere erişir; Omurga / Core / BB cihazları her zaman gizlenir.'
                      : 'Kullanıcı envanterdeki tüm cihazları görür ve rol yetkisine göre işlem yapabilir.'}
                  </p>
                </button>

                <button
                  type="button"
                  onClick={() => setScopeRestricted(true)}
                  className={`rounded-xl border p-3.5 text-left transition ${
                    scopeRestricted
                      ? 'border-amber-500 bg-amber-50/70 ring-1 ring-amber-500/30 dark:border-amber-500/60 dark:bg-amber-500/10'
                      : 'border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-slate-950/50 dark:hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center gap-2 text-xs font-bold text-slate-900 dark:text-white">
                    <Lock className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />
                    Sadece Seçili Cihazlar
                  </div>
                  <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                    Omurga (Core) gibi kritik cihazlar gizlenir; kullanıcı yalnızca işaretli cihazlara erişebilir.
                  </p>
                </button>
              </div>

              {scopeRestricted && (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="relative min-w-[200px] flex-1">
                      <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-400" />
                      <input
                        value={scopeSearch}
                        onChange={(e) => setScopeSearch(e.target.value)}
                        placeholder="Hostname, IP, lokasyon veya etiket ara..."
                        className="w-full rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                      />
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                      <button
                        type="button"
                        onClick={selectNonCoreDevices}
                        className="inline-flex items-center gap-1 rounded-lg border border-amber-300 bg-amber-50 px-2.5 py-1.5 font-semibold text-amber-800 hover:bg-amber-100 dark:border-amber-500/40 dark:bg-amber-500/15 dark:text-amber-300"
                      >
                        <CheckSquare className="h-3 w-3" /> Omurga / Core Hariç Seç
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setScopeSelectedIds(
                            devices
                              .filter((d) => !(scopeUser.role === 'helpdesk' && isCoreDevice(d)))
                              .map((d) => d.id)
                          )
                        }
                        className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300"
                      >
                        Tümü
                      </button>
                      <button
                        type="button"
                        onClick={() => setScopeSelectedIds([])}
                        className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300"
                      >
                        Temizle
                      </button>
                    </div>
                  </div>

                  {/* One-click Location / Group toggle pills */}
                  {devices.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                        Grup / Lokasyon:
                      </span>
                      {Array.from(new Set(devices.map((d) => d.location)))
                        .sort((a, b) => a.localeCompare(b, 'tr'))
                        .map((loc) => {
                          const groupIds = devices
                            .filter(
                              (d) =>
                                d.location === loc &&
                                !(scopeUser.role === 'helpdesk' && isCoreDevice(d))
                            )
                            .map((d) => d.id);
                          if (groupIds.length === 0) return null;
                          const allSelected = groupIds.every((id) => scopeSelectedIds.includes(id));
                          return (
                            <button
                              key={loc}
                              type="button"
                              onClick={() => {
                                if (allSelected) {
                                  setScopeSelectedIds((prev) => prev.filter((id) => !groupIds.includes(id)));
                                } else {
                                  setScopeSelectedIds((prev) => Array.from(new Set([...prev, ...groupIds])));
                                }
                              }}
                              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium transition ${
                                allSelected
                                  ? 'border-cyan-400 bg-cyan-50 text-cyan-800 dark:border-cyan-500/50 dark:bg-cyan-500/20 dark:text-cyan-200'
                                  : 'border-slate-200 bg-white text-slate-600 hover:border-slate-300 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300'
                              }`}
                            >
                              {allSelected ? '✓ ' : '+ '}
                              {loc} ({groupIds.length})
                            </button>
                          );
                        })}
                    </div>
                  )}

                  <div className="max-h-[290px] divide-y divide-slate-200 overflow-y-auto rounded-xl border border-slate-200 bg-slate-50/50 dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-950/60">
                    {devices
                      .filter((d) => {
                        if (!scopeSearch.trim()) return true;
                        const q = scopeSearch.toLowerCase();
                        return `${d.hostname} ${d.ip_address} ${d.location} ${d.model} ${d.tags}`
                          .toLowerCase()
                          .includes(q);
                      })
                      .map((d) => {
                        const isCore = isCoreDevice(d);
                        const lockedForHelpdesk = scopeUser.role === 'helpdesk' && isCore;
                        const checked = !lockedForHelpdesk && scopeSelectedIds.includes(d.id);
                        return (
                          <label
                            key={d.id}
                            title={
                              lockedForHelpdesk
                                ? 'Güvenlik politikası: Helpdesk kullanıcıları Omurga / Core / BB cihazlarına erişemez.'
                                : undefined
                            }
                            className={`flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs transition ${
                              lockedForHelpdesk
                                ? 'cursor-not-allowed bg-rose-50/40 opacity-60 dark:bg-rose-950/20'
                                : checked
                                ? 'cursor-pointer bg-cyan-50/80 dark:bg-cyan-500/10'
                                : 'cursor-pointer hover:bg-white dark:hover:bg-slate-900/70'
                            }`}
                          >
                            <div className="flex items-center gap-3 min-w-0">
                              <input
                                type="checkbox"
                                checked={checked}
                                disabled={lockedForHelpdesk}
                                onChange={() => !lockedForHelpdesk && toggleScopeDevice(d.id)}
                                className="h-4 w-4 rounded accent-cyan-600 disabled:cursor-not-allowed"
                              />
                              <div className="min-w-0">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="font-mono font-bold text-slate-900 dark:text-white">
                                    {d.hostname}
                                  </span>
                                  <span className="font-mono text-[11px] text-slate-500">{d.ip_address}</span>
                                  {isCore && (
                                    <span className="rounded bg-rose-100 px-1.5 py-0.5 text-[10px] font-semibold text-rose-700 dark:bg-rose-500/20 dark:text-rose-300">
                                      {lockedForHelpdesk ? 'Omurga / BB (Helpdesk Engelli)' : 'Omurga / Core'}
                                    </span>
                                  )}
                                </div>
                                <div className="truncate text-[11px] text-slate-500 dark:text-slate-400">
                                  {d.model} • {d.location}
                                  {d.tags ? ` • ${d.tags}` : ''}
                                </div>
                              </div>
                            </div>
                            <StatusBadge status={d.status} />
                          </label>
                        );
                      })}
                    {devices.length === 0 && (
                      <div className="p-6 text-center text-xs text-slate-500">Envanterde henüz cihaz yok.</div>
                    )}
                  </div>

                  <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                    <span>
                      Seçili yetkili cihaz:{' '}
                      <strong className="text-slate-900 dark:text-white">
                        {scopeSelectedIds.length} / {devices.length}
                      </strong>
                    </span>
                    {scopeSelectedIds.length === 0 && (
                      <span className="text-rose-600 dark:text-rose-400">
                        Uyarı: Hiç cihaz seçilmezse kullanıcı envanterde cihaz göremez.
                      </span>
                    )}
                  </div>
                </div>
              )}
            </div>

            <div className="flex items-center justify-end gap-2 border-t border-slate-200 px-6 py-4 dark:border-slate-800">
              <button
                type="button"
                onClick={() => setScopeUser(null)}
                className="rounded-xl border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-transparent dark:text-slate-300 dark:hover:bg-slate-800"
              >
                İptal
              </button>
              <button
                type="button"
                onClick={handleSaveScope}
                disabled={scopeSaving}
                className="rounded-xl bg-cyan-600 px-5 py-2 text-xs font-semibold text-white shadow-lg shadow-cyan-600/20 hover:bg-cyan-500 disabled:opacity-50"
              >
                {scopeSaving ? 'Kaydediliyor...' : 'Yetkiyi Kaydet'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
