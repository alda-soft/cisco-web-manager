import React, { useState } from 'react';
import { CheckCircle2, PlugZap, Plus, X, XCircle } from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import type { CredentialProfile, DeviceItem, DeviceLocationItem } from '../types';

interface DeviceModalProps {
  device: DeviceItem | null;
  credentials: CredentialProfile[];
  locations: DeviceLocationItem[];
  onLocationCreated?: (loc: DeviceLocationItem) => void;
  onClose: () => void;
  onSaved: () => void;
}

export const DeviceModal: React.FC<DeviceModalProps> = ({
  device,
  credentials,
  locations,
  onLocationCreated,
  onClose,
  onSaved,
}) => {
  const { hasPermission } = useAuth();
  // Binding a vault profile needs manage_credentials (backend: devices.py _require_credential_rights).
  const canBindProfile = hasPermission('manage_credentials');
  const [hostname, setHostname] = useState(device?.hostname || '');
  const [ipAddress, setIpAddress] = useState(device?.ip_address || '');
  const [sshPort, setSshPort] = useState(device?.ssh_port || 22);
  const [deviceType, setDeviceType] = useState<'cisco_ios' | 'cisco_xe' | 'cisco_nxos'>(
    device?.device_type || 'cisco_xe'
  );
  const [driverMode, setDriverMode] = useState<'mock' | 'netmiko'>(device?.driver_mode || 'netmiko');
  const [legacySsh, setLegacySsh] = useState(device?.legacy_ssh || false);
  const [model, setModel] = useState(device?.model || '');
  const [iosVersion, setIosVersion] = useState(device?.ios_version || '');
  const [localLocations, setLocalLocations] = useState<DeviceLocationItem[]>(locations);
  const [location, setLocation] = useState(device?.location || locations[0]?.name || 'İstanbul Merkez');
  const [showNewLocation, setShowNewLocation] = useState(false);
  const [newLocationName, setNewLocationName] = useState('');
  const [creatingLocation, setCreatingLocation] = useState(false);
  const [tags, setTags] = useState(device?.tags || '');
  const [credMode, setCredMode] = useState<'profile' | 'custom'>(
    device?.credential_profile_id || (!device && canBindProfile && credentials.length > 0) ? 'profile' : 'custom'
  );
  const [profileId, setProfileId] = useState<string>(
    device?.credential_profile_id
      ? String(device.credential_profile_id)
      : canBindProfile && credentials[0]
        ? String(credentials[0].id)
        : ''
  );
  const [customUsername, setCustomUsername] = useState('');
  const [customPassword, setCustomPassword] = useState('');
  const [customEnable, setCustomEnable] = useState('');

  const [testResult, setTestResult] = useState<{ success: boolean; message: string } | null>(null);
  const [testing, setTesting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const inputCls =
    'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white';

  const handleQuickCreateLocation = async () => {
    const trimmed = newLocationName.trim();
    if (trimmed.length < 2) {
      setError('Lokasyon / Grup adı en az 2 karakter olmalıdır.');
      return;
    }
    setCreatingLocation(true);
    setError(null);
    try {
      const created = await apiRequest<DeviceLocationItem>('/api/locations', {
        method: 'POST',
        body: JSON.stringify({ name: trimmed, description: '' }),
      });
      setLocalLocations((prev) =>
        [...prev, created].sort((a, b) => a.name.localeCompare(b.name, 'tr'))
      );
      setLocation(created.name);
      setNewLocationName('');
      setShowNewLocation(false);
      onLocationCreated?.(created);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Lokasyon oluşturulamadı.');
    } finally {
      setCreatingLocation(false);
    }
  };

  const handleTest = async () => {
    setTesting(true);
    setTestResult(null);
    setError(null);
    try {
      const res = await apiRequest<{
        success: boolean;
        message: string;
        hostname?: string;
        model?: string;
        ios_version?: string;
        latency_ms: number;
      }>('/api/devices/test-connection', {
        method: 'POST',
        body: JSON.stringify({
          ip_address: ipAddress,
          ssh_port: Number(sshPort),
          device_type: deviceType,
          driver_mode: driverMode,
          legacy_ssh: legacySsh,
          credential_profile_id: credMode === 'profile' && profileId ? Number(profileId) : null,
          custom_username: credMode === 'custom' ? customUsername : '',
          custom_password: credMode === 'custom' ? customPassword : '',
          custom_enable_secret: credMode === 'custom' ? customEnable : '',
        }),
      });
      setTestResult({ success: res.success, message: `${res.message} (${res.latency_ms} ms)` });
      if (res.success) {
        if (res.hostname && !hostname.trim()) setHostname(res.hostname);
        if (res.model) setModel(res.model);
        if (res.ios_version) setIosVersion(res.ios_version);
      }
    } catch (err) {
      setTestResult({ success: false, message: err instanceof ApiError ? err.message : 'Test başarısız.' });
    } finally {
      setTesting(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const payload = {
        hostname,
        ip_address: ipAddress,
        ssh_port: Number(sshPort),
        device_type: deviceType,
        driver_mode: driverMode,
        legacy_ssh: legacySsh,
        model: model.trim() || 'Unknown',
        ios_version: iosVersion.trim() || 'Unknown',
        location,
        tags,
        credential_profile_id: credMode === 'profile' && profileId ? Number(profileId) : null,
        custom_username: credMode === 'custom' ? customUsername : '',
        custom_password: credMode === 'custom' ? customPassword : '',
        custom_enable_secret: credMode === 'custom' ? customEnable : '',
      };

      if (device) {
        await apiRequest(`/api/devices/${device.id}`, { method: 'PUT', body: JSON.stringify(payload) });
      } else {
        await apiRequest('/api/devices', { method: 'POST', body: JSON.stringify(payload) });
      }
      onSaved();
      onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Cihaz kaydedilemedi.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4 backdrop-blur-sm dark:bg-black/70">
      <form
        onSubmit={handleSubmit}
        className="flex max-h-[92vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-slate-700 dark:bg-slate-900"
      >
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4 dark:border-slate-800">
          <h3 className="text-lg font-bold text-slate-900 dark:text-white">
            {device ? `Cihaz Düzenle: ${device.hostname}` : 'Yeni Cisco Cihaz Ekle'}
          </h3>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1 text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-6">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">Hostname *</label>
              <input required value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="SW-IST-KAT3-01" className={inputCls} />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">IP Adresi / FQDN *</label>
              <input required value={ipAddress} onChange={(e) => setIpAddress(e.target.value)} placeholder="10.10.10.25" className={inputCls} />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">Cihaz Tipi</label>
              <select
                value={deviceType}
                onChange={(e) => setDeviceType(e.target.value as 'cisco_ios' | 'cisco_xe' | 'cisco_nxos')}
                className={inputCls}
              >
                <option value="cisco_ios">Cisco IOS (cisco_ios)</option>
                <option value="cisco_xe">Cisco IOS-XE (cisco_xe)</option>
                <option value="cisco_nxos">Cisco NX-OS (cisco_nxos)</option>
              </select>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">SSH Port</label>
                <input type="number" value={sshPort} onChange={(e) => setSshPort(Number(e.target.value))} className={inputCls} />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">Bağlantı Sürücüsü</label>
                <select
                  value={driverMode}
                  onChange={(e) => setDriverMode(e.target.value as 'mock' | 'netmiko')}
                  className={inputCls}
                >
                  <option value="netmiko">Gerçek SSH (Netmiko)</option>
                  <option value="mock">Simülatör (Mock Switch)</option>
                </select>
              </div>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">Model</label>
              <input value={model} onChange={(e) => setModel(e.target.value)} placeholder="Catalyst 9200L-24P-4X" className={inputCls} />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">IOS Sürümü</label>
              <input value={iosVersion} onChange={(e) => setIosVersion(e.target.value)} placeholder="17.9.4a" className={inputCls} />
            </div>
            <div>
              <div className="mb-1 flex items-center justify-between">
                <label className="text-xs font-medium text-slate-700 dark:text-slate-300">Lokasyon / Grup</label>
                <button
                  type="button"
                  onClick={() => {
                    setShowNewLocation((v) => !v);
                    setError(null);
                  }}
                  className="inline-flex items-center gap-0.5 text-[11px] font-semibold text-cyan-600 hover:text-cyan-700 dark:text-cyan-400 dark:hover:text-cyan-300"
                >
                  <Plus className="h-3 w-3" /> {showNewLocation ? 'Kapat' : 'Yeni Ekle'}
                </button>
              </div>
              {showNewLocation ? (
                <div className="flex gap-1.5">
                  <input
                    value={newLocationName}
                    onChange={(e) => setNewLocationName(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        handleQuickCreateLocation();
                      }
                    }}
                    placeholder="Örn. Omurga / Kat 2 / Kamera Ağı"
                    className={inputCls}
                    autoFocus
                  />
                  <button
                    type="button"
                    disabled={creatingLocation}
                    onClick={handleQuickCreateLocation}
                    className="shrink-0 rounded-lg bg-cyan-600 px-3 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                  >
                    {creatingLocation ? '...' : 'Ekle'}
                  </button>
                </div>
              ) : (
                <select value={location} onChange={(e) => setLocation(e.target.value)} className={inputCls}>
                  {localLocations.length === 0 && <option value={location}>{location}</option>}
                  {localLocations.length > 0 &&
                    !localLocations.some((l) => l.name === location) &&
                    location && <option value={location}>{location}</option>}
                  {localLocations.map((loc) => (
                    <option key={loc.id} value={loc.name}>
                      {loc.name}
                    </option>
                  ))}
                </select>
              )}
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">Etiketler (virgülle)</label>
              <input value={tags} onChange={(e) => setTags(e.target.value)} placeholder="access,poe,kat3" className={inputCls} />
            </div>
          </div>

          <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
            <input type="checkbox" checked={legacySsh} onChange={(e) => setLegacySsh(e.target.checked)} className="h-4 w-4 accent-cyan-600 dark:accent-cyan-500" />
            Eski Cisco IOS cihazları için Legacy SSH algoritmalarını etkinleştir
          </label>

          {/* Credential Vault Selection */}
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="mb-3 flex items-center justify-between">
              <span className="text-xs font-semibold text-cyan-700 dark:text-cyan-300">
                SSH Kimlik Bilgileri (Fernet Vault Şifreli)
              </span>
              <div className="inline-flex rounded-lg border border-slate-300 bg-white p-0.5 text-xs dark:border-slate-700 dark:bg-slate-900">
                <button
                  type="button"
                  onClick={() => setCredMode('profile')}
                  disabled={!canBindProfile && !device?.credential_profile_id}
                  title={
                    !canBindProfile && !device?.credential_profile_id
                      ? 'Vault profili bağlamak için kimlik yönetimi (manage_credentials) yetkisi gerekir.'
                      : undefined
                  }
                  className={`rounded-md px-2.5 py-1 disabled:cursor-not-allowed disabled:opacity-40 ${
                    credMode === 'profile'
                      ? 'bg-cyan-50 text-cyan-700 dark:bg-cyan-500/20 dark:text-cyan-300'
                      : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  Vault Profili Seç
                </button>
                <button
                  type="button"
                  onClick={() => setCredMode('custom')}
                  className={`rounded-md px-2.5 py-1 ${
                    credMode === 'custom'
                      ? 'bg-cyan-50 text-cyan-700 dark:bg-cyan-500/20 dark:text-cyan-300'
                      : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  Cihaza Özel
                </button>
              </div>
            </div>

            {credMode === 'profile' ? (
              <select
                value={profileId}
                onChange={(e) => setProfileId(e.target.value)}
                disabled={!canBindProfile}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
              >
                <option value="">Profil seçiniz...</option>
                {credentials.map((c) => (
                  <option key={c.id} value={String(c.id)}>
                    {c.name} ({c.username})
                  </option>
                ))}
              </select>
            ) : (
              <>
              {!canBindProfile && !device && (
                <p className="mb-2 text-[11px] text-slate-500 dark:text-slate-400">
                  Vault profili bağlama yetkiniz yok. Cihaza özel kimlik girebilir veya alanları boş bırakıp bir yöneticinin
                  sonradan atamasını isteyebilirsiniz.
                </p>
              )}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <input
                  value={customUsername}
                  onChange={(e) => setCustomUsername(e.target.value)}
                  placeholder="SSH Kullanıcı Adı"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
                <input
                  type="password"
                  value={customPassword}
                  onChange={(e) => setCustomPassword(e.target.value)}
                  placeholder="SSH Şifresi"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
                <input
                  type="password"
                  value={customEnable}
                  onChange={(e) => setCustomEnable(e.target.value)}
                  placeholder="Enable Secret (opsiyonel)"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </div>
              </>
            )}
          </div>

          {testResult && (
            <div
              className={`flex items-center gap-2 rounded-xl border p-3 text-xs ${
                testResult.success
                  ? 'border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-300'
                  : 'border-rose-300 bg-rose-50 text-rose-700 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-300'
              }`}
            >
              {testResult.success ? <CheckCircle2 className="h-4 w-4 shrink-0" /> : <XCircle className="h-4 w-4 shrink-0" />}
              {testResult.message}
            </div>
          )}

          {error && (
            <div className="rounded-xl border border-rose-300 bg-rose-50 p-3 text-xs text-rose-700 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-300">
              {error}
            </div>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-slate-200 bg-slate-50 px-6 py-4 dark:border-slate-800 dark:bg-slate-900">
          <button
            type="button"
            disabled={testing || !ipAddress}
            onClick={handleTest}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-300 bg-cyan-50 px-3.5 py-2 text-xs font-semibold text-cyan-700 hover:bg-cyan-100 disabled:opacity-50 dark:border-cyan-500/40 dark:bg-cyan-500/10 dark:text-cyan-300 dark:hover:bg-cyan-500/20"
          >
            <PlugZap className="h-4 w-4" /> {testing ? 'Test Ediliyor...' : 'Bağlantıyı Test Et'}
          </button>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-transparent dark:text-slate-300 dark:hover:bg-slate-800"
            >
              İptal
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded-lg bg-cyan-600 px-5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
            >
              {saving ? 'Kaydediliyor...' : 'Kaydet'}
            </button>
          </div>
        </div>
      </form>
    </div>
  );
};
