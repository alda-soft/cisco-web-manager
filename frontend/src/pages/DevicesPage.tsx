import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Camera,
  Download,
  Edit3,
  ExternalLink,
  KeyRound,
  Layers,
  MapPin,
  Plus,
  RefreshCw,
  Search,
  Shield,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { apiRequest, ApiError, downloadFile } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import type { CredentialProfile, DeviceItem, DeviceLocationItem } from '../types';
import { StatusBadge } from '../components/StatusBadge';
import { DeviceModal } from '../components/DeviceModal';

export const DevicesPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const canManageCredentials = hasPermission('manage_credentials');
  const canManage = hasPermission('manage_devices');
  const canBackupAll = hasPermission('manage_backups');
  const canRunBulk = hasPermission('run_bulk_operations');
  const [backingUpAll, setBackingUpAll] = useState(false);

  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [credentials, setCredentials] = useState<CredentialProfile[]>([]);
  const [managedLocations, setManagedLocations] = useState<DeviceLocationItem[]>([]);
  const [showLocationsModal, setShowLocationsModal] = useState(false);
  const [newLocName, setNewLocName] = useState('');
  const [newLocDesc, setNewLocDesc] = useState('');
  const [locError, setLocError] = useState<string | null>(null);
  const [locSaving, setLocSaving] = useState(false);
  const [search, setSearch] = useState('');
  const [locationFilter, setLocationFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [testingId, setTestingId] = useState<number | null>(null);
  const [refreshingAll, setRefreshingAll] = useState(false);
  const [modalDevice, setModalDevice] = useState<DeviceItem | null | undefined>(undefined);
  const [notice, setNotice] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [devs, creds, locs] = await Promise.all([
        apiRequest<DeviceItem[]>('/api/devices'),
        apiRequest<CredentialProfile[]>('/api/credentials').catch(() => [] as CredentialProfile[]),
        apiRequest<DeviceLocationItem[]>('/api/locations'),
      ]);
      setDevices(devs);
      setCredentials(creds);
      setManagedLocations(locs);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const locations = Array.from(
    new Set([...managedLocations.map((l) => l.name), ...devices.map((d) => d.location)])
  ).sort((a, b) => a.localeCompare(b, 'tr'));

  const handleCreateLocation = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocError(null);
    setLocSaving(true);
    try {
      const created = await apiRequest<DeviceLocationItem>('/api/locations', {
        method: 'POST',
        body: JSON.stringify({ name: newLocName, description: newLocDesc }),
      });
      setManagedLocations((prev) => [...prev, created].sort((a, b) => a.name.localeCompare(b.name, 'tr')));
      setNewLocName('');
      setNewLocDesc('');
      setNotice(`Yeni lokasyon / grup oluşturuldu: ${created.name}`);
    } catch (err) {
      setLocError(err instanceof ApiError ? err.message : 'Lokasyon oluşturulamadı.');
    } finally {
      setLocSaving(false);
    }
  };

  const handleDeleteLocation = async (loc: DeviceLocationItem) => {
    setLocError(null);
    try {
      await apiRequest(`/api/locations/${loc.id}`, { method: 'DELETE' });
      setManagedLocations((prev) => prev.filter((item) => item.id !== loc.id));
      setNotice(`'${loc.name}' lokasyonu silindi.`);
    } catch (err) {
      setLocError(err instanceof ApiError ? err.message : 'Silinemedi.');
    }
  };

  const filtered = devices.filter((d) => {
    if (search) {
      const q = search.toLowerCase();
      const hay = `${d.hostname} ${d.ip_address} ${d.model} ${d.location} ${d.tags}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    if (locationFilter && d.location !== locationFilter) return false;
    if (statusFilter && d.status !== statusFilter) return false;
    return true;
  });

  const handleTest = async (device: DeviceItem) => {
    setTestingId(device.id);
    setNotice(null);
    try {
      const res = await apiRequest<{ success: boolean; message: string; latency_ms: number }>(
        `/api/devices/${device.id}/test`,
        { method: 'POST' }
      );
      setNotice(`${device.hostname}: ${res.message} (${res.latency_ms} ms)`);
      await loadData();
    } catch (err) {
      setNotice(err instanceof ApiError ? err.message : 'Test başarısız.');
    } finally {
      setTestingId(null);
    }
  };

  const handleRefreshAll = async () => {
    setRefreshingAll(true);
    setNotice(null);
    try {
      const qs = locationFilter ? `?location=${encodeURIComponent(locationFilter)}` : '';
      const res = await apiRequest<{
        total: number;
        online: number;
        offline: number;
        duration_ms: number;
        message: string;
      }>(`/api/devices/refresh-all${qs}`, { method: 'POST' });
      setNotice(res.message);
      await loadData();
    } catch (err) {
      setNotice(err instanceof ApiError ? err.message : 'Toplu durum kontrolü başarısız.');
    } finally {
      setRefreshingAll(false);
    }
  };

  const handleDelete = async (device: DeviceItem) => {
    if (!window.confirm(`${device.hostname} cihazını envanterden silmek istediğinize emin misiniz?`)) return;
    await apiRequest(`/api/devices/${device.id}`, { method: 'DELETE' });
    setNotice(`${device.hostname} silindi.`);
    loadData();
  };

  const handleResetHostKey = async (device: DeviceItem) => {
    if (
      !window.confirm(
        `${device.hostname} için kayıtlı SSH host key silinsin mi?\n\nBunu yalnızca cihaz değiştirildiyse veya SSH anahtarı bilinçli olarak yenilendiyse kullanın. Sonraki bağlantıda yeni anahtar öğrenilir; beklenmedik bir değişiklikte bu işlem bir ortadaki adam (MITM) saldırısını gizleyebilir.`
      )
    )
      return;
    setNotice(null);
    try {
      const res = await apiRequest<{ removed: boolean }>(`/api/devices/${device.id}/host-key`, { method: 'DELETE' });
      setNotice(
        res.removed
          ? `${device.hostname}: SSH host key sıfırlandı; sonraki bağlantıda yeniden öğrenilecek.`
          : `${device.hostname}: kayıtlı bir SSH host key bulunamadı.`
      );
    } catch (err) {
      setNotice(err instanceof ApiError ? err.message : 'SSH host key sıfırlanamadı.');
    }
  };

  const handleCsvImport = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const formData = new FormData();
    formData.append('file', file);
    try {
      const res = await apiRequest<{ message: string }>('/api/devices/import/csv', {
        method: 'POST',
        body: formData,
      });
      setNotice(res.message);
      loadData();
    } catch (err) {
      setNotice(err instanceof ApiError ? err.message : 'CSV aktarımı başarısız.');
    } finally {
      if (fileRef.current) fileRef.current.value = '';
    }
  };

  const handleBackupAll = async () => {
    setBackingUpAll(true);
    setNotice(null);
    try {
      const res = await apiRequest<{ message: string }>('/api/backups/run-all', { method: 'POST' });
      setNotice(res.message);
      await loadData();
    } catch (err) {
      setNotice(err instanceof ApiError ? err.message : 'Toplu yedekleme başarısız.');
    } finally {
      setBackingUpAll(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Cisco Cihaz Envanteri</h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Merkezi switch/router envanteri, anlık SSH sağlık testi ve toplu CSV yönetimi
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canRunBulk && (
            <Link
              to="/bulk"
              className="inline-flex items-center gap-1.5 rounded-xl border border-indigo-300 bg-indigo-50 px-3.5 py-2 text-xs font-semibold text-indigo-700 hover:bg-indigo-100 dark:border-indigo-500/40 dark:bg-indigo-500/15 dark:text-indigo-300 dark:hover:bg-indigo-500/25"
            >
              <Layers className="h-3.5 w-3.5" /> Toplu İşlemler
            </Link>
          )}
          {canBackupAll && (
            <button
              onClick={handleBackupAll}
              disabled={backingUpAll}
              className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-300 bg-emerald-50 px-3.5 py-2 text-xs font-semibold text-emerald-700 hover:bg-emerald-100 disabled:opacity-50 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-300 dark:hover:bg-emerald-500/20"
            >
              <Camera className="h-3.5 w-3.5" /> {backingUpAll ? 'Yedekleniyor...' : 'Tümünü Yedekle'}
            </button>
          )}
          <button
            onClick={() => downloadFile('/api/devices/export/csv', 'cisco_devices_inventory.csv')}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" /> CSV Dışa Aktar
          </button>

          {canManage && (
            <>
              <input ref={fileRef} type="file" accept=".csv" className="hidden" onChange={handleCsvImport} />
              <button
                onClick={() => fileRef.current?.click()}
                className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                <Upload className="h-3.5 w-3.5" /> CSV İçe Aktar
              </button>
              <button
                onClick={() => {
                  setLocError(null);
                  setShowLocationsModal(true);
                }}
                className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                <MapPin className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" /> Lokasyon / Grup ({managedLocations.length})
              </button>
              <button
                onClick={() => setModalDevice(null)}
                className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 px-4 py-2 text-xs font-semibold text-white shadow-lg shadow-cyan-600/20 hover:bg-cyan-500"
              >
                <Plus className="h-4 w-4" /> Cihaz Ekle
              </button>
            </>
          )}
        </div>
      </div>

      {notice && (
        <div className="rounded-xl border border-cyan-200 bg-cyan-50 px-4 py-3 text-xs text-cyan-800 dark:border-cyan-500/30 dark:bg-cyan-500/10 dark:text-cyan-200">
          {notice}
        </div>
      )}

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center gap-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400 dark:text-slate-500" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Hostname, IP, model veya etiket ara..."
            className="w-full rounded-xl border border-slate-300 bg-slate-50 py-2 pl-9 pr-3 text-xs text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-500 dark:focus:bg-slate-950"
          />
        </div>

        <select
          value={locationFilter}
          onChange={(e) => setLocationFilter(e.target.value)}
          className="rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-800 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
        >
          <option value="">Tüm Lokasyonlar</option>
          {locations.map((loc) => (
            <option key={loc} value={loc}>
              {loc}
            </option>
          ))}
        </select>

        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-800 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
        >
          <option value="">Tüm Durumlar</option>
          <option value="online">Online</option>
          <option value="offline">Offline</option>
          <option value="unknown">Bilinmiyor</option>
        </select>

        <button
          type="button"
          onClick={handleRefreshAll}
          disabled={refreshingAll || loading}
          title={
            locationFilter
              ? `'${locationFilter}' grubundaki tüm cihazların SSH erişimini paralel kontrol et`
              : 'Tüm cihazların SSH erişim durumunu paralel olarak yenile'
          }
          className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-300 bg-cyan-50 px-3.5 py-2 text-xs font-semibold text-cyan-800 transition hover:bg-cyan-100 disabled:opacity-50 dark:border-cyan-500/40 dark:bg-cyan-500/15 dark:text-cyan-300 dark:hover:bg-cyan-500/25"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${refreshingAll ? 'animate-spin' : ''}`} />
          {refreshingAll
            ? 'Kontrol Ediliyor...'
            : locationFilter
            ? 'Grubu Yenile'
            : 'Tümünü Yenile'}
        </button>
      </div>

      {/* Inventory Table */}
      <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/70 dark:shadow-xl">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/70 dark:text-slate-400">
              <tr>
                <th className="px-4 py-3.5">Cihaz / Hostname</th>
                <th className="px-4 py-3.5">IP & Tip</th>
                <th className="px-4 py-3.5">Model & IOS</th>
                <th className="px-4 py-3.5">Lokasyon</th>
                <th className="px-4 py-3.5">Durum</th>
                <th className="px-4 py-3.5">Koruma</th>
                <th className="px-4 py-3.5 text-right">İşlemler</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
              {loading ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-500 dark:text-slate-400">
                    Envanter yükleniyor...
                  </td>
                </tr>
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-500">
                    {devices.length === 0 && !canManage
                      ? 'Hesabınız aktif ancak henüz yetkili olduğunuz kenar switch atanmamış. Lütfen sistem yöneticisinden cihaz erişim yetkisi talep edin.'
                      : 'Aramanızla eşleşen cihaz bulunamadı.'}
                  </td>
                </tr>
              ) : (
                filtered.map((dev) => (
                  <tr key={dev.id} className="transition hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="px-4 py-3.5">
                      <Link
                        to={`/devices/${dev.id}`}
                        className="font-semibold text-slate-900 hover:text-cyan-600 dark:text-white dark:hover:text-cyan-300"
                      >
                        {dev.hostname}
                      </Link>
                      <div className="mt-0.5 flex items-center gap-1.5 text-[11px] text-slate-500">
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] uppercase text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                          {dev.driver_mode === 'mock' ? 'Simülatör' : 'SSH'}
                        </span>
                        {dev.credential_profile_name && <span>Vault: {dev.credential_profile_name}</span>}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 font-mono text-slate-700 dark:text-slate-200">
                      <div>
                        {dev.ip_address}:{dev.ssh_port}
                      </div>
                      <div className="text-[11px] text-slate-500">{dev.device_type}</div>
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="font-medium text-slate-800 dark:text-slate-200">{dev.model}</div>
                      <div className="text-[11px] text-slate-500">v{dev.ios_version}</div>
                    </td>
                    <td className="px-4 py-3.5 text-slate-600 dark:text-slate-300">{dev.location}</td>
                    <td className="px-4 py-3.5">
                      <StatusBadge status={dev.status} />
                    </td>
                    <td className="px-4 py-3.5">
                      <span className="inline-flex items-center gap-1 rounded-md bg-cyan-50 px-2 py-1 text-[11px] font-medium text-cyan-700 dark:bg-slate-800 dark:text-cyan-300">
                        <Shield className="h-3 w-3" /> {dev.protected_port_count} Port
                      </span>
                    </td>
                    <td className="px-4 py-3.5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          onClick={() => handleTest(dev)}
                          disabled={testingId === dev.id}
                          title="Bağlantıyı Test Et"
                          className="rounded-lg border border-slate-300 bg-white p-1.5 text-slate-600 hover:border-cyan-400 hover:text-cyan-600 disabled:opacity-50 dark:border-slate-700 dark:bg-transparent dark:text-slate-300 dark:hover:border-cyan-500/40 dark:hover:text-cyan-300"
                        >
                          <RefreshCw className={`h-3.5 w-3.5 ${testingId === dev.id ? 'animate-spin' : ''}`} />
                        </button>
                        <Link
                          to={`/devices/${dev.id}`}
                          className="inline-flex items-center gap-1 rounded-lg bg-cyan-50 px-2.5 py-1.5 text-[11px] font-semibold text-cyan-700 hover:bg-cyan-100 dark:bg-cyan-500/15 dark:text-cyan-300 dark:hover:bg-cyan-500/25"
                        >
                          Yönet <ExternalLink className="h-3 w-3" />
                        </Link>
                        {canManageCredentials && (
                          <button
                            onClick={() => handleResetHostKey(dev)}
                            title="SSH host key sıfırla"
                            className="rounded-lg border border-slate-300 bg-white p-1.5 text-slate-600 hover:border-amber-300 hover:text-amber-600 dark:border-slate-700 dark:bg-transparent dark:text-slate-300 dark:hover:border-amber-500/40 dark:hover:text-amber-400"
                          >
                            <KeyRound className="h-3.5 w-3.5" />
                          </button>
                        )}
                        {canManage && (
                          <>
                            <button
                              onClick={() => setModalDevice(dev)}
                              title="Düzenle"
                              className="rounded-lg border border-slate-300 bg-white p-1.5 text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:bg-transparent dark:text-slate-300 dark:hover:bg-slate-800"
                            >
                              <Edit3 className="h-3.5 w-3.5" />
                            </button>
                            <button
                              onClick={() => handleDelete(dev)}
                              title="Sil"
                              className="rounded-lg border border-slate-300 bg-white p-1.5 text-slate-500 hover:border-rose-300 hover:text-rose-600 dark:border-slate-700 dark:bg-transparent dark:text-slate-400 dark:hover:border-rose-500/40 dark:hover:text-rose-400"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {modalDevice !== undefined && (
        <DeviceModal
          device={modalDevice}
          credentials={credentials}
          locations={managedLocations}
          onLocationCreated={(created) =>
            setManagedLocations((prev) =>
              [...prev, created].sort((a, b) => a.name.localeCompare(b.name, 'tr'))
            )
          }
          onClose={() => setModalDevice(undefined)}
          onSaved={loadData}
        />
      )}

      {/* Managed Locations / Groups Modal */}
      {showLocationsModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-4 backdrop-blur-sm dark:bg-slate-950/75">
          <div className="w-full max-w-xl rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4 dark:border-slate-800">
              <div>
                <h3 className="flex items-center gap-2 text-base font-bold text-slate-900 dark:text-white">
                  <MapPin className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
                  Lokasyon / Grup Yönetimi
                </h3>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Cihaz eklerken açılır listeden seçilebilecek standart lokasyon ve grupları yönetin.
                </p>
              </div>
              <button
                onClick={() => setShowLocationsModal(false)}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 p-6">
              <form onSubmit={handleCreateLocation} className="grid grid-cols-1 gap-2.5 sm:grid-cols-12">
                <input
                  required
                  minLength={2}
                  value={newLocName}
                  onChange={(e) => setNewLocName(e.target.value)}
                  placeholder="Yeni lokasyon / grup adı (örn. Omurga, Fabrika Kat 1)"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white sm:col-span-5"
                />
                <input
                  value={newLocDesc}
                  onChange={(e) => setNewLocDesc(e.target.value)}
                  placeholder="Açıklama (opsiyonel)"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white sm:col-span-4"
                />
                <button
                  type="submit"
                  disabled={locSaving}
                  className="inline-flex items-center justify-center gap-1 rounded-lg bg-cyan-600 px-3 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 sm:col-span-3"
                >
                  <Plus className="h-3.5 w-3.5" /> {locSaving ? 'Ekleniyor...' : 'Grup Ekle'}
                </button>
              </form>

              {locError && (
                <div className="rounded-xl border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-700 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-300">
                  {locError}
                </div>
              )}

              <div className="max-h-[300px] divide-y divide-slate-200 overflow-y-auto rounded-xl border border-slate-200 bg-slate-50/50 dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-950/60">
                {managedLocations.length === 0 ? (
                  <div className="p-6 text-center text-xs text-slate-500">Henüz tanımlı lokasyon / grup yok.</div>
                ) : (
                  managedLocations.map((loc) => (
                    <div key={loc.id} className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-slate-900 dark:text-white">{loc.name}</span>
                          <span className="rounded-full bg-slate-200/80 px-2 py-0.5 text-[10px] font-semibold text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                            {loc.device_count} cihaz
                          </span>
                        </div>
                        {loc.description && (
                          <p className="mt-0.5 truncate text-[11px] text-slate-500 dark:text-slate-400">
                            {loc.description}
                          </p>
                        )}
                      </div>
                      <button
                        type="button"
                        disabled={loc.device_count > 0}
                        onClick={() => handleDeleteLocation(loc)}
                        title={
                          loc.device_count > 0
                            ? 'Bağlı cihaz varken silinemez'
                            : 'Lokasyonu sil'
                        }
                        className="rounded-lg border border-slate-300 bg-white p-1.5 text-slate-500 hover:border-rose-300 hover:text-rose-600 disabled:cursor-not-allowed disabled:opacity-40 dark:border-slate-700 dark:bg-transparent dark:text-slate-400 dark:hover:border-rose-500/40 dark:hover:text-rose-400"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="flex justify-end border-t border-slate-200 px-6 py-3.5 dark:border-slate-800">
              <button
                type="button"
                onClick={() => setShowLocationsModal(false)}
                className="rounded-xl border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-transparent dark:text-slate-300 dark:hover:bg-slate-800"
              >
                Kapat
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
