import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertCircle, KeyRound, Lock, Network, ShieldCheck, User } from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { ThemeToggle } from '../components/ThemeToggle';
import type { LoginResponse } from '../types';

const DEMO_ACCOUNTS = [
  { label: 'Super Admin', user: 'admin', pass: 'Admin123!', badge: 'Tam Yetki' },
  { label: 'Network L3', user: 'neteng', pass: 'NetEng123!', badge: 'Cihaz/Port/Koruma' },
  { label: 'Helpdesk L2', user: 'helpdesk', pass: 'Helpdesk123!', badge: 'Sadece Access Port' },
  { label: 'Read-Only', user: 'auditor', pass: 'Auditor123!', badge: 'Salt Okunur + Maskeli' },
  { label: 'Admin + 2FA', user: 'admin2fa', pass: 'Admin123!', badge: 'E-posta OTP Testi' },
];

export const LoginPage: React.FC = () => {
  const { completeLogin, logoutNotice, clearLogoutNotice } = useAuth();
  const navigate = useNavigate();

  const [authSource, setAuthSource] = useState<'local' | 'ad' | 'radius'>('local');
  const [authMethods, setAuthMethods] = useState<{
    local: boolean;
    ad: boolean;
    radius: boolean;
    default_method: 'local' | 'ad' | 'radius';
  }>({ local: true, ad: true, radius: false, default_method: 'local' });
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [demoMode, setDemoMode] = useState(false);

  useEffect(() => {
    apiRequest<{
      local: boolean;
      ad: boolean;
      radius: boolean;
      default_method: 'local' | 'ad' | 'radius';
      demo_mode?: boolean;
    }>('/api/auth/methods')
      .then((res) => {
        setAuthMethods({
          local: res.local,
          ad: res.ad,
          radius: res.radius,
          default_method: res.default_method,
        });
        setAuthSource(res.default_method || 'local');
        if (res.demo_mode) {
          setDemoMode(true);
        }
      })
      .catch(() => {
        // Fallback: keep local + AD
      });
  }, []);

  const [challengeToken, setChallengeToken] = useState<string | null>(null);
  const [challengeType, setChallengeType] = useState<'email' | 'radius'>('email');
  const [otpCode, setOtpCode] = useState('');
  const [otpMessage, setOtpMessage] = useState('');
  const [devOtpHint, setDevOtpHint] = useState<string | null>(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    clearLogoutNotice();
    try {
      const res = await apiRequest<LoginResponse>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password, auth_source: authSource }),
      });

      if (res.requires_2fa && res.challenge_token) {
        setChallengeToken(res.challenge_token);
        setChallengeType(res.challenge_type === 'radius' ? 'radius' : 'email');
        setOtpCode('');
        setOtpMessage(res.message);
        setDevOtpHint(res.dev_otp_hint || null);
      } else if (res.access_token && res.user) {
        completeLogin(res.access_token, res.user, res.idle_timeout_minutes);
        navigate('/');
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Giriş yapılamadı.');
    } finally {
      setLoading(false);
    }
  };

  const handleVerify2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!challengeToken) return;
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<LoginResponse>('/api/auth/verify-2fa', {
        method: 'POST',
        body: JSON.stringify({ challenge_token: challengeToken, code: otpCode }),
      });
      if (res.requires_2fa && res.challenge_token) {
        setChallengeToken(res.challenge_token);
        setChallengeType(res.challenge_type === 'radius' ? 'radius' : 'email');
        setOtpCode('');
        setOtpMessage(res.message);
      } else if (res.access_token && res.user) {
        completeLogin(res.access_token, res.user, res.idle_timeout_minutes);
        navigate('/');
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Kod doğrulanamadı.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="relative flex min-h-screen items-center justify-center overflow-hidden bg-slate-100 p-4 transition-colors duration-200 dark:bg-slate-950">
      {/* Top-right Theme Toggle */}
      <div className="absolute right-5 top-5 z-20">
        <ThemeToggle compact />
      </div>

      {/* Subtle Ambient Background */}
      <div className="pointer-events-none absolute -top-40 left-1/2 h-96 w-[44rem] -translate-x-1/2 rounded-full bg-cyan-500/15 blur-3xl dark:bg-cyan-500/10" />
      <div className="pointer-events-none absolute bottom-0 right-0 h-80 w-80 rounded-full bg-blue-500/15 blur-3xl dark:bg-blue-600/10" />

      <div className="relative w-full max-w-md">
        <div className="mb-6 flex flex-col items-center text-center">
          <div className="mb-3 flex h-14 w-14 items-center justify-center rounded-2xl bg-gradient-to-br from-cyan-500 to-blue-600 shadow-xl shadow-cyan-500/20">
            <Network className="h-7 w-7 text-white" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Cisco Web Manager</h1>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Merkezi, Yetki Bazlı ve Denetlenebilir Cisco Ağ Yönetim Platformu
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white/90 p-6 shadow-xl backdrop-blur dark:border-slate-800 dark:bg-slate-900/80 dark:shadow-2xl">
          {logoutNotice && (
            <div className="mb-4 flex items-start gap-2 rounded-xl border border-amber-300 bg-amber-50 p-3 text-xs text-amber-800 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-200">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
              <span>{logoutNotice}</span>
            </div>
          )}

          {error && (
            <div className="mb-4 flex items-start gap-2 rounded-xl border border-rose-300 bg-rose-50 p-3 text-xs text-rose-700 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-200">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          {!challengeToken ? (
            <form onSubmit={handleLogin} className="space-y-4">
              {(() => {
                const tabs: Array<{ key: 'radius' | 'ad' | 'local'; label: string }> = [];
                if (authMethods.radius) tabs.push({ key: 'radius', label: 'RADIUS (2FA)' });
                if (authMethods.ad || demoMode) tabs.push({ key: 'ad', label: 'Active Directory' });
                tabs.push({ key: 'local', label: 'Yerel Hesap' });
                const colsClass = tabs.length === 3 ? 'grid-cols-3' : tabs.length === 2 ? 'grid-cols-2' : 'grid-cols-1';
                return (
                  <div className={`grid ${colsClass} gap-1 rounded-xl border border-slate-200 bg-slate-100 p-1 dark:border-slate-800 dark:bg-slate-950`}>
                    {tabs.map((t) => (
                      <button
                        key={t.key}
                        type="button"
                        onClick={() => {
                          setAuthSource(t.key);
                          setError(null);
                        }}
                        className={`rounded-lg py-2 text-xs font-semibold transition ${
                          authSource === t.key
                            ? 'bg-white text-cyan-700 shadow-sm ring-1 ring-cyan-200 dark:bg-cyan-500/20 dark:text-cyan-300 dark:shadow-none dark:ring-cyan-500/30'
                            : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
                        }`}
                      >
                        {t.label}
                      </button>
                    ))}
                  </div>
                );
              })()}

              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">Kullanıcı Adı</label>
                <div className="relative">
                  <User className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400 dark:text-slate-500" />
                  <input
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder={
                      authSource === 'radius'
                        ? 'radius.kullanici'
                        : authSource === 'ad'
                        ? 'kullanici@kurum.local'
                        : 'admin'
                    }
                    className="w-full rounded-xl border border-slate-300 bg-white py-2.5 pl-10 pr-3 text-sm text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-500"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">Şifre</label>
                <div className="relative">
                  <Lock className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400 dark:text-slate-500" />
                  <input
                    required
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••"
                    className="w-full rounded-xl border border-slate-300 bg-white py-2.5 pl-10 pr-3 text-sm text-slate-900 placeholder-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-500"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 py-2.5 text-sm font-semibold text-white shadow-lg shadow-cyan-600/20 transition hover:from-cyan-500 hover:to-blue-500 disabled:opacity-60"
              >
                {loading ? 'Doğrulanıyor...' : 'Güvenli Giriş Yap'}
              </button>
            </form>
          ) : (
            <form onSubmit={handleVerify2fa} className="space-y-4">
              <div className="flex items-center gap-2.5 rounded-xl border border-cyan-200 bg-cyan-50 p-3 text-xs text-cyan-800 dark:border-cyan-500/30 dark:bg-cyan-500/10 dark:text-cyan-200">
                <ShieldCheck className="h-5 w-5 shrink-0 text-cyan-600 dark:text-cyan-400" />
                <div>
                  <div className="font-semibold">
                    {challengeType === 'radius'
                      ? 'RADIUS İki Faktörlü Doğrulama (2FA / OTP)'
                      : 'İki Faktörlü Doğrulama (E-posta 2FA)'}
                  </div>
                  <p className="mt-0.5 opacity-90">{otpMessage}</p>
                </div>
              </div>

              {devOtpHint && (
                <div className="flex items-center justify-between rounded-xl border border-emerald-300 bg-emerald-50 px-3 py-2 text-xs text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-200">
                  <span>Geliştirme Modu OTP Kodu:</span>
                  <button
                    type="button"
                    onClick={() => setOtpCode(devOtpHint)}
                    className="rounded bg-emerald-200/70 px-2 py-0.5 font-mono font-bold tracking-widest text-emerald-900 hover:bg-emerald-200 dark:bg-emerald-500/20 dark:text-emerald-300 dark:hover:bg-emerald-500/30"
                  >
                    {devOtpHint} (Doldur)
                  </button>
                </div>
              )}

              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  {challengeType === 'radius' ? 'RADIUS Token / OTP Kodu' : '6 Haneli Doğrulama Kodu'}
                </label>
                <div className="relative">
                  <KeyRound className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400 dark:text-slate-500" />
                  <input
                    required
                    maxLength={challengeType === 'radius' ? 32 : 6}
                    value={otpCode}
                    onChange={(e) =>
                      setOtpCode(
                        challengeType === 'radius' ? e.target.value.trim() : e.target.value.replace(/\D/g, '')
                      )
                    }
                    placeholder={challengeType === 'radius' ? 'Token / OTP kodunu girin' : '000000'}
                    autoFocus
                    className="w-full rounded-xl border border-slate-300 bg-white py-2.5 pl-10 pr-3 text-center font-mono text-lg tracking-[0.3em] text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                  />
                </div>
              </div>

              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setChallengeToken(null);
                    setOtpCode('');
                    setError(null);
                  }}
                  className="rounded-xl border border-slate-300 bg-white px-4 py-2.5 text-xs font-semibold text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-transparent dark:text-slate-300 dark:hover:bg-slate-800"
                >
                  Geri
                </button>
                <button
                  type="submit"
                  disabled={loading || (challengeType === 'email' ? otpCode.length !== 6 : otpCode.length < 4)}
                  className="flex-1 rounded-xl bg-cyan-600 py-2.5 text-sm font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                >
                  {loading ? 'Kontrol Ediliyor...' : 'Kodu Doğrula'}
                </button>
              </div>
            </form>
          )}
        </div>

        {/* Quick Demo RBAC Accounts Box (hidden automatically in production) */}
        {demoMode && !challengeToken && (
          <div className="mt-4 rounded-2xl border border-slate-200 bg-white/80 p-4 shadow-sm dark:border-slate-800/80 dark:bg-slate-900/50">
            <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Hızlı Rol Test Hesapları (Demo)
            </div>
            <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
              {DEMO_ACCOUNTS.map((acc) => (
                <button
                  key={acc.user}
                  type="button"
                  onClick={() => {
                    setAuthSource('local');
                    setUsername(acc.user);
                    setPassword(acc.pass);
                    setError(null);
                  }}
                  className="flex flex-col rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-left transition hover:border-cyan-400 hover:bg-white dark:border-slate-800 dark:bg-slate-950/70 dark:hover:border-cyan-500/40 dark:hover:bg-slate-900"
                >
                  <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">{acc.label}</span>
                  <span className="text-[10px] text-slate-500 dark:text-slate-400">{acc.badge}</span>
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
