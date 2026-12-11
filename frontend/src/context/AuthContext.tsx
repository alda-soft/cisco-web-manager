import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { apiRequest, clearToken, getIdleMinutes, getToken, setToken } from '../lib/api';
import type { UserProfile } from '../types';

interface AuthContextValue {
  user: UserProfile | null;
  loading: boolean;
  idleSecondsLeft: number;
  hasPermission: (perm: string) => boolean;
  completeLogin: (token: string, user: UserProfile, idleMinutes: number) => void;
  logout: (reason?: string) => Promise<void>;
  refreshUser: () => Promise<void>;
  logoutNotice: string | null;
  clearLogoutNotice: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [idleLimitSec, setIdleLimitSec] = useState(getIdleMinutes() * 60);
  const [idleSecondsLeft, setIdleSecondsLeft] = useState(getIdleMinutes() * 60);
  const [logoutNotice, setLogoutNotice] = useState<string | null>(null);

  const logout = useCallback(async (reason?: string) => {
    try {
      if (getToken()) {
        await apiRequest('/api/auth/logout', { method: 'POST' });
      }
    } catch {
      // ignore network error during logout
    } finally {
      clearToken();
      setUser(null);
      if (reason) setLogoutNotice(reason);
    }
  }, []);

  const refreshUser = useCallback(async () => {
    const token = getToken();
    if (!token) {
      setUser(null);
      setLoading(false);
      return;
    }
    try {
      const me = await apiRequest<UserProfile>('/api/auth/me');
      setUser(me);
    } catch {
      clearToken();
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshUser();
  }, [refreshUser]);

  useEffect(() => {
    const onUnauthorized = () => {
      setUser(null);
      setLogoutNotice('Oturumunuz zaman aşımına uğradı. Lütfen tekrar giriş yapın.');
    };
    window.addEventListener('cwm:unauthorized', onUnauthorized);
    return () => window.removeEventListener('cwm:unauthorized', onUnauthorized);
  }, []);

  // Client-side idle timer synchronized with server sliding idle window
  useEffect(() => {
    if (!user) return;
    const resetTimer = () => setIdleSecondsLeft(idleLimitSec);
    const events = ['mousemove', 'keydown', 'click', 'scroll'];
    events.forEach((ev) => window.addEventListener(ev, resetTimer, { passive: true }));

    const interval = window.setInterval(() => {
      setIdleSecondsLeft((prev) => {
        if (prev <= 1) {
          logout('Hareketsizlik nedeniyle oturumunuz otomatik olarak kapatıldı (Idle Timeout).');
          return 0;
        }
        return prev - 1;
      });
    }, 1000);

    return () => {
      events.forEach((ev) => window.removeEventListener(ev, resetTimer));
      window.clearInterval(interval);
    };
  }, [user, idleLimitSec, logout]);

  const completeLogin = useCallback((token: string, profile: UserProfile, idleMinutes: number) => {
    setToken(token, idleMinutes);
    setIdleLimitSec(idleMinutes * 60);
    setIdleSecondsLeft(idleMinutes * 60);
    setLogoutNotice(null);
    setUser(profile);
  }, []);

  const hasPermission = useCallback(
    (perm: string) => {
      if (!user) return false;
      return user.permissions.includes(perm);
    },
    [user]
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        idleSecondsLeft,
        hasPermission,
        completeLogin,
        logout,
        refreshUser,
        logoutNotice,
        clearLogoutNotice: () => setLogoutNotice(null),
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
