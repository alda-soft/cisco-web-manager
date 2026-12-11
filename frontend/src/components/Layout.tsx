import React, { useEffect, useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bell,
  ClipboardCheck,
  Clock,
  FileCheck2,
  FileText,
  GitFork,
  Layers,
  LogOut,
  Network,
  Radar,
  Server,
  Settings,
  ShieldCheck,
  Users,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiRequest } from '../lib/api';
import { ThemeToggle } from './ThemeToggle';

export const Layout: React.FC = () => {
  const { user, logout, hasPermission, idleSecondsLeft } = useAuth();
  const navigate = useNavigate();
  const [pendingApprovals, setPendingApprovals] = useState(0);

  useEffect(() => {
    let active = true;
    const fetchPending = async () => {
      try {
        const res = await apiRequest<{ pending_count: number }>('/api/approvals/pending-count');
        if (active) setPendingApprovals(res.pending_count || 0);
      } catch {
        // ignore
      }
    };
    fetchPending();
    const handler = () => fetchPending();
    window.addEventListener('cwm:approvals-updated', handler);
    const timer = window.setInterval(fetchPending, 60000);
    return () => {
      active = false;
      window.removeEventListener('cwm:approvals-updated', handler);
      window.clearInterval(timer);
    };
  }, [user?.id]);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const mins = Math.floor(idleSecondsLeft / 60);
  const secs = idleSecondsLeft % 60;
  const formattedTimer = `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;

  const navItems = [
    { to: '/', label: 'Genel Bakış', icon: Activity, show: true, badge: 0 },
    { to: '/devices', label: 'Cihaz Envanteri', icon: Server, show: hasPermission('view_devices'), badge: 0 },
    { to: '/topology', label: 'Topoloji & Donanım', icon: GitFork, show: hasPermission('view_devices'), badge: 0 },
    { to: '/finder', label: 'MAC / IP Port Bulucu', icon: Radar, show: hasPermission('view_ports'), badge: 0 },
    { to: '/bulk', label: 'Toplu İşlemler', icon: Layers, show: hasPermission('run_bulk_operations'), badge: 0 },
    { to: '/compliance', label: 'Uyumluluk Denetimi', icon: ClipboardCheck, show: hasPermission('view_devices'), badge: 0 },
    { to: '/approvals', label: 'Onay Kuyruğu (4-Göz)', icon: FileCheck2, show: true, badge: pendingApprovals },
    { to: '/alerts', label: 'Sağlık & Uyarılar', icon: Bell, show: hasPermission('view_alerts'), badge: 0 },
    { to: '/logs', label: 'Denetim & Loglar', icon: FileText, show: hasPermission('view_logs'), badge: 0 },
    { to: '/users', label: 'Kullanıcılar & Vault', icon: Users, show: hasPermission('manage_users'), badge: 0 },
    { to: '/settings', label: 'Sistem Ayarları', icon: Settings, show: hasPermission('manage_settings'), badge: 0 },
  ];

  const roleBadgeColor: Record<string, string> = {
    super_admin:
      'bg-cyan-50 text-cyan-700 border-cyan-200 dark:bg-cyan-500/15 dark:text-cyan-300 dark:border-cyan-500/30',
    network_engineer:
      'bg-indigo-50 text-indigo-700 border-indigo-200 dark:bg-indigo-500/15 dark:text-indigo-300 dark:border-indigo-500/30',
    helpdesk:
      'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/30',
    read_only:
      'bg-slate-100 text-slate-700 border-slate-200 dark:bg-slate-700/60 dark:text-slate-300 dark:border-slate-600',
  };

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900 transition-colors duration-200 dark:bg-slate-950 dark:text-slate-100">
      {/* Sidebar */}
      <aside className="sticky top-0 flex h-screen w-64 shrink-0 flex-col border-r border-slate-200 bg-white/95 backdrop-blur dark:border-slate-800/80 dark:bg-slate-900/70">
        <div className="flex shrink-0 items-center gap-3 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-blue-600 shadow-lg shadow-cyan-500/20">
            <Network className="h-5 w-5 text-white" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-slate-900 dark:text-white">
              Cisco Web Manager
            </div>
            <div className="text-[11px] font-medium text-cyan-600 dark:text-cyan-400">
              NetOps Automation v1.0
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 overflow-y-auto p-3">
          {navItems
            .filter((item) => item.show)
            .map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.to === '/'}
                  className={({ isActive }) =>
                    `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-all ${
                      isActive
                        ? 'bg-cyan-50 text-cyan-700 ring-1 ring-cyan-200 dark:bg-cyan-500/15 dark:text-cyan-300 dark:ring-cyan-500/30'
                        : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/70 dark:hover:text-slate-100'
                    }`
                  }
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span className="flex-1 truncate">{item.label}</span>
                  {item.badge > 0 && (
                    <span className="rounded-full bg-amber-500 px-1.5 py-0.5 text-[10px] font-bold text-white">
                      {item.badge}
                    </span>
                  )}
                </NavLink>
              );
            })}
        </nav>

        {/* User Footer */}
        <div className="space-y-2 border-t border-slate-200 p-4 dark:border-slate-800">
          {user && (
            <div className="mb-1 rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
              <div className="flex items-center justify-between gap-2">
                <span className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                  {user.full_name || user.username}
                </span>
                {user.two_factor_enabled && (
                  <span title="2FA Aktif">
                    <ShieldCheck className="h-4 w-4 text-emerald-500 dark:text-emerald-400" />
                  </span>
                )}
              </div>
              <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">@{user.username}</div>
              <div className="mt-2">
                <span
                  className={`inline-block rounded-md border px-2 py-0.5 text-[11px] font-medium ${
                    roleBadgeColor[user.role] || roleBadgeColor.read_only
                  }`}
                >
                  {user.role_label}
                </span>
              </div>
            </div>
          )}

          <ThemeToggle />

          <div className="flex items-center justify-between rounded-lg bg-slate-100 px-3 py-1.5 text-xs text-slate-600 dark:bg-slate-800/50 dark:text-slate-400">
            <span className="flex items-center gap-1.5">
              <Clock className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" />
              Oturum Süresi
            </span>
            <span
              className={`font-mono font-semibold ${
                mins < 5 ? 'text-amber-600 dark:text-amber-400' : 'text-slate-800 dark:text-slate-200'
              }`}
            >
              {formattedTimer}
            </span>
          </div>

          <button
            onClick={handleLogout}
            className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700 dark:border-slate-700/80 dark:bg-slate-800/60 dark:text-slate-300 dark:hover:border-rose-500/40 dark:hover:bg-rose-500/10 dark:hover:text-rose-300"
          >
            <LogOut className="h-3.5 w-3.5" />
            Güvenli Çıkış
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 overflow-x-hidden">
        <div className="mx-auto max-w-[1440px] p-6 lg:p-8">
          <Outlet />
        </div>
      </main>
    </div>
  );
};
