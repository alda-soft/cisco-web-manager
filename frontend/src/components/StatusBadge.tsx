import React from 'react';

interface StatusBadgeProps {
  status: string;
  label?: string;
}

const STYLES: Record<string, string> = {
  online:
    'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/30',
  connected:
    'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/30',
  success:
    'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/30',
  offline:
    'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-500/30',
  failed:
    'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-500/30',
  disabled:
    'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-500/30',
  blocked:
    'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-500/30',
  'err-disabled':
    'bg-amber-50 text-amber-800 border-amber-300 dark:bg-amber-500/20 dark:text-amber-300 dark:border-amber-500/40',
  notconnect:
    'bg-slate-100 text-slate-600 border-slate-200 dark:bg-slate-700/50 dark:text-slate-300 dark:border-slate-600/50',
  unknown:
    'bg-slate-100 text-slate-600 border-slate-200 dark:bg-slate-700/50 dark:text-slate-300 dark:border-slate-600/50',
};

const DOTS: Record<string, string> = {
  online: 'bg-emerald-500 dark:bg-emerald-400',
  connected: 'bg-emerald-500 dark:bg-emerald-400',
  success: 'bg-emerald-500 dark:bg-emerald-400',
  offline: 'bg-rose-500 dark:bg-rose-400',
  failed: 'bg-rose-500 dark:bg-rose-400',
  disabled: 'bg-rose-500 dark:bg-rose-400',
  blocked: 'bg-amber-500 dark:bg-amber-400',
  'err-disabled': 'bg-amber-500 dark:bg-amber-400 animate-pulse',
  notconnect: 'bg-slate-400',
  unknown: 'bg-slate-400',
};

export const StatusBadge: React.FC<StatusBadgeProps> = ({ status, label }) => {
  const key = status.toLowerCase();
  const cls = STYLES[key] || STYLES.unknown;
  const dot = DOTS[key] || DOTS.unknown;
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${cls}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${dot}`} />
      {label || status}
    </span>
  );
};
