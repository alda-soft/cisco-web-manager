import React from 'react';
import { Shield, Zap } from 'lucide-react';
import type { PortItem } from '../types';

interface SwitchFrontPanelProps {
  hostname: string;
  model: string;
  ports: PortItem[];
  selectedPort: PortItem | null;
  onSelectPort: (port: PortItem) => void;
}

function getPortColorClasses(port: PortItem, isSelected: boolean): string {
  const ring = isSelected ? 'ring-2 ring-cyan-400 scale-105 z-10' : 'hover:ring-1 hover:ring-cyan-400/70';
  if (port.status === 'err-disabled') {
    return `bg-amber-500/20 border-amber-400/80 text-amber-200 ${ring}`;
  }
  if (port.status === 'connected') {
    return `bg-emerald-500/20 border-emerald-500/70 text-emerald-200 ${ring}`;
  }
  if (port.status === 'disabled' || port.admin_status === 'down') {
    return `bg-rose-950/60 border-rose-500/40 text-rose-300/70 ${ring}`;
  }
  return `bg-slate-800/90 border-slate-700 text-slate-400 ${ring}`;
}

function getLedClass(port: PortItem): string {
  if (port.status === 'err-disabled') return 'bg-amber-400 animate-pulse shadow-[0_0_6px_rgba(251,191,36,0.9)]';
  if (port.status === 'connected') return 'bg-emerald-400 shadow-[0_0_6px_rgba(52,211,153,0.9)]';
  if (port.status === 'disabled' || port.admin_status === 'down') return 'bg-rose-500/70';
  return 'bg-slate-600';
}

function formatPortVlanTag(port: PortItem): string {
  if (port.mode === 'trunk') return 'TRK';
  if (port.mode === 'routed' || port.vlan.toLowerCase() === 'routed') return 'RTD';
  return `V${port.vlan}`;
}

export const SwitchFrontPanel: React.FC<SwitchFrontPanelProps> = ({
  hostname,
  model,
  ports,
  selectedPort,
  onSelectPort,
}) => {
  const rj45Ports = ports.filter((p) => p.media_type === 'rj45');
  const sfpPorts = ports.filter((p) => p.media_type === 'sfp');
  const mgmtPorts = ports.filter((p) => p.media_type === 'mgmt');
  const isHighDensity = rj45Ports.length > 28;

  // Arrange RJ45 ports in Cisco top/bottom odd-even pairs (1,3,5... top; 2,4,6... bottom)
  const oddPorts = rj45Ports.filter((_, idx) => idx % 2 === 0);
  const evenPorts = rj45Ports.filter((_, idx) => idx % 2 === 1);

  const renderPortTile = (port: PortItem, indexLabel: string, isSfp = false) => {
    const isSelected = selectedPort?.name === port.name;
    const sizeCls = isSfp
      ? 'h-12 w-11 shrink-0'
      : isHighDensity
        ? 'h-10 w-8.5 shrink-0'
        : 'h-11 w-10 shrink-0';

    return (
      <button
        key={port.name}
        type="button"
        onClick={() => onSelectPort(port)}
        title={`${port.short_name} | ${port.status.toUpperCase()} | VLAN ${port.vlan} | ${port.description || 'Açıklama yok'}${port.is_protected ? ` [KORUMALI: ${port.protected_reason || 'Trunk/Kritik'}]` : ''}`}
        className={`group relative flex flex-col items-center justify-between rounded-md border p-0.5 transition-all ${sizeCls} ${getPortColorClasses(port, isSelected)}`}
      >
        <div className="flex w-full items-center justify-between px-0.5">
          <span className={`h-1.5 w-1.5 rounded-full ${getLedClass(port)}`} />
          <div className="flex items-center gap-0.5">
            {port.poe_status === 'on' && <Zap className="h-2.5 w-2.5 fill-amber-400 text-amber-400" />}
            {port.is_protected && <Shield className="h-2.5 w-2.5 text-cyan-300" />}
          </div>
        </div>

        <div
          className={`flex items-center justify-center rounded-sm border font-mono font-bold ${
            isSfp
              ? 'h-4.5 w-8 border-slate-600/80 bg-slate-950/80 text-[9px]'
              : isHighDensity
                ? 'h-4 w-6.5 border-slate-600/70 bg-slate-950/70 text-[9px]'
                : 'h-4 w-7 border-slate-600/70 bg-slate-950/70 text-[10px]'
          }`}
        >
          {indexLabel}
        </div>

        <span className="max-w-full truncate text-[7.5px] font-semibold leading-none tracking-tight opacity-85">
          {formatPortVlanTag(port)}
        </span>
      </button>
    );
  };

  return (
    <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-gradient-to-b dark:from-slate-900 dark:to-slate-950 dark:shadow-xl">
      {/* Chassis Header */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-800/80">
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1.5 rounded-md border border-cyan-200 bg-cyan-50 px-2.5 py-1 text-xs font-bold tracking-wider text-cyan-700 dark:border-cyan-500/30 dark:bg-cyan-500/10 dark:text-cyan-300">
            CISCO
          </div>
          <div>
            <div className="text-sm font-bold text-slate-900 dark:text-white">{hostname}</div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              {model} — İnteraktif Ön Panel (Düzenlemek için porta tıklayın)
            </div>
          </div>
        </div>

        {/* Legend */}
        <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-600 dark:text-slate-300">
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-emerald-500 dark:bg-emerald-400" /> Up (Connected)
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-slate-400 dark:bg-slate-500" /> Down (Boş)
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-rose-500" /> Shutdown
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-amber-500 dark:bg-amber-400" /> Err-Disable
          </span>
          <span className="flex items-center gap-1">
            <Zap className="h-3 w-3 fill-amber-500 text-amber-500 dark:fill-amber-400 dark:text-amber-400" /> PoE Aktif
          </span>
          <span className="flex items-center gap-1">
            <Shield className="h-3 w-3 text-cyan-600 dark:text-cyan-300" /> Korumalı Port
          </span>
        </div>
      </div>

      {/* Physical Switch Metal Faceplate — w-max min-w-full guarantees zero border overflow */}
      <div className="overflow-x-auto pb-2">
        <div className="flex w-max min-w-full items-center justify-between gap-5 rounded-xl border-2 border-slate-700/90 bg-slate-900 px-4 py-3.5 shadow-inner">
          {/* Status LEDs Left */}
          <div className="hidden shrink-0 flex-col gap-1.5 border-r border-slate-800 pr-3.5 text-[9px] font-mono text-slate-400 sm:flex">
            <div className="flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-emerald-400 shadow-[0_0_5px_#34d399]" /> SYST
            </div>
            <div className="flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-emerald-400" /> STAT
            </div>
            <div className="flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-cyan-400" /> POE
            </div>
            <div className="flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-emerald-400" /> DUPLX
            </div>
          </div>

          {/* RJ45 Access Ports (2 rows: odd top, even bottom, with visual 12-port block separators) */}
          <div className="flex shrink-0 flex-col gap-1.5">
            <div className="flex items-center gap-1">
              {oddPorts.map((port, idx) => {
                const num = port.short_name.split('/').pop() || port.short_name;
                return (
                  <React.Fragment key={port.name}>
                    {idx > 0 && idx % 6 === 0 && <div className="mx-0.5 h-8 w-px bg-slate-700/70" />}
                    {renderPortTile(port, num)}
                  </React.Fragment>
                );
              })}
            </div>
            <div className="flex items-center gap-1">
              {evenPorts.map((port, idx) => {
                const num = port.short_name.split('/').pop() || port.short_name;
                return (
                  <React.Fragment key={port.name}>
                    {idx > 0 && idx % 6 === 0 && <div className="mx-0.5 h-8 w-px bg-slate-700/70" />}
                    {renderPortTile(port, num)}
                  </React.Fragment>
                );
              })}
            </div>
          </div>

          {/* SFP / SFP+ Uplink Bay */}
          {sfpPorts.length > 0 && (
            <div className="shrink-0 border-l border-slate-700/80 pl-4">
              <div className="mb-1.5 text-center text-[9px] font-semibold tracking-wider text-slate-400">
                SFP / SFP+ UPLINK
              </div>
              <div className="grid grid-cols-2 gap-1.5">
                {sfpPorts.map((port) => {
                  const num = port.short_name.split('/').pop() || port.short_name;
                  return renderPortTile(port, `S${num}`, true);
                })}
              </div>
            </div>
          )}

          {/* Out-of-band MGMT Port (e.g., Fa0) */}
          {mgmtPorts.length > 0 && (
            <div className="shrink-0 border-l border-slate-700/80 pl-3.5">
              <div className="mb-1.5 text-center text-[9px] font-semibold tracking-wider text-slate-400">
                MGMT
              </div>
              <div className="flex flex-col gap-1">
                {mgmtPorts.map((port) => renderPortTile(port, port.short_name, true))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
