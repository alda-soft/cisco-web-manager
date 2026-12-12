import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ChevronDown,
  ChevronRight,
  Cpu,
  Download,
  ExternalLink,
  HardDrive,
  Layers,
  Maximize2,
  Minimize2,
  Network,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  Shield,
  Wifi,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { apiRequest, downloadFile } from '../lib/api';
import { useAuth } from '../context/AuthContext';

interface TopoNode {
  id: string;
  device_id: number | null;
  label: string;
  ip: string;
  model: string;
  location: string;
  status: string;
  tier: string; // router | firewall | core | access | ap | external
  managed: boolean;
  neighbor_count: number;
}

interface TopoEdge {
  id: string;
  source: string;
  target: string;
  source_label: string;
  target_label: string;
  source_port: string;
  target_port: string;
  protocol: string;
  link_type: string;
}

interface NeighborRow {
  source_device_id: number;
  source_hostname: string;
  local_interface: string;
  local_short: string;
  remote_device: string;
  remote_device_id: number | null;
  remote_interface: string;
  remote_short: string;
  remote_ip: string;
  platform: string;
  protocol: string;
}

interface TopologyMapResp {
  nodes: TopoNode[];
  edges: TopoEdge[];
  neighbors: NeighborRow[];
  locations: string[];
  summary: {
    managed_devices: number;
    external_nodes: number;
    total_links: number;
    cdp_links: number;
    lldp_links: number;
  };
  errors: string[];
}

interface HardwareComp {
  name: string;
  description: string;
  pid: string;
  vid: string;
  serial_number: string;
  component_type: string;
}

interface StackMember {
  switch_num: number;
  role: string;
  mac_address: string;
  priority: number;
  state: string;
  model: string;
  serial_number: string;
}

interface HardwareDevice {
  device_id: number;
  hostname: string;
  ip_address: string;
  model: string;
  ios_version: string;
  location: string;
  status: string;
  chassis_serial: string;
  stack_count: number;
  psu_summary: string;
  fan_summary: string;
  sfp_count: number;
  components: HardwareComp[];
  stack_members: StackMember[];
  error: string | null;
}

interface HardwareResp {
  devices: HardwareDevice[];
  locations: string[];
  summary: {
    total_devices: number;
    total_stack_members: number;
    total_sfps: number;
    total_components: number;
  };
}

export const TopologyPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const [activeTab, setActiveTab] = useState<'map' | 'hardware'>('map');
  const [locationFilter, setLocationFilter] = useState('');
  const [searchQuery, setSearchQuery] = useState('');

  const [topoData, setTopoData] = useState<TopologyMapResp | null>(null);
  const [hwData, setHwData] = useState<HardwareResp | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [expandedDevices, setExpandedDevices] = useState<Record<number, boolean>>({});
  const [error, setError] = useState('');

  // Zoom & Pan state for topology map
  const mapContainerRef = useRef<HTMLDivElement | null>(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [isPanning, setIsPanning] = useState(false);
  const [panStart, setPanStart] = useState({ x: 0, y: 0 });
  const [isExpandedMap, setIsExpandedMap] = useState(false);

  const clampZoom = (z: number) => Math.min(3, Math.max(0.45, Math.round(z * 100) / 100));
  const handleZoomIn = () => setZoom((z) => clampZoom(z + 0.2));
  const handleZoomOut = () => setZoom((z) => clampZoom(z - 0.2));
  const handleResetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  // Native non-passive wheel listener so scrolling over the map zooms WITHOUT scrolling the page
  useEffect(() => {
    const el = mapContainerRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      e.stopPropagation();
      const delta = e.deltaY < 0 ? 0.12 : -0.12;
      setZoom((z) => clampZoom(z + delta));
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, [activeTab, loading, topoData]);

  const handlePanStart = (e: React.MouseEvent<SVGSVGElement>) => {
    if (e.button !== 0) return;
    setIsPanning(true);
    setPanStart({ x: e.clientX - pan.x, y: e.clientY - pan.y });
  };
  const handlePanMove = (e: React.MouseEvent<SVGSVGElement>) => {
    if (!isPanning) return;
    setPan({ x: e.clientX - panStart.x, y: e.clientY - panStart.y });
  };
  const handlePanEnd = () => setIsPanning(false);

  const loadData = async (forceRefresh = false) => {
    try {
      if (forceRefresh) setRefreshing(true);
      else setLoading(true);
      setError('');
      const q = new URLSearchParams();
      if (locationFilter) q.set('location', locationFilter);
      if (forceRefresh) q.set('refresh', 'true');
      const qs = q.toString() ? `?${q.toString()}` : '';

      const [mapRes, hwRes] = await Promise.all([
        apiRequest<TopologyMapResp>(`/api/topology/map${qs}`),
        apiRequest<HardwareResp>(`/api/topology/hardware${qs}`),
      ]);
      setTopoData(mapRes);
      setHwData(hwRes);
      if (mapRes.nodes.length > 0 && !selectedNodeId) {
        setSelectedNodeId(mapRes.nodes[0].id);
      }
    } catch (err: any) {
      setError(err?.message || 'Topoloji verileri yüklenemedi.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadData(false);
  }, [locationFilter]);

  // Compute deterministic layered SVG layout
  const layout = useMemo(() => {
    if (!topoData) return { positions: {} as Record<string, { x: number; y: number }>, width: 920, height: 520 };
    const tiers: Record<number, TopoNode[]> = { 0: [], 1: [], 2: [], 3: [] };
    for (const n of topoData.nodes) {
      if (n.tier === 'router' || n.tier === 'firewall') tiers[0].push(n);
      else if (n.tier === 'core') tiers[1].push(n);
      else if (n.tier === 'access') tiers[2].push(n);
      else tiers[3].push(n);
    }
    const activeTiers = [0, 1, 2, 3].filter((t) => tiers[t].length > 0);
    const maxCols = Math.max(1, ...activeTiers.map((t) => tiers[t].length));
    const width = Math.max(880, maxCols * 210);
    const rowHeight = 135;
    const height = Math.max(420, activeTiers.length * rowHeight + 60);

    const positions: Record<string, { x: number; y: number }> = {};
    activeTiers.forEach((tierIdx, rowIdx) => {
      const list = tiers[tierIdx];
      const y = 70 + rowIdx * rowHeight;
      const step = width / (list.length + 1);
      list.forEach((node, idx) => {
        positions[node.id] = { x: Math.round(step * (idx + 1)), y };
      });
    });
    return { positions, width, height };
  }, [topoData]);

  const selectedNode = useMemo(
    () => topoData?.nodes.find((n) => n.id === selectedNodeId) || null,
    [topoData, selectedNodeId]
  );

  const selectedEdges = useMemo(() => {
    if (!topoData || !selectedNodeId) return [];
    return topoData.edges.filter((e) => e.source === selectedNodeId || e.target === selectedNodeId);
  }, [topoData, selectedNodeId]);

  const filteredNeighbors = useMemo(() => {
    if (!topoData) return [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return topoData.neighbors;
    return topoData.neighbors.filter(
      (n) =>
        n.source_hostname.toLowerCase().includes(q) ||
        n.remote_device.toLowerCase().includes(q) ||
        n.remote_ip.toLowerCase().includes(q) ||
        n.local_short.toLowerCase().includes(q) ||
        n.platform.toLowerCase().includes(q)
    );
  }, [topoData, searchQuery]);

  const filteredHw = useMemo(() => {
    if (!hwData) return [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return hwData.devices;
    return hwData.devices.filter(
      (d) =>
        d.hostname.toLowerCase().includes(q) ||
        d.ip_address.toLowerCase().includes(q) ||
        d.model.toLowerCase().includes(q) ||
        d.chassis_serial.toLowerCase().includes(q) ||
        d.components.some(
          (c) =>
            c.serial_number.toLowerCase().includes(q) ||
            c.pid.toLowerCase().includes(q) ||
            c.name.toLowerCase().includes(q)
        )
    );
  }, [hwData, searchQuery]);

  const tierStyle = (tier: string, status: string) => {
    if (status === 'offline') return { fill: '#fef2f2', stroke: '#ef4444', text: '#991b1b', badge: 'Çevrimdışı' };
    if (tier === 'core') return { fill: '#eef2ff', stroke: '#4f46e5', text: '#312e81', badge: 'Omurga / Core' };
    if (tier === 'firewall') return { fill: '#fff7ed', stroke: '#ea580c', text: '#9a3412', badge: 'Firewall' };
    if (tier === 'router') return { fill: '#fdf4ff', stroke: '#a21caf', text: '#701a75', badge: 'WAN Router' };
    if (tier === 'ap') return { fill: '#f0fdf4', stroke: '#16a34a', text: '#166534', badge: 'Access Point' };
    if (tier === 'access') return { fill: '#ecfeff', stroke: '#0891b2', text: '#164e63', badge: 'Kenar Switch' };
    return { fill: '#f8fafc', stroke: '#64748b', text: '#334155', badge: 'Harici' };
  };

  const locations = topoData?.locations || hwData?.locations || [];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Ağ Topolojisi & Donanım Envanteri
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            CDP/LLDP tabanlı otomatik ağ haritası, seri numarası, stack üyeleri ve SFP optik modül envanteri
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={locationFilter}
            onChange={(e) => setLocationFilter(e.target.value)}
            className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-sm text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
          >
            <option value="">Tüm Lokasyonlar</option>
            {locations.map((loc) => (
              <option key={loc} value={loc}>
                {loc}
              </option>
            ))}
          </select>

          {activeTab === 'hardware' && (
            <button
              onClick={() =>
                downloadFile(
                  `/api/topology/hardware/export.csv${locationFilter ? `?location=${encodeURIComponent(locationFilter)}` : ''}`,
                  'cisco_donanim_envanteri.csv'
                )
              }
              className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <Download className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
              Excel / CSV İndir
            </button>
          )}

          {hasPermission('manage_devices') && (
          <button
            onClick={() => loadData(true)}
            disabled={refreshing}
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-3.5 py-2 text-sm font-medium text-white shadow-sm transition hover:bg-cyan-700 disabled:opacity-60"
          >
            <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
            {refreshing ? 'Taranıyor...' : 'Canlı Yenile'}
          </button>
          )}
        </div>
      </div>

      {/* Horizontal Tabs */}
      <div className="flex flex-wrap gap-2 rounded-xl border border-slate-200 bg-white p-1.5 dark:border-slate-800 dark:bg-slate-900/70">
        <button
          onClick={() => setActiveTab('map')}
          className={`flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition ${
            activeTab === 'map'
              ? 'bg-cyan-50 text-cyan-700 ring-1 ring-cyan-200 dark:bg-cyan-500/15 dark:text-cyan-300 dark:ring-cyan-500/30'
              : 'text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800'
          }`}
        >
          <Network className="h-4 w-4" />
          Canlı Ağ Topolojisi (CDP / LLDP)
          {topoData && (
            <span className="rounded-full bg-cyan-100 px-2 py-0.5 text-xs font-semibold text-cyan-800 dark:bg-cyan-500/20 dark:text-cyan-200">
              {topoData.summary.total_links} Bağlantı
            </span>
          )}
        </button>
        <button
          onClick={() => setActiveTab('hardware')}
          className={`flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition ${
            activeTab === 'hardware'
              ? 'bg-cyan-50 text-cyan-700 ring-1 ring-cyan-200 dark:bg-cyan-500/15 dark:text-cyan-300 dark:ring-cyan-500/30'
              : 'text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800'
          }`}
        >
          <HardDrive className="h-4 w-4" />
          Donanım, Seri No & Stack Envanteri
          {hwData && (
            <span className="rounded-full bg-slate-100 px-2 py-0.5 text-xs font-semibold text-slate-700 dark:bg-slate-800 dark:text-slate-300">
              {hwData.summary.total_components} Bileşen
            </span>
          )}
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-300">
          {error}
        </div>
      )}

      {loading ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-24 animate-pulse rounded-xl bg-slate-200/70 dark:bg-slate-800/60" />
          ))}
        </div>
      ) : activeTab === 'map' && topoData ? (
        <>
          {/* KPIs */}
          <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Yönetilen Switch</div>
              <div className="mt-1 text-2xl font-bold text-slate-900 dark:text-white">{topoData.summary.managed_devices}</div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Keşfedilen Harici Düğüm</div>
              <div className="mt-1 text-2xl font-bold text-indigo-600 dark:text-indigo-400">{topoData.summary.external_nodes}</div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Toplam Fiziksel Bağlantı</div>
              <div className="mt-1 text-2xl font-bold text-cyan-600 dark:text-cyan-400">{topoData.summary.total_links}</div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Protokol Dağılımı</div>
              <div className="mt-1 text-lg font-bold text-slate-900 dark:text-white">
                {topoData.summary.cdp_links} CDP <span className="text-slate-400">/</span> {topoData.summary.lldp_links} LLDP
              </div>
            </div>
          </div>

          {/* Interactive Map + Detail Panel */}
          <div className={`grid grid-cols-1 gap-6 ${isExpandedMap ? '' : 'lg:grid-cols-3'}`}>
            <div className={`rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70 ${isExpandedMap ? 'w-full' : 'lg:col-span-2'}`}>
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <span className="text-sm font-semibold text-slate-800 dark:text-slate-200">
                  İnteraktif Katmanlı Topoloji Haritası
                  <span className="ml-2 text-xs font-normal text-slate-400">
                    (Tekerlekle yakınlaştır • Sürükleyerek kaydır)
                  </span>
                </span>
                <div className="flex flex-wrap items-center gap-3">
                  <div className="hidden flex-wrap items-center gap-2.5 text-[11px] text-slate-500 dark:text-slate-400 sm:flex">
                    <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 rounded-full bg-indigo-600" /> Omurga</span>
                    <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 rounded-full bg-cyan-600" /> Kenar</span>
                    <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 rounded-full bg-orange-500" /> FW</span>
                    <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 rounded-full bg-emerald-600" /> AP</span>
                  </div>

                  {/* Zoom Slider & View Controls */}
                  <div className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 dark:border-slate-700 dark:bg-slate-950">
                    <button
                      type="button"
                      onClick={handleZoomOut}
                      title="Uzaklaştır"
                      className="rounded p-1 text-slate-500 transition hover:bg-white hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white"
                    >
                      <ZoomOut className="h-3.5 w-3.5" />
                    </button>
                    <input
                      type="range"
                      min={45}
                      max={300}
                      step={5}
                      value={Math.round(zoom * 100)}
                      onChange={(e) => setZoom(clampZoom(Number(e.target.value) / 100))}
                      aria-label="Harita yakınlaştırma"
                      className="h-1.5 w-24 cursor-pointer appearance-none rounded-lg bg-slate-200 accent-cyan-600 dark:bg-slate-700 dark:accent-cyan-400"
                    />
                    <button
                      type="button"
                      onClick={handleZoomIn}
                      title="Yakınlaştır"
                      className="rounded p-1 text-slate-500 transition hover:bg-white hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white"
                    >
                      <ZoomIn className="h-3.5 w-3.5" />
                    </button>
                    <span className="min-w-[40px] text-right font-mono text-[11px] font-semibold text-slate-700 dark:text-slate-200">
                      %{Math.round(zoom * 100)}
                    </span>
                    <div className="mx-0.5 h-4 w-px bg-slate-200 dark:bg-slate-700" />
                    <button
                      type="button"
                      onClick={handleResetView}
                      title="Görünümü Sıfırla (%100)"
                      className="rounded p-1 text-slate-600 transition hover:bg-white hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => setIsExpandedMap((v) => !v)}
                      title={isExpandedMap ? 'Normal Görünüm' : 'Geniş Harita'}
                      className="rounded p-1 text-slate-600 transition hover:bg-white hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
                    >
                      {isExpandedMap ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
                    </button>
                  </div>
                </div>
              </div>

              <div ref={mapContainerRef} className="overflow-hidden rounded-xl overscroll-contain">
              <svg
                viewBox={`0 0 ${layout.width} ${layout.height}`}
                onMouseDown={handlePanStart}
                onMouseMove={handlePanMove}
                onMouseUp={handlePanEnd}
                onMouseLeave={handlePanEnd}
                className={`${isExpandedMap ? 'h-[640px]' : 'h-[480px]'} w-full select-none bg-slate-50/80 dark:bg-slate-950/60 ${isPanning ? 'cursor-grabbing' : 'cursor-grab'}`}
              >
                <g
                  transform={`translate(${layout.width / 2 + pan.x}, ${layout.height / 2 + pan.y}) scale(${zoom}) translate(${-layout.width / 2}, ${-layout.height / 2})`}
                >
                  {/* Edges */}
                  {topoData.edges.map((edge) => {
                    const p1 = layout.positions[edge.source];
                    const p2 = layout.positions[edge.target];
                    if (!p1 || !p2) return null;
                    const isHighlighted = selectedNodeId === edge.source || selectedNodeId === edge.target;
                    const midX = (p1.x + p2.x) / 2;
                    const midY = (p1.y + p2.y) / 2;
                    return (
                      <g key={edge.id}>
                        <line
                          x1={p1.x}
                          y1={p1.y}
                          x2={p2.x}
                          y2={p2.y}
                          stroke={isHighlighted ? '#06b6d4' : edge.link_type === 'uplink' ? '#6366f1' : '#94a3b8'}
                          strokeWidth={isHighlighted ? 3 : edge.link_type === 'uplink' ? 2.2 : 1.5}
                          strokeDasharray={edge.protocol === 'LLDP' ? '6 4' : undefined}
                          opacity={selectedNodeId && !isHighlighted ? 0.3 : 0.9}
                        />
                        {isHighlighted && (
                          <g transform={`translate(${midX}, ${midY})`}>
                            <rect x={-58} y={-11} width={116} height={22} rx={6} fill="#0f172a" opacity={0.92} />
                            <text x={0} y={4} textAnchor="middle" fill="#e2e8f0" fontSize={10} fontWeight={600}>
                              {edge.source_port} ↔ {edge.target_port}
                            </text>
                          </g>
                        )}
                      </g>
                    );
                  })}

                  {/* Nodes */}
                  {topoData.nodes.map((node) => {
                    const pos = layout.positions[node.id];
                    if (!pos) return null;
                    const st = tierStyle(node.tier, node.status);
                    const isSelected = selectedNodeId === node.id;
                    return (
                      <g
                        key={node.id}
                        transform={`translate(${pos.x}, ${pos.y})`}
                        onMouseDown={(e) => e.stopPropagation()}
                        onClick={() => setSelectedNodeId(node.id)}
                        className="cursor-pointer"
                      >
                        <rect
                          x={-84}
                          y={-30}
                          width={168}
                          height={60}
                          rx={12}
                          fill={st.fill}
                          stroke={isSelected ? '#06b6d4' : st.stroke}
                          strokeWidth={isSelected ? 3 : 1.8}
                        />
                        <text x={0} y={-7} textAnchor="middle" fill={st.text} fontSize={12} fontWeight={700}>
                          {node.label.length > 19 ? `${node.label.slice(0, 18)}…` : node.label}
                        </text>
                        <text x={0} y={10} textAnchor="middle" fill="#475569" fontSize={10.5}>
                          {node.ip}
                        </text>
                        <text x={0} y={23} textAnchor="middle" fill={st.stroke} fontSize={9.5} fontWeight={600}>
                          {st.badge}
                        </text>
                      </g>
                    );
                  })}
                </g>
              </svg>
              </div>
            </div>

            {/* Selected Node Detail Panel */}
            <div className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
              {selectedNode ? (
                <div className="space-y-4">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="inline-flex items-center gap-1 rounded-md bg-cyan-50 px-2 py-0.5 text-[11px] font-semibold text-cyan-700 dark:bg-cyan-500/15 dark:text-cyan-300">
                        {selectedNode.managed ? 'Yönetilen Cisco Cihazı' : 'Keşfedilen Harici Düğüm'}
                      </span>
                      <h3 className="mt-1.5 text-lg font-bold text-slate-900 dark:text-white">{selectedNode.label}</h3>
                      <p className="font-mono text-xs text-slate-500 dark:text-slate-400">{selectedNode.ip}</p>
                    </div>
                    {selectedNode.tier === 'ap' ? (
                      <Wifi className="h-6 w-6 text-emerald-500" />
                    ) : selectedNode.tier === 'firewall' ? (
                      <Shield className="h-6 w-6 text-orange-500" />
                    ) : (
                      <Server className="h-6 w-6 text-cyan-600" />
                    )}
                  </div>

                  <div className="grid grid-cols-2 gap-2 rounded-xl bg-slate-50 p-3 text-xs dark:bg-slate-950/60">
                    <div>
                      <div className="text-slate-400">Model / Platform</div>
                      <div className="mt-0.5 font-semibold text-slate-800 dark:text-slate-200">{selectedNode.model}</div>
                    </div>
                    <div>
                      <div className="text-slate-400">Lokasyon</div>
                      <div className="mt-0.5 font-semibold text-slate-800 dark:text-slate-200">{selectedNode.location}</div>
                    </div>
                  </div>

                  {selectedNode.device_id && (
                    <Link
                      to={`/devices/${selectedNode.device_id}`}
                      className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-600 px-3 py-2 text-xs font-semibold text-white transition hover:bg-cyan-700"
                    >
                      Cihaz Detayına Git
                      <ExternalLink className="h-3.5 w-3.5" />
                    </Link>
                  )}

                  <div>
                    <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                      Bağlantılar ({selectedEdges.length})
                    </div>
                    <div className="max-h-60 space-y-2 overflow-y-auto pr-1">
                      {selectedEdges.length === 0 ? (
                        <div className="text-xs text-slate-400">Aktif CDP/LLDP komşusu yok.</div>
                      ) : (
                        selectedEdges.map((e) => {
                          const isSrc = e.source === selectedNode.id;
                          return (
                            <div
                              key={e.id}
                              className="rounded-lg border border-slate-200 bg-slate-50/70 p-2.5 text-xs dark:border-slate-800 dark:bg-slate-950/40"
                            >
                              <div className="flex items-center justify-between font-semibold text-slate-800 dark:text-slate-200">
                                <span>{isSrc ? e.target_label : e.source_label}</span>
                                <span className="rounded bg-indigo-100 px-1.5 py-0.5 text-[10px] text-indigo-700 dark:bg-indigo-500/20 dark:text-indigo-300">
                                  {e.protocol}
                                </span>
                              </div>
                              <div className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                {isSrc ? e.source_port : e.target_port} → {isSrc ? e.target_port : e.source_port}
                              </div>
                            </div>
                          );
                        })
                      )}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="text-sm text-slate-500">Detay görmek için haritadan bir düğüm seçin.</div>
              )}
            </div>
          </div>

          {/* Neighbor Table */}
          <div className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                CDP / LLDP Komşuluk Tablosu ({filteredNeighbors.length})
              </h2>
              <div className="relative w-64">
                <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
                <input
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Cihaz, IP veya port ara..."
                  className="w-full rounded-lg border border-slate-200 bg-slate-50 py-2 pl-9 pr-3 text-xs text-slate-800 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
                />
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                    <th className="pb-2.5 font-semibold">Kaynak Switch</th>
                    <th className="pb-2.5 font-semibold">Yerel Port</th>
                    <th className="pb-2.5 font-semibold">Komşu Cihaz</th>
                    <th className="pb-2.5 font-semibold">Karşı Port</th>
                    <th className="pb-2.5 font-semibold">Komşu IP</th>
                    <th className="pb-2.5 font-semibold">Platform</th>
                    <th className="pb-2.5 font-semibold">Protokol</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {filteredNeighbors.map((n, idx) => (
                    <tr key={idx} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="py-2.5 font-semibold text-slate-900 dark:text-white">
                        <Link to={`/devices/${n.source_device_id}`} className="text-cyan-600 hover:underline dark:text-cyan-400">
                          {n.source_hostname}
                        </Link>
                      </td>
                      <td className="py-2.5 font-mono text-slate-700 dark:text-slate-300">{n.local_short}</td>
                      <td className="py-2.5 font-semibold text-slate-800 dark:text-slate-200">
                        {n.remote_device_id ? (
                          <Link to={`/devices/${n.remote_device_id}`} className="text-cyan-600 hover:underline dark:text-cyan-400">
                            {n.remote_device}
                          </Link>
                        ) : (
                          n.remote_device
                        )}
                      </td>
                      <td className="py-2.5 font-mono text-slate-700 dark:text-slate-300">{n.remote_short || '-'}</td>
                      <td className="py-2.5 font-mono text-slate-600 dark:text-slate-400">{n.remote_ip}</td>
                      <td className="py-2.5 text-slate-600 dark:text-slate-400">{n.platform || '-'}</td>
                      <td className="py-2.5">
                        <span className="rounded bg-slate-100 px-2 py-0.5 font-semibold text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                          {n.protocol}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      ) : activeTab === 'hardware' && hwData ? (
        <>
          {/* Hardware KPIs */}
          <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Toplam Switch</div>
              <div className="mt-1 text-2xl font-bold text-slate-900 dark:text-white">{hwData.summary.total_devices}</div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Toplam Stack Üyesi</div>
              <div className="mt-1 text-2xl font-bold text-indigo-600 dark:text-indigo-400">{hwData.summary.total_stack_members}</div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Takılı SFP / Optik Modül</div>
              <div className="mt-1 text-2xl font-bold text-cyan-600 dark:text-cyan-400">{hwData.summary.total_sfps}</div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Kayıtlı Donanım Bileşeni</div>
              <div className="mt-1 text-2xl font-bold text-emerald-600 dark:text-emerald-400">{hwData.summary.total_components}</div>
            </div>
          </div>

          <div className="relative max-w-sm">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Hostname, seri no, PID veya SFP ara..."
              className="w-full rounded-lg border border-slate-200 bg-white py-2 pl-9 pr-3 text-sm text-slate-800 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
            />
          </div>

          <div className="space-y-3">
            {filteredHw.map((dev) => {
              const isOpen = !!expandedDevices[dev.device_id];
              return (
                <div
                  key={dev.device_id}
                  className="overflow-hidden rounded-2xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/70"
                >
                  <button
                    onClick={() => setExpandedDevices((prev) => ({ ...prev, [dev.device_id]: !prev[dev.device_id] }))}
                    className="flex w-full flex-wrap items-center justify-between gap-4 p-4 text-left transition hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  >
                    <div className="flex items-center gap-3">
                      {isOpen ? <ChevronDown className="h-4 w-4 text-slate-400" /> : <ChevronRight className="h-4 w-4 text-slate-400" />}
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-bold text-slate-900 dark:text-white">{dev.hostname}</span>
                          <span className="font-mono text-xs text-slate-500">{dev.ip_address}</span>
                          {dev.stack_count > 1 && (
                            <span className="inline-flex items-center gap-1 rounded-full bg-indigo-100 px-2 py-0.5 text-[11px] font-semibold text-indigo-700 dark:bg-indigo-500/20 dark:text-indigo-300">
                              <Layers className="h-3 w-3" /> {dev.stack_count}x Stack
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                          {dev.model} • IOS {dev.ios_version} • {dev.location}
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-4 text-xs">
                      <div>
                        <div className="text-[10px] uppercase text-slate-400">Şasi Seri No</div>
                        <div className="font-mono font-semibold text-slate-800 dark:text-slate-200">{dev.chassis_serial}</div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase text-slate-400">PSU</div>
                        <div className="font-medium text-emerald-600 dark:text-emerald-400">{dev.psu_summary}</div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase text-slate-400">SFP Modül</div>
                        <div className="font-semibold text-cyan-600 dark:text-cyan-400">{dev.sfp_count} Adet</div>
                      </div>
                    </div>
                  </button>

                  {isOpen && (
                    <div className="border-t border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-950/40">
                      {dev.error ? (
                        <div className="text-xs text-rose-600 dark:text-rose-400">{dev.error}</div>
                      ) : (
                        <div className="space-y-4">
                          {dev.stack_members.length > 0 && (
                            <div>
                              <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-slate-300">
                                <Cpu className="h-3.5 w-3.5 text-indigo-500" />
                                Stack Üyeleri ({dev.stack_members.length})
                              </div>
                              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                                {dev.stack_members.map((sm) => (
                                  <div
                                    key={sm.switch_num}
                                    className="flex items-center justify-between rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs dark:border-slate-800 dark:bg-slate-900"
                                  >
                                    <div>
                                      <span className="font-bold text-slate-900 dark:text-white">Switch #{sm.switch_num}</span>{' '}
                                      <span className="rounded bg-indigo-50 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-700 dark:bg-indigo-500/20 dark:text-indigo-300">
                                        {sm.role}
                                      </span>
                                      <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                                        SN: {sm.serial_number} • MAC: {sm.mac_address}
                                      </div>
                                    </div>
                                    <span className="font-semibold text-emerald-600 dark:text-emerald-400">{sm.state}</span>
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}

                          <div>
                            <div className="mb-2 text-xs font-semibold text-slate-700 dark:text-slate-300">
                              Donanım Bileşenleri (show inventory)
                            </div>
                            <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
                              <table className="w-full text-left text-xs">
                                <thead>
                                  <tr className="border-b border-slate-200 bg-slate-50 text-slate-500 dark:border-slate-800 dark:bg-slate-950/50 dark:text-slate-400">
                                    <th className="px-3 py-2 font-semibold">Tip</th>
                                    <th className="px-3 py-2 font-semibold">Bileşen</th>
                                    <th className="px-3 py-2 font-semibold">PID</th>
                                    <th className="px-3 py-2 font-semibold">VID</th>
                                    <th className="px-3 py-2 font-semibold">Seri Numarası</th>
                                    <th className="px-3 py-2 font-semibold">Açıklama</th>
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60">
                                  {dev.components.map((c, idx) => (
                                    <tr key={idx}>
                                      <td className="px-3 py-2">
                                        <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                                          {c.component_type}
                                        </span>
                                      </td>
                                      <td className="px-3 py-2 font-medium text-slate-900 dark:text-white">{c.name}</td>
                                      <td className="px-3 py-2 font-mono text-slate-700 dark:text-slate-300">{c.pid}</td>
                                      <td className="px-3 py-2 font-mono text-slate-500">{c.vid}</td>
                                      <td className="px-3 py-2 font-mono font-semibold text-cyan-700 dark:text-cyan-300">{c.serial_number}</td>
                                      <td className="px-3 py-2 text-slate-500 dark:text-slate-400">{c.description}</td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </>
      ) : null}
    </div>
  );
};
