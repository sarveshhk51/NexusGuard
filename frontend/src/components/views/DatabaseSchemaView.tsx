import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Database,
  ExternalLink,
  FlaskConical,
  KeyRound,
  Layers,
  Link2,
  List,
  Network,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Table2,
} from 'lucide-react';
import {
  ActiveAttackTarget,
  MonitoredSite,
  SiteDatabaseSchemaResponse,
  SiteSchemaForeignKey,
  SiteSchemaTable,
} from '../../types/soc';
import { apiFetch } from '../../utils/apiConfig';

interface DatabaseSchemaViewProps {
  selectedSite: MonitoredSite | null;
  schemaVersion: number;
  eventVersion: number;
  onSiteUpdated?: (site: MonitoredSite) => void;
  onOpenSettings?: () => void;
  onOpenAlerts?: () => void;
}

interface PositionedTable {
  key: string;
  table: SiteSchemaTable;
  x: number;
  y: number;
  width: number;
  height: number;
  headerThemeIndex: number;
}

const CARD_WIDTH = 296;
const CARD_HEADER_HEIGHT = 50;
const CARD_ROW_HEIGHT = 30;
const CARD_FOOTER_PADDING = 12;
const COL_GAP = 76;
const ROW_GAP = 46;
const CANVAS_PADDING = 32;

// Real DB card header accents modeled cleanly after the uploaded schema diagram
const REAL_CARD_THEMES = [
  {
    headerBg: 'bg-sky-500/15 border-sky-400/35',
    iconColor: 'text-sky-300',
    pillBg: 'bg-sky-500/20 text-sky-200 border-sky-400/30',
    stroke: '#38bdf8',
  },
  {
    headerBg: 'bg-indigo-500/15 border-indigo-400/35',
    iconColor: 'text-indigo-300',
    pillBg: 'bg-indigo-500/20 text-indigo-200 border-indigo-400/30',
    stroke: '#818cf8',
  },
  {
    headerBg: 'bg-emerald-500/15 border-emerald-400/35',
    iconColor: 'text-emerald-300',
    pillBg: 'bg-emerald-500/20 text-emerald-200 border-emerald-400/30',
    stroke: '#34d399',
  },
  {
    headerBg: 'bg-violet-500/15 border-violet-400/35',
    iconColor: 'text-violet-300',
    pillBg: 'bg-violet-500/20 text-violet-200 border-violet-400/30',
    stroke: '#a78bfa',
  },
];

// Distinct deception palette for NexusGuard Decoy schema view
const DECOY_CARD_THEMES = [
  {
    headerBg: 'bg-amber-500/20 border-amber-400/45',
    iconColor: 'text-amber-300',
    pillBg: 'bg-amber-500/20 text-amber-200 border-amber-400/40',
    stroke: '#fbbf24',
  },
  {
    headerBg: 'bg-fuchsia-500/15 border-fuchsia-400/40',
    iconColor: 'text-fuchsia-300',
    pillBg: 'bg-fuchsia-500/20 text-fuchsia-200 border-fuchsia-400/35',
    stroke: '#e879f9',
  },
];

function tableKey(schemaName: string, tableName: string): string {
  return `${schemaName}.${tableName}`;
}

function formatDateTime(iso: string | null): string {
  if (!iso) return 'Never scanned';
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export const DatabaseSchemaView: React.FC<DatabaseSchemaViewProps> = ({
  selectedSite,
  schemaVersion,
  eventVersion,
  onSiteUpdated,
  onOpenSettings,
  onOpenAlerts,
}) => {
  const [data, setData] = useState<SiteDatabaseSchemaResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const [schemaViewKind, setSchemaViewKind] = useState<'real' | 'decoy'>('real');
  const [selectedSchema, setSelectedSchema] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [viewMode, setViewMode] = useState<'map' | 'list'>(() =>
    typeof window !== 'undefined' && window.innerWidth < 768 ? 'list' : 'map'
  );
  const [focusedTableKey, setFocusedTableKey] = useState<string | null>(null);

  const [authCheckbox, setAuthCheckbox] = useState<boolean>(false);
  const [intervalSeconds, setIntervalSeconds] = useState<number>(
    selectedSite?.schema_scan_interval_seconds || 300
  );
  const [isUpdatingAuth, setIsUpdatingAuth] = useState<boolean>(false);
  const [authFeedback, setAuthFeedback] = useState<string | null>(null);

  useEffect(() => {
    if (selectedSite?.schema_scan_interval_seconds) {
      setIntervalSeconds(selectedSite.schema_scan_interval_seconds);
    }
  }, [selectedSite?.id, selectedSite?.schema_scan_interval_seconds]);

  useEffect(() => {
    setSelectedSchema('ALL');
    setFocusedTableKey(null);
  }, [schemaViewKind, selectedSite?.id]);

  const schemaAbortRef = useRef<AbortController | null>(null);

  const fetchSchema = useCallback(async () => {
    if (!selectedSite) {
      schemaAbortRef.current?.abort();
      setData(null);
      setError(null);
      return;
    }
    schemaAbortRef.current?.abort();
    const controller = new AbortController();
    schemaAbortRef.current = controller;
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch(`/api/sites/${selectedSite.id}/database-schema`, {
        signal: controller.signal,
      });
      if (!res.ok) {
        const errBody = await res.json().catch(() => ({}));
        throw new Error(errBody.detail || 'Unable to load website database schema');
      }
      const payload: SiteDatabaseSchemaResponse = await res.json();
      setData(payload);
      if (payload.site && onSiteUpdated) {
        onSiteUpdated(payload.site);
      }
    } catch (err: any) {
      if (err?.name !== 'AbortError') {
        setError(err instanceof Error ? err.message : 'Unable to fetch schema snapshot');
      }
    } finally {
      if (schemaAbortRef.current === controller) {
        setLoading(false);
      }
    }
  }, [selectedSite?.id]);

  useEffect(() => {
    fetchSchema();
    return () => schemaAbortRef.current?.abort();
  }, [fetchSchema, schemaVersion, eventVersion]);

  const site = data?.site || selectedSite;
  const realSnapshot = data?.real_snapshot ?? data?.snapshot ?? null;
  const decoySnapshot = data?.decoy_snapshot ?? null;
  const snapshot = schemaViewKind === 'decoy' ? decoySnapshot : realSnapshot;
  const allAttackTargets = data?.active_attack_targets || [];

  const realAttackCount = allAttackTargets.filter(a => (a.schema_kind || 'real') === 'real').length;
  const decoyAttackCount = allAttackTargets.filter(a => a.schema_kind === 'decoy').length;

  const activeAttacks = useMemo(
    () => allAttackTargets.filter(a => (a.schema_kind || 'real') === schemaViewKind),
    [allAttackTargets, schemaViewKind]
  );

  const handleUpdateScanPolicy = async (authorized: boolean, nextInterval?: number) => {
    if (!site) return;
    setIsUpdatingAuth(true);
    setAuthFeedback(null);
    setError(null);
    try {
      const res = await apiFetch(`/api/sites/${site.id}/authorize-schema-scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          authorized,
          scan_interval_seconds: nextInterval ?? intervalSeconds,
        }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(body.detail || 'Failed to update schema scan authorization');
      }
      onSiteUpdated?.(body);
      setData(prev => (prev ? { ...prev, site: body } : prev));
      setAuthFeedback(
        authorized
          ? 'Read-only metadata schema discovery authorized. The website agent will sync real & decoy schemas on its next cycle.'
          : 'Schema discovery paused for this deployment.'
      );
      if (!authorized) {
        setAuthCheckbox(false);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update schema policy');
    } finally {
      setIsUpdatingAuth(false);
    }
  };

  const attacksBySchema = useMemo(() => {
    const map = new Map<string, ActiveAttackTarget[]>();
    for (const attack of activeAttacks) {
      const s = attack.schema_name || (schemaViewKind === 'decoy' ? 'nexusguard_decoy' : 'main');
      const arr = map.get(s) || [];
      arr.push(attack);
      map.set(s, arr);
    }
    return map;
  }, [activeAttacks, schemaViewKind]);

  const attacksByTable = useMemo(() => {
    const map = new Map<string, ActiveAttackTarget[]>();
    for (const attack of activeAttacks) {
      if (!attack.table_name) continue;
      const key = tableKey(
        attack.schema_name || (schemaViewKind === 'decoy' ? 'nexusguard_decoy' : 'main'),
        attack.table_name
      );
      const arr = map.get(key) || [];
      arr.push(attack);
      map.set(key, arr);
    }
    return map;
  }, [activeAttacks, schemaViewKind]);

  const allSchemas = useMemo(() => snapshot?.schemas || [], [snapshot]);

  const filteredTables = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list: SiteSchemaTable[] = [];
    for (const schemaGroup of allSchemas) {
      if (selectedSchema !== 'ALL' && schemaGroup.schema_name !== selectedSchema) {
        continue;
      }
      for (const tbl of schemaGroup.tables) {
        if (!q) {
          list.push(tbl);
          continue;
        }
        const matchesTable =
          tbl.table_name.toLowerCase().includes(q) ||
          tbl.schema_name.toLowerCase().includes(q);
        const matchesCol = tbl.columns.some(
          c =>
            c.name.toLowerCase().includes(q) ||
            c.data_type.toLowerCase().includes(q)
        );
        if (matchesTable || matchesCol) {
          list.push(tbl);
        }
      }
    }
    return list;
  }, [allSchemas, selectedSchema, searchQuery]);

  // Compute pure geometric card layout & SVG FK geometry independently of hover/attack state
  const geometry = useMemo(() => {
    const count = filteredTables.length;
    const colsPerRow = count <= 2 ? Math.max(1, count) : count <= 6 ? 3 : 4;
    const colHeights = new Array<number>(colsPerRow).fill(CANVAS_PADDING);

    const positioned: PositionedTable[] = filteredTables.map((tbl, idx) => {
      let minColIdx = 0;
      for (let i = 1; i < colsPerRow; i++) {
        if (colHeights[i] < colHeights[minColIdx]) {
          minColIdx = i;
        }
      }
      const visibleColCount = Math.max(1, tbl.columns.length);
      const cardHeight =
        CARD_HEADER_HEIGHT + visibleColCount * CARD_ROW_HEIGHT + CARD_FOOTER_PADDING;
      const x = CANVAS_PADDING + minColIdx * (CARD_WIDTH + COL_GAP);
      const y = colHeights[minColIdx];
      colHeights[minColIdx] += cardHeight + ROW_GAP;

      return {
        key: tableKey(tbl.schema_name, tbl.table_name),
        table: tbl,
        x,
        y,
        width: CARD_WIDTH,
        height: cardHeight,
        headerThemeIndex: idx,
      };
    });

    const byKey = new Map<string, PositionedTable>();
    for (const item of positioned) {
      byKey.set(item.key, item);
    }

    const baseEdges: Array<{
      id: string;
      srcKey: string;
      tgtKey: string;
      fk: SiteSchemaForeignKey;
      startX: number;
      startY: number;
      endX: number;
      endY: number;
      path: string;
      baseStroke: string;
    }> = [];

    const themes = schemaViewKind === 'decoy' ? DECOY_CARD_THEMES : REAL_CARD_THEMES;

    for (const item of positioned) {
      for (const fk of item.table.foreign_keys || []) {
        const srcKey = tableKey(fk.source_schema || item.table.schema_name, fk.source_table);
        const tgtKey = tableKey(fk.target_schema || item.table.schema_name, fk.target_table);
        const src = byKey.get(srcKey);
        const tgt = byKey.get(tgtKey);
        if (!src || !tgt || src.key === tgt.key) continue;

        const srcColIdx = Math.max(
          0,
          src.table.columns.findIndex(c => c.name === fk.source_column)
        );
        const tgtColIdx = Math.max(
          0,
          tgt.table.columns.findIndex(c => c.name === fk.target_column)
        );

        const srcCenterX = src.x + src.width / 2;
        const tgtCenterX = tgt.x + tgt.width / 2;
        const startX = srcCenterX <= tgtCenterX ? src.x + src.width : src.x;
        const endX = srcCenterX <= tgtCenterX ? tgt.x : tgt.x + tgt.width;
        const startY = src.y + CARD_HEADER_HEIGHT + srcColIdx * CARD_ROW_HEIGHT + CARD_ROW_HEIGHT / 2;
        const endY = tgt.y + CARD_HEADER_HEIGHT + tgtColIdx * CARD_ROW_HEIGHT + CARD_ROW_HEIGHT / 2;

        const dx = Math.max(52, Math.abs(endX - startX) * 0.48);
        const c1x = srcCenterX <= tgtCenterX ? startX + dx : startX - dx;
        const c2x = srcCenterX <= tgtCenterX ? endX - dx : endX + dx;
        const path = `M ${startX} ${startY} C ${c1x} ${startY}, ${c2x} ${endY}, ${endX} ${endY}`;

        const theme = themes[src.headerThemeIndex % themes.length];
        baseEdges.push({
          id: `${src.key}.${fk.source_column}->${tgt.key}.${fk.target_column}`,
          srcKey: src.key,
          tgtKey: tgt.key,
          fk,
          startX,
          startY,
          endX,
          endY,
          path,
          baseStroke: theme.stroke,
        });
      }
    }

    const totalWidth =
      colsPerRow * CARD_WIDTH + Math.max(0, colsPerRow - 1) * COL_GAP + CANVAS_PADDING * 2;
    const totalHeight = Math.max(340, ...colHeights) + CANVAS_PADDING;

    return { positioned, baseEdges, totalWidth, totalHeight };
  }, [filteredTables, schemaViewKind]);

  // Fast incremental overlay calculation without relayouting cards
  const layout = useMemo(() => {
    const edges = geometry.baseEdges.map((edge) => {
      const isAttacked = attacksByTable.has(edge.srcKey) || attacksByTable.has(edge.tgtKey);
      const isFocused = focusedTableKey === edge.srcKey || focusedTableKey === edge.tgtKey;
      return {
        ...edge,
        strokeColor: isAttacked ? '#fb7185' : edge.baseStroke,
        isAttacked,
        isFocused,
      };
    });
    return {
      positioned: geometry.positioned,
      edges,
      totalWidth: geometry.totalWidth,
      totalHeight: geometry.totalHeight,
    };
  }, [geometry, attacksByTable, focusedTableKey]);

  if (!site) {
    return (
      <div className="rounded-2xl border border-slate-800/80 bg-[#111827]/70 p-8 text-center">
        <Database className="w-10 h-10 text-slate-500 mx-auto mb-3" />
        <h2 className="text-lg font-semibold text-slate-100">No Website Deployment Selected</h2>
        <p className="text-sm text-slate-400 mt-1.5 max-w-md mx-auto">
          Connect a website in Integration Settings to authorize read-only metadata schema mapping.
        </p>
        {onOpenSettings && (
          <button
            type="button"
            onClick={onOpenSettings}
            className="mt-4 inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500/15 border border-cyan-500/40 text-cyan-300 hover:bg-cyan-500/25 text-sm font-medium transition-colors"
          >
            Open Integration Settings
          </button>
        )}
      </div>
    );
  }

  const cardThemes = schemaViewKind === 'decoy' ? DECOY_CARD_THEMES : REAL_CARD_THEMES;

  return (
    <div className="space-y-5">
      {/* Header & Real vs Decoy Schema Switcher */}
      <div className="rounded-2xl border border-slate-800/90 bg-[#111827]/85 p-5 shadow-lg shadow-black/20 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="inline-flex items-center justify-center w-8 h-8 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-cyan-300">
                <Network className="w-4 h-4" />
              </span>
              <h2 className="text-lg font-semibold text-slate-100">
                Database Schema — {site.domain}
              </h2>
              {site.schema_scan_authorized ? (
                <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  Metadata Scan Authorized
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium bg-amber-500/15 text-amber-300 border border-amber-500/30">
                  <AlertTriangle className="w-3.5 h-3.5" />
                  Authorization Required
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400 mt-1.5">
              Structure-only database topology (schemas, tables, columns, PK/FK constraints). Zero employee, salary, or decoy row values are displayed in either schema view.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {site.schema_scan_authorized && (
              <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-1.5">
                <Clock className="w-3.5 h-3.5 text-slate-400" />
                <label htmlFor="schema-interval-select" className="text-xs text-slate-400">
                  Interval:
                </label>
                <select
                  id="schema-interval-select"
                  value={intervalSeconds}
                  disabled={isUpdatingAuth}
                  onChange={e => {
                    const next = Number(e.target.value);
                    setIntervalSeconds(next);
                    handleUpdateScanPolicy(true, next);
                  }}
                  className="bg-transparent text-xs font-medium text-slate-100 focus:outline-none"
                >
                  <option value={60} className="bg-slate-900">1 min (60s)</option>
                  <option value={300} className="bg-slate-900">5 min (300s)</option>
                  <option value={900} className="bg-slate-900">15 min (900s)</option>
                  <option value={3600} className="bg-slate-900">1 hour (3600s)</option>
                </select>
              </div>
            )}

            <button
              type="button"
              onClick={fetchSchema}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-900/90 hover:bg-slate-800 text-xs font-medium text-slate-200 transition-colors disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>

            {site.schema_scan_authorized && (
              <button
                type="button"
                onClick={() => handleUpdateScanPolicy(false)}
                disabled={isUpdatingAuth}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-900/90 hover:border-rose-500/50 hover:text-rose-300 text-xs font-medium text-slate-300 transition-colors disabled:opacity-50"
              >
                Pause Discovery
              </button>
            )}
          </div>
        </div>

        {/* Two explicit choices: View real database vs View NexusGuard decoy */}
        <div
          role="group"
          aria-label="Schema target choice"
          className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800/80"
        >
          <div className="inline-flex rounded-xl border border-slate-800 bg-slate-950 p-1 gap-1">
            <button
              type="button"
              onClick={() => setSchemaViewKind('real')}
              className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                schemaViewKind === 'real'
                  ? 'bg-sky-500/20 text-sky-100 border border-sky-400/40 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Database className="w-3.5 h-3.5 text-sky-400" />
              <span>View real database</span>
              {realAttackCount > 0 && (
                <span className="px-1.5 py-0.5 rounded-full bg-rose-500/25 text-rose-200 text-[10px] border border-rose-400/50">
                  {realAttackCount} alert
                </span>
              )}
            </button>

            <button
              type="button"
              onClick={() => setSchemaViewKind('decoy')}
              className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                schemaViewKind === 'decoy'
                  ? 'bg-amber-500/20 text-amber-100 border border-amber-400/50 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Layers className="w-3.5 h-3.5 text-amber-400" />
              <span>View NexusGuard decoy</span>
              {decoyAttackCount > 0 && (
                <span className="px-1.5 py-0.5 rounded-full bg-rose-500/25 text-rose-200 text-[10px] border border-rose-400/50">
                  {decoyAttackCount} decoy hit
                </span>
              )}
            </button>
          </div>

          <span
            className={`px-3 py-1 rounded-full text-[11px] font-mono border ${
              schemaViewKind === 'decoy'
                ? 'bg-amber-950/50 text-amber-200 border-amber-500/40'
                : 'bg-sky-950/40 text-sky-200 border-sky-500/30'
            }`}
          >
            {schemaViewKind === 'decoy'
              ? 'ISOLATED DECOY SCHEMA (STRUCTURE ONLY)'
              : 'REAL DATABASE METADATA (STRUCTURE ONLY)'}
          </span>
        </div>

        {/* Summary Stats Row */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
          <div className="rounded-xl bg-slate-950/60 border border-slate-800/70 px-3 py-2.5">
            <div className="text-slate-400">Engine & Database</div>
            <div className="font-mono text-slate-100 font-medium mt-0.5 truncate">
              {snapshot ? `${snapshot.engine} / ${snapshot.database_name}` : 'Awaiting scan'}
            </div>
          </div>
          <div className="rounded-xl bg-slate-950/60 border border-slate-800/70 px-3 py-2.5">
            <div className="text-slate-400">Tables & Relationships</div>
            <div className="text-slate-100 font-medium mt-0.5">
              {snapshot
                ? `${snapshot.total_tables} tables · ${snapshot.total_relationships} FKs`
                : '0 tables · 0 FKs'}
            </div>
          </div>
          <div className="rounded-xl bg-slate-950/60 border border-slate-800/70 px-3 py-2.5">
            <div className="text-slate-400">Last Schema Scan</div>
            <div className="text-slate-100 font-medium mt-0.5 truncate">
              {formatDateTime(snapshot?.scanned_at || site.last_schema_scan_at)}
            </div>
          </div>
          <div className="rounded-xl bg-slate-950/60 border border-slate-800/70 px-3 py-2.5">
            <div className="text-slate-400">Fingerprint</div>
            <div className="font-mono text-slate-300 mt-0.5 truncate">
              {snapshot?.schema_fingerprint
                ? `${snapshot.schema_fingerprint.slice(0, 16)}…`
                : 'Not computed'}
            </div>
          </div>
        </div>
      </div>

      {/* Explicit Decoy Distinction Banner when viewing NexusGuard decoy */}
      {schemaViewKind === 'decoy' && (
        <div className="rounded-xl border border-amber-500/45 bg-gradient-to-r from-amber-950/40 via-fuchsia-950/25 to-slate-950/60 px-4 py-3 text-xs text-amber-100 flex items-start gap-3">
          <FlaskConical className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <div>
            <strong className="font-semibold">NexusGuard Isolated Decoy Schema:</strong> This topology mirrors the target schema into a physically isolated decoy database populated exclusively with fabricated trap records. No real employee or salary records are stored here, and no data rows are displayed.
          </div>
        </div>
      )}

      {/* Explicit Authorization Prompt */}
      {!site.schema_scan_authorized && (
        <div className="rounded-2xl border border-amber-500/35 bg-amber-500/5 p-5">
          <div className="flex flex-col sm:flex-row sm:items-start gap-4">
            <div className="w-10 h-10 rounded-xl bg-amber-500/15 border border-amber-500/30 flex items-center justify-center shrink-0">
              <AlertTriangle className="w-5 h-5 text-amber-300" />
            </div>
            <div className="flex-1 space-y-3">
              <div>
                <h3 className="text-sm font-semibold text-amber-200">
                  Authorize Initial Schema Discovery for {site.domain}
                </h3>
                <p className="text-xs text-slate-300 mt-1 leading-relaxed">
                  Schema, table, and column names can reveal business structure. When authorized, the read-only local scanner inspects catalog metadata only, closes its connection immediately after each scan, and never reads or transmits rows or DB credentials.
                </p>
              </div>
              <label className="flex items-start gap-2.5 text-xs text-slate-200 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={authCheckbox}
                  onChange={e => setAuthCheckbox(e.target.checked)}
                  className="mt-0.5 rounded border-slate-600 bg-slate-900 text-cyan-500 focus:ring-cyan-500"
                />
                <span>
                  I understand schema names may be sensitive and authorize periodic read-only,
                  metadata-only schema scanning for <strong>{site.domain}</strong>.
                </span>
              </label>
              <div className="flex flex-wrap items-center gap-3 pt-1">
                <select
                  aria-label="Initial schema scan interval"
                  value={intervalSeconds}
                  onChange={e => setIntervalSeconds(Number(e.target.value))}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-100"
                >
                  <option value={60}>Every 60 seconds (Demo / Fast)</option>
                  <option value={300}>Every 5 minutes (Recommended)</option>
                  <option value={900}>Every 15 minutes</option>
                  <option value={3600}>Every 1 hour</option>
                </select>
                <button
                  type="button"
                  disabled={!authCheckbox || isUpdatingAuth}
                  onClick={() => handleUpdateScanPolicy(true, intervalSeconds)}
                  className="inline-flex items-center gap-2 px-4 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  <ShieldCheck className="w-4 h-4" />
                  {isUpdatingAuth ? 'Authorizing…' : 'Authorize Metadata Schema Scan'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {authFeedback && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{authFeedback}</span>
        </div>
      )}

      {site.last_schema_error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200 flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold">Latest schema scan failed — showing last valid snapshot: </span>
            <span className="font-mono">{site.last_schema_error}</span>
          </div>
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      {/* Active Attack / Enumeration Highlight Banner */}
      {activeAttacks.length > 0 && (
        <div
          role="region"
          aria-label="Active schema attack indicators"
          className="rounded-2xl border border-rose-500/60 bg-rose-950/30 p-4 shadow-lg shadow-rose-950/30"
        >
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div className="flex items-start gap-3">
              <div className="w-9 h-9 rounded-xl bg-rose-500/20 border border-rose-500/40 flex items-center justify-center shrink-0">
                <ShieldAlert className="w-5 h-5 text-rose-400" />
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-sm font-semibold text-rose-200">
                    Active {schemaViewKind === 'decoy' ? 'Decoy Trap' : 'Schema'} Activity Detected ({activeAttacks.length})
                  </h3>
                  {activeAttacks.some(a => a.is_authorized_test) && (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-amber-500/20 text-amber-200 border border-amber-400/40">
                      <FlaskConical className="w-3 h-3" />
                      Authorized Demo Test
                    </span>
                  )}
                </div>
                <p className="text-xs text-rose-200/80 mt-1">
                  Targeted tables remain highlighted until the alert is marked Resolved or False Positive.
                </p>
              </div>
            </div>
            {onOpenAlerts && (
              <button
                type="button"
                onClick={onOpenAlerts}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-400/40 text-xs font-medium text-rose-100 shrink-0 transition-colors"
              >
                Manage Alerts &amp; Containment
                <ExternalLink className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>
      )}

      {/* Main Schema Map / List Canvas */}
      {!snapshot ? (
        <div className="rounded-2xl border border-slate-800/80 bg-[#111827]/70 p-10 text-center">
          <Table2 className="w-10 h-10 text-slate-500 mx-auto mb-3" />
          <h3 className="text-base font-semibold text-slate-200">
            No {schemaViewKind === 'decoy' ? 'Decoy' : 'Real'} Schema Snapshot Received Yet
          </h3>
          <p className="text-xs text-slate-400 mt-1.5 max-w-lg mx-auto leading-relaxed">
            {site.schema_scan_authorized
              ? 'Schema discovery is authorized. The connected website portal reports both real and isolated decoy schema structures automatically.'
              : 'Authorize metadata schema scanning above, then wait for the connected website backend to report its metadata.'}
          </p>
        </div>
      ) : (
        <div
          className={`rounded-2xl border overflow-hidden shadow-xl shadow-black/30 ${
            schemaViewKind === 'decoy'
              ? 'border-amber-500/45 bg-[#120F18]'
              : 'border-slate-800/90 bg-[#0D131F]'
          }`}
        >
          {/* Toolbar */}
          <div className="p-4 border-b border-slate-800/80 bg-[#111827]/90 flex flex-col md:flex-row md:items-center md:justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="Database schemas">
              <button
                type="button"
                onClick={() => setSelectedSchema('ALL')}
                className={`px-3 py-1 rounded-lg text-xs font-medium transition-colors border ${
                  selectedSchema === 'ALL'
                    ? 'bg-cyan-500/20 border-cyan-500/40 text-cyan-200'
                    : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                All Schemas ({allSchemas.length})
              </button>
              {allSchemas.map(s => {
                const isSchemaAttacked = attacksBySchema.has(s.schema_name);
                return (
                  <button
                    key={s.schema_name}
                    type="button"
                    onClick={() => setSelectedSchema(s.schema_name)}
                    className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs font-mono font-medium transition-colors border ${
                      selectedSchema === s.schema_name
                        ? isSchemaAttacked
                          ? 'bg-rose-500/25 border-rose-400 text-rose-100'
                          : 'bg-cyan-500/20 border-cyan-500/40 text-cyan-200'
                        : isSchemaAttacked
                        ? 'bg-rose-950/60 border-rose-500/50 text-rose-300 hover:bg-rose-900/50'
                        : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    {isSchemaAttacked && <ShieldAlert className="w-3 h-3 text-rose-400" />}
                    {s.schema_name} ({s.tables.length})
                  </button>
                );
              })}
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <div className="relative flex-1 sm:w-56">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={e => setSearchQuery(e.target.value)}
                  placeholder="Filter tables or columns…"
                  aria-label="Filter tables or columns"
                  className="w-full rounded-lg border border-slate-800 bg-slate-950/90 pl-8 pr-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/50 focus:outline-none"
                />
              </div>

              <div className="inline-flex rounded-lg border border-slate-800 bg-slate-950 p-0.5">
                <button
                  type="button"
                  onClick={() => setViewMode('map')}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium transition-colors ${
                    viewMode === 'map'
                      ? 'bg-slate-800 text-cyan-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Network className="w-3.5 h-3.5" />
                  Map
                </button>
                <button
                  type="button"
                  onClick={() => setViewMode('list')}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium transition-colors ${
                    viewMode === 'list'
                      ? 'bg-slate-800 text-cyan-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <List className="w-3.5 h-3.5" />
                  List
                </button>
              </div>
            </div>
          </div>

          {filteredTables.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-400">
              No tables match your current schema filter or search query.
            </div>
          ) : viewMode === 'map' ? (
            <div
              className={`overflow-auto ${
                schemaViewKind === 'decoy'
                  ? 'bg-[radial-gradient(circle_at_top_left,_rgba(245,158,11,0.07),_transparent_60%)]'
                  : 'bg-[radial-gradient(circle_at_top_left,_rgba(56,189,248,0.06),_transparent_60%)]'
              }`}
            >
              <div
                className="relative"
                style={{
                  width: `${layout.totalWidth}px`,
                  height: `${layout.totalHeight}px`,
                  minWidth: '100%',
                }}
              >
                <svg
                  className="absolute inset-0 pointer-events-none"
                  width={layout.totalWidth}
                  height={layout.totalHeight}
                  aria-hidden="true"
                >
                  {layout.edges.map(edge => (
                    <g key={edge.id}>
                      <path
                        d={edge.path}
                        fill="none"
                        stroke={edge.isFocused ? '#22d3ee' : edge.strokeColor}
                        strokeOpacity={
                          edge.isAttacked ? 0.95 : edge.isFocused ? 1 : 0.65
                        }
                        strokeWidth={edge.isAttacked || edge.isFocused ? 2.5 : 1.75}
                        strokeDasharray={edge.isAttacked ? '6 3' : undefined}
                      />
                      <circle
                        cx={edge.startX}
                        cy={edge.startY}
                        r={4}
                        fill={schemaViewKind === 'decoy' ? '#120F18' : '#0D131F'}
                        stroke={edge.isFocused ? '#22d3ee' : edge.strokeColor}
                        strokeWidth={2}
                      />
                      <circle
                        cx={edge.endX}
                        cy={edge.endY}
                        r={4}
                        fill={schemaViewKind === 'decoy' ? '#120F18' : '#0D131F'}
                        stroke={edge.isFocused ? '#22d3ee' : edge.strokeColor}
                        strokeWidth={2}
                      />
                    </g>
                  ))}
                </svg>

                {layout.positioned.map(node => {
                  const tbl = node.table;
                  const tableAttacks = attacksByTable.get(node.key) || [];
                  const isAttacked = tableAttacks.length > 0;
                  const isDemoAttack = tableAttacks.some(a => a.is_authorized_test);
                  const fkColNames = new Set(
                    (tbl.foreign_keys || []).map(fk => fk.source_column)
                  );
                  const isFocused = focusedTableKey === node.key;
                  const theme = cardThemes[node.headerThemeIndex % cardThemes.length];

                  return (
                    <article
                      key={node.key}
                      onMouseEnter={() => setFocusedTableKey(node.key)}
                      onMouseLeave={() => setFocusedTableKey(null)}
                      style={{
                        left: `${node.x}px`,
                        top: `${node.y}px`,
                        width: `${node.width}px`,
                      }}
                      className={`absolute rounded-2xl border transition-all duration-200 overflow-hidden shadow-lg ${
                        isAttacked
                          ? 'border-rose-500 bg-rose-950/35 ring-2 ring-rose-500/40 shadow-rose-950/60'
                          : isFocused
                          ? 'border-cyan-400/80 bg-[#131C2E] shadow-cyan-950/40'
                          : schemaViewKind === 'decoy'
                          ? 'border-amber-500/35 bg-[#181322]/95 shadow-black/40'
                          : 'border-slate-700/80 bg-[#111827]/95 shadow-black/40'
                      }`}
                    >
                      <header
                        className={`px-3.5 h-[50px] border-b flex items-center justify-between gap-2 ${
                          isAttacked
                            ? 'bg-rose-500/20 border-rose-500/40'
                            : theme.headerBg
                        }`}
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <Table2 className={`w-4 h-4 shrink-0 ${isAttacked ? 'text-rose-300' : theme.iconColor}`} />
                          <div className="min-w-0">
                            <div className="text-xs font-semibold text-slate-100 truncate">
                              {tbl.table_name}
                            </div>
                            <div className="text-[10px] font-mono text-slate-400 truncate">
                              {tbl.schema_name}
                            </div>
                          </div>
                        </div>
                        {isAttacked ? (
                          <span className="shrink-0 inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-semibold bg-rose-500/25 text-rose-100 border border-rose-400/50">
                            <ShieldAlert className="w-3 h-3" />
                            {isDemoAttack ? 'Demo Attack' : 'Under Attack'}
                          </span>
                        ) : (
                          <span className={`shrink-0 px-2 py-0.5 rounded-md text-[10px] font-mono border ${theme.pillBg}`}>
                            {schemaViewKind === 'decoy' ? 'DECOY' : `${tbl.columns.length} cols`}
                          </span>
                        )}
                      </header>

                      <ul className="divide-y divide-slate-800/60">
                        {tbl.columns.map(col => {
                          const isFk = fkColNames.has(col.name);
                          return (
                            <li
                              key={col.name}
                              className="px-3.5 h-[30px] flex items-center justify-between gap-2 text-[11px]"
                            >
                              <div className="flex items-center gap-1.5 min-w-0">
                                {col.is_primary_key && (
                                  <span
                                    title="Primary Key"
                                    className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-sky-500/20 text-sky-300 text-[9px] font-bold border border-sky-400/30 shrink-0"
                                  >
                                    <KeyRound className="w-2.5 h-2.5" />
                                    PK
                                  </span>
                                )}
                                {isFk && (
                                  <span
                                    title="Foreign Key"
                                    className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-violet-500/20 text-violet-300 text-[9px] font-bold border border-violet-400/30 shrink-0"
                                  >
                                    <Link2 className="w-2.5 h-2.5" />
                                    FK
                                  </span>
                                )}
                                <span className="font-mono text-slate-100 truncate">
                                  {col.name}
                                </span>
                              </div>
                              <span className="font-mono text-[10px] text-slate-400 shrink-0">
                                {col.data_type}
                              </span>
                            </li>
                          );
                        })}
                      </ul>
                    </article>
                  );
                })}
              </div>
            </div>
          ) : (
            <div className="p-4 space-y-4">
              {filteredTables.map(tbl => {
                const key = tableKey(tbl.schema_name, tbl.table_name);
                const tableAttacks = attacksByTable.get(key) || [];
                const isAttacked = tableAttacks.length > 0;
                const isDemoAttack = tableAttacks.some(a => a.is_authorized_test);
                const fkByCol = new Map<string, SiteSchemaForeignKey>();
                for (const fk of tbl.foreign_keys || []) {
                  fkByCol.set(fk.source_column, fk);
                }

                return (
                  <section
                    key={key}
                    aria-label={`Table ${tbl.schema_name}.${tbl.table_name}`}
                    className={`rounded-xl border overflow-hidden ${
                      isAttacked
                        ? 'border-rose-500/70 bg-rose-950/20'
                        : schemaViewKind === 'decoy'
                        ? 'border-amber-500/35 bg-[#181322]/90'
                        : 'border-slate-800 bg-slate-950/60'
                    }`}
                  >
                    <div
                      className={`px-4 py-2.5 border-b flex flex-wrap items-center justify-between gap-2 ${
                        isAttacked
                          ? 'border-rose-500/40 bg-rose-500/15'
                          : schemaViewKind === 'decoy'
                          ? 'border-amber-500/30 bg-amber-500/10'
                          : 'border-slate-800 bg-slate-900/80'
                      }`}
                    >
                      <div className="flex items-center gap-2 font-mono text-xs font-semibold text-slate-100">
                        <Table2 className={`w-4 h-4 ${schemaViewKind === 'decoy' ? 'text-amber-300' : 'text-sky-400'}`} />
                        <span>
                          {tbl.schema_name}.{tbl.table_name}
                        </span>
                        {schemaViewKind === 'decoy' && (
                          <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-200 text-[10px] border border-amber-400/35">
                            DECOY
                          </span>
                        )}
                      </div>
                      {isAttacked && (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-rose-500/25 text-rose-100 border border-rose-400/50">
                          <ShieldAlert className="w-3.5 h-3.5" />
                          {isDemoAttack ? 'Authorized Demo Test Target' : 'Active Attack Target'}
                        </span>
                      )}
                    </div>
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-slate-800/80 text-slate-400">
                            <th className="py-2 px-4 font-medium">Column</th>
                            <th className="py-2 px-4 font-medium">Type</th>
                            <th className="py-2 px-4 font-medium">Constraints</th>
                            <th className="py-2 px-4 font-medium">Foreign Key Reference</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/50">
                          {tbl.columns.map(col => {
                            const fk = fkByCol.get(col.name);
                            return (
                              <tr key={col.name} className="hover:bg-slate-900/40">
                                <td className="py-2 px-4 font-mono text-slate-200">
                                  {col.name}
                                </td>
                                <td className="py-2 px-4 font-mono text-slate-400">
                                  {col.data_type}
                                </td>
                                <td className="py-2 px-4">
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    {col.is_primary_key && (
                                      <span className="px-1.5 py-0.5 rounded bg-sky-500/20 text-sky-300 text-[10px] font-semibold">
                                        PK
                                      </span>
                                    )}
                                    {fk && (
                                      <span className="px-1.5 py-0.5 rounded bg-violet-500/20 text-violet-300 text-[10px] font-semibold">
                                        FK
                                      </span>
                                    )}
                                    <span className="text-[11px] text-slate-500">
                                      {col.nullable ? 'NULL' : 'NOT NULL'}
                                    </span>
                                  </div>
                                </td>
                                <td className="py-2 px-4 font-mono text-[11px] text-cyan-300">
                                  {fk
                                    ? `${fk.target_schema}.${fk.target_table}.${fk.target_column}`
                                    : '—'}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </section>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
