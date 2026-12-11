import React, { useState, useEffect, useCallback } from 'react';
import { ArrowRight, RefreshCw } from 'lucide-react';
import { MonitoredSite } from '../../types/soc';
import { apiFetch } from '../../utils/apiConfig';

interface SchemaMapping {
  prodTable: string;
  decoyTable: string;
  columns: string[];
  strategy: string;
  tripSensitivity: string;
}

export const SchemaIntelligenceView: React.FC<{ selectedSite?: MonitoredSite | null }> = ({
  selectedSite = null,
}) => {
  const [mappings, setMappings] = useState<SchemaMapping[]>([]);
  const [loading, setLoading] = useState(true);
  const [snapshotInfo, setSnapshotInfo] = useState<string>('');

  const fetchSchemaIntelligence = useCallback(async () => {
    setLoading(true);
    try {
      let tables: any[] = [];
      let sourceLabel = 'target database';

      if (selectedSite?.id) {
        const siteRes = await apiFetch(`/api/sites/${selectedSite.id}/database-schema`);
        if (siteRes.ok) {
          const siteData = await siteRes.json();
          const realGroups = siteData?.real_snapshot?.schemas || [];
          for (const grp of realGroups) {
            for (const tbl of grp.tables || []) {
              tables.push({
                name: tbl.table_name || tbl.name,
                schemaName: grp.schema_name || 'public',
                columns: tbl.columns || [],
              });
            }
          }
          sourceLabel = `${selectedSite.name} (${selectedSite.domain})`;
        }
      }

      if (tables.length === 0) {
        const targetId = selectedSite?.id ?? 1;
        let schemaRes = await apiFetch(`/api/targets/${targetId}/schema`);
        if (schemaRes.status === 404) {
          await apiFetch(`/api/targets/${targetId}/reflect`, { method: 'POST' });
          schemaRes = await apiFetch(`/api/targets/${targetId}/schema`);
        }
        if (schemaRes.ok) {
          const schemaData = await schemaRes.json();
          tables = schemaData.tables || [];
        }
      }

      if (tables.length === 0) {
        throw new Error('No schema snapshot available');
      }

      setSnapshotInfo(`${tables.length} tables reflected from ${sourceLabel}`);

      const built: SchemaMapping[] = tables.map((tbl: any) => {
        const tableName = tbl.name || tbl;
        const schemaPrefix = tbl.schemaName || 'public';
        const columns = (tbl.columns || []).map((c: any) => c.name || c);

        let strategy = 'Synthetic Shadow Table with Canary Columns';
        let trip = 'MEDIUM Alert on exploratory querying';
        const lower = String(tableName).toLowerCase();

        if (lower.includes('customer') || lower.includes('user')) {
          strategy = 'Canary PII Shadow Table with Watermarked Fields';
          trip = 'Immediate CRITICAL Alert on full table scan';
        } else if (lower.includes('order') || lower.includes('payment') || lower.includes('transaction')) {
          strategy = 'Honey Token Financial Ledger Trap';
          trip = 'HIGH Alert on aggregate or export queries';
        } else if (lower.includes('employee') || lower.includes('admin') || lower.includes('payroll') || lower.includes('salar')) {
          strategy = 'Honey Administrator Account Trap';
          trip = 'CRITICAL Alert on privilege modification';
        } else if (lower.includes('product') || lower.includes('item')) {
          strategy = 'Canary Inventory / Price Table';
          trip = 'MEDIUM Alert on bulk SELECT queries';
        }

        return {
          prodTable: `${schemaPrefix}.${tableName}`,
          decoyTable: `nexusguard_decoy.${tableName}`,
          columns: columns.length > 0 ? columns : ['id', 'data_canary'],
          strategy,
          tripSensitivity: trip,
        };
      });

      setMappings(built);
    } catch {
      setMappings([]);
      setSnapshotInfo('No reflected schema available for this workspace');
    } finally {
      setLoading(false);
    }
  }, [selectedSite?.id, selectedSite?.name, selectedSite?.domain]);

  useEffect(() => {
    fetchSchemaIntelligence();
  }, [fetchSchemaIntelligence]);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-sm font-mono font-bold uppercase tracking-wider text-slate-100">
            Schema Intelligence & Decoy Mapping
          </h2>
          <p className="text-xs text-slate-400">
            Automated schema mimicry mapping production catalog structures to cyber-deception traps — reflected live.
          </p>
        </div>
        <button
          onClick={fetchSchemaIntelligence}
          className="flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono bg-slate-800 hover:bg-slate-700 text-slate-300 rounded border border-slate-700 transition-colors"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Re-Reflect</span>
        </button>
      </div>

      <div className="bg-slate-800 rounded-md border border-slate-700 overflow-hidden">
        <div className="p-3 bg-soc-elevated border-b border-slate-700 flex items-center justify-between">
          <span className="text-xs font-mono font-semibold text-slate-200 uppercase">
            Active Schema Deception Mappings
          </span>
          <span className="text-[11px] font-mono text-emerald-400">
            {snapshotInfo || 'Synchronizing...'}
          </span>
        </div>

        {loading ? (
          <div className="py-12 text-center text-xs font-mono text-slate-400">
            Loading schema mappings...
          </div>
        ) : mappings.length === 0 ? (
          <div className="py-12 text-center text-xs text-slate-300">
            No reflected database schema mappings recorded for this workspace.
          </div>
        ) : (
          <div className="divide-y divide-slate-800">
            {mappings.map((mapping, idx) => (
              <div key={idx} className="p-4 hover:bg-slate-700/30 transition-colors">
                <div className="flex flex-wrap items-center justify-between gap-3 mb-2">
                  <div className="flex items-center gap-2 font-mono text-xs">
                    <span className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-slate-300 font-semibold">
                      {mapping.prodTable}
                    </span>
                    <ArrowRight className="w-3.5 h-3.5 text-blue-400" />
                    <span className="px-2 py-1 rounded bg-blue-950/70 border border-blue-700/80 text-blue-300 font-semibold">
                      {mapping.decoyTable}
                    </span>
                  </div>

                  <span className="text-[11px] font-mono text-slate-400 bg-slate-900 px-2 py-0.5 rounded border border-slate-700">
                    {mapping.strategy}
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mt-3 text-xs font-mono">
                  <div className="bg-slate-900/60 p-2.5 rounded border border-slate-700/70">
                    <span className="text-slate-400 block mb-1">Reflected Columns:</span>
                    <div className="flex flex-wrap gap-1.5">
                      {mapping.columns.map((col) => (
                        <span key={col} className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700 text-[11px]">
                          {col}
                        </span>
                      ))}
                    </div>
                  </div>

                  <div className="bg-slate-900/60 p-2.5 rounded border border-slate-700/70">
                    <span className="text-slate-400 block mb-1">Trip Trigger Protocol:</span>
                    <span className="text-red-400 font-semibold text-[11px]">
                      {mapping.tripSensitivity}
                    </span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
