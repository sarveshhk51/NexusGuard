import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  Database,
  FlaskConical,
  Globe,
  Network,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  X,
} from 'lucide-react';
import { MonitoredSite, SecurityEvent } from '../../types/soc';
import { apiFetch } from '../../utils/apiConfig';

interface CriticalAlertModalProps {
  event: SecurityEvent | null;
  site: MonitoredSite | null;
  onClose: () => void;
  onAcknowledged: (event: SecurityEvent) => void;
  onContained?: () => void;
  onViewDatabaseSchema: () => void;
}

export const CriticalAlertModal: React.FC<CriticalAlertModalProps> = ({
  event,
  site,
  onClose,
  onAcknowledged,
  onContained,
  onViewDatabaseSchema,
}) => {
  const [acknowledging, setAcknowledging] = useState(false);
  const [acknowledged, setAcknowledged] = useState(false);
  const [ackError, setAckError] = useState<string | null>(null);

  const [containmentState, setContainmentState] = useState<'NONE' | 'PENDING' | 'CONTAINED'>('NONE');
  const [containmentMessage, setContainmentMessage] = useState<string | null>(null);
  const [containmentScope, setContainmentScope] = useState<string>('application_level');

  useEffect(() => {
    setAcknowledging(false);
    setAcknowledged(false);
    setAckError(null);
    if (event?.containmentVerified) {
      setContainmentState('CONTAINED');
      setContainmentMessage(
        'Threat contained — site protected (application-level IP block and session revocation verified).'
      );
    } else if (event?.containmentStatus === 'PENDING') {
      setContainmentState('PENDING');
      setContainmentMessage('Containment pending verification.');
    } else {
      setContainmentState('NONE');
      setContainmentMessage(null);
    }
    setContainmentScope(event?.containmentScope || 'application_level');
  }, [event?.id, event?.containmentStatus, event?.containmentVerified, event?.containmentScope]);

  useEffect(() => {
    if (!event) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [event, onClose]);

  if (!event) return null;

  const affectedTarget = event.schemaName
    ? `${event.schemaName}${event.tableName ? `.${event.tableName}` : ''}`
    : event.tableName || event.targetDatabase || 'Unknown schema target';

  const handleAcknowledge = async () => {
    if (acknowledging || acknowledged) return;
    setAcknowledging(true);
    setAckError(null);
    try {
      if (event.alertId) {
        const res = await apiFetch(`/api/alerts/${encodeURIComponent(event.alertId)}/status`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ status: 'INVESTIGATING' }),
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({}));
          throw new Error(err.detail || 'Unable to acknowledge alert on server.');
        }
      }
      setAcknowledged(true);
      onAcknowledged(event);
    } catch (err) {
      setAckError(err instanceof Error ? err.message : 'Unable to acknowledge alert.');
    } finally {
      setAcknowledging(false);
    }
  };

  const handleContainThreat = async () => {
    const targetSiteId = event.siteId || site?.id;
    if (!targetSiteId || containmentState === 'PENDING' || containmentState === 'CONTAINED') return;

    setContainmentState('PENDING');
    setContainmentMessage('Containment pending — enforcing application-level block and verifying session revocation...');
    setAckError(null);

    try {
      const res = await apiFetch('/api/defense/contain-threat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          site_id: targetSiteId,
          event_id: event.id,
          source_ip: event.sourceIp,
          device_session_id: event.deviceSessionId || null,
          reason: `Verified containment for ${event.eventType} on ${affectedTarget}`,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setContainmentState('PENDING');
        setContainmentMessage(data.detail || 'Containment verification failed; threat remains active.');
        return;
      }

      setContainmentScope(data.containment_scope || 'application_level');
      if (data.containment_verified === true) {
        setContainmentState('CONTAINED');
        setContainmentMessage(
          data.message || 'Threat contained — site protected.'
        );
        onContained?.();
      } else {
        setContainmentState('PENDING');
        setContainmentMessage(
          data.message || 'Containment pending: session revocation could not be verified.'
        );
      }
    } catch (err) {
      setContainmentState('PENDING');
      setContainmentMessage(
        err instanceof Error ? err.message : 'Containment verification request failed.'
      );
    }
  };

  return (
    <div
      role="alertdialog"
      aria-modal="true"
      aria-labelledby="critical-alert-modal-title"
      aria-describedby="critical-alert-modal-desc"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4"
    >
      <div className="w-full max-w-2xl rounded-2xl border-2 border-rose-500/70 bg-[#0B1120] shadow-2xl shadow-rose-950/70 overflow-hidden">
        {/* Top Critical Header */}
        <div className="px-6 py-4 bg-gradient-to-r from-rose-950/90 via-rose-900/50 to-[#111827] border-b border-rose-500/40 flex items-start justify-between gap-4">
          <div className="flex items-start gap-3.5">
            <div className="w-11 h-11 rounded-xl bg-rose-500/20 border border-rose-400/50 flex items-center justify-center shrink-0">
              <ShieldAlert className="w-6 h-6 text-rose-400" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="px-2 py-0.5 rounded bg-rose-500 text-white text-[11px] font-bold tracking-wide uppercase">
                  {event.severity}
                </span>
                <span className="px-2 py-0.5 rounded bg-slate-900/90 border border-rose-400/40 text-rose-200 font-mono text-[11px]">
                  {event.eventType}
                </span>
                {event.isAuthorizedTest && (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/20 border border-amber-400/50 text-amber-200 text-[11px] font-semibold">
                    <FlaskConical className="w-3 h-3" />
                    Authorized Demo Test
                  </span>
                )}
              </div>
              <h2
                id="critical-alert-modal-title"
                className="text-lg font-semibold text-white mt-1.5"
              >
                Critical Security Detection Alert
              </h2>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close critical alert dialog"
            className="p-1.5 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800/70 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Body Details */}
        <div id="critical-alert-modal-desc" className="p-6 space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
              <div className="text-slate-400 flex items-center gap-1.5">
                <Globe className="w-3.5 h-3.5 text-cyan-400" />
                Affected Website
              </div>
              <div className="text-slate-100 font-semibold mt-1">
                {site ? `${site.name} (${site.domain})` : event.targetDatabase}
              </div>
            </div>

            <div className="rounded-xl border border-rose-500/40 bg-rose-950/25 p-3">
              <div className="text-rose-200/80 flex items-center gap-1.5">
                <Database className="w-3.5 h-3.5 text-rose-400" />
                Targeted Schema / Table
              </div>
              <div className="font-mono text-rose-200 font-semibold mt-1 break-all">
                {affectedTarget}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
              <div className="text-slate-400">Observed Source IP</div>
              <div className="font-mono text-slate-100 mt-1">{event.sourceIp}</div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
              <div className="text-slate-400">Site Session / Device ID</div>
              <div className="font-mono text-slate-100 mt-1 break-all">
                {event.deviceSessionId || 'Not issued on request'}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
              <div className="text-slate-400 flex items-center gap-1.5">
                <Clock className="w-3.5 h-3.5 text-slate-400" />
                Event Timestamp
              </div>
              <div className="text-slate-100 mt-1">
                {new Date(event.timestamp).toLocaleString()}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
              <div className="text-slate-400">Containment Status</div>
              <div className="font-mono text-slate-100 mt-1">
                {containmentState === 'CONTAINED'
                  ? `Contained (${containmentScope === 'network_wide' ? 'Network-wide' : 'Application-level'})`
                  : containmentState === 'PENDING'
                  ? 'Pending verification (Application-level)'
                  : 'Uncontained / Active'}
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-4 space-y-1.5">
            <div className="text-xs font-semibold text-slate-300">Detection Reason</div>
            <p className="text-xs text-slate-200 leading-relaxed">
              {event.detectionReason || event.query}
            </p>
          </div>

          {ackError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-200">
              {ackError}
            </div>
          )}

          {containmentMessage && (
            <div
              className={`rounded-lg border px-3.5 py-2.5 text-xs flex items-start gap-2 ${
                containmentState === 'CONTAINED'
                  ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-100'
                  : 'border-amber-500/50 bg-amber-500/10 text-amber-200'
              }`}
            >
              {containmentState === 'CONTAINED' ? (
                <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              ) : (
                <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              )}
              <span>{containmentMessage}</span>
            </div>
          )}

          {acknowledged && (
            <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2 text-xs text-emerald-200 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>
                Alert acknowledged (status updated to Investigating). The attacked schema/table remains highlighted in Database Schema until resolved.
              </span>
            </div>
          )}
        </div>

        {/* Action Footer */}
        <div className="px-6 py-4 bg-slate-950/90 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={onClose}
            className="px-3.5 py-2 rounded-lg border border-slate-700 text-xs font-medium text-slate-300 hover:bg-slate-800 transition-colors"
          >
            Dismiss dialog
          </button>

          <div className="flex flex-wrap items-center gap-2">
            {(event.siteId || site?.id) && (
              <button
                type="button"
                onClick={handleContainThreat}
                disabled={containmentState === 'PENDING' || containmentState === 'CONTAINED'}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-rose-500/50 bg-rose-600/20 hover:bg-rose-600/35 disabled:opacity-60 text-rose-100 text-xs font-semibold transition-colors"
              >
                <ShieldOff className="w-4 h-4" />
                {containmentState === 'CONTAINED'
                  ? 'Contained (App-level)'
                  : containmentState === 'PENDING'
                  ? 'Verifying block...'
                  : 'Block IP & Revoke Session'}
              </button>
            )}

            <button
              type="button"
              onClick={handleAcknowledge}
              disabled={acknowledging || acknowledged}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-emerald-500/40 bg-emerald-500/15 hover:bg-emerald-500/25 disabled:opacity-60 text-emerald-200 text-xs font-semibold transition-colors"
            >
              <CheckCircle2 className="w-4 h-4" />
              {acknowledged
                ? 'Acknowledged'
                : acknowledging
                ? 'Acknowledging…'
                : 'Acknowledge'}
            </button>

            <button
              type="button"
              onClick={onViewDatabaseSchema}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold transition-colors"
            >
              <Network className="w-4 h-4" />
              View Database Schema
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
