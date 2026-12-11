export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type EventStatus = 'NEW' | 'INVESTIGATING' | 'RESOLVED' | 'FALSE_POSITIVE';

export type EventType =
  | 'DECOY_ACCESS'
  | 'SCHEMA_ENUMERATION'
  | 'SUSPICIOUS_QUERY'
  | 'REPEATED_ACCESS'
  | 'AUTHENTICATION_ANOMALY'
  | 'SYSTEM_EVENT';

export type SiteHealthStatus =
  | 'Not connected'
  | 'Initializing'
  | 'Healthy'
  | 'Degraded'
  | 'Offline'
  | 'Under attack'
  | 'Incident confirmed';

export type TargetConnectionStatus =
  | 'Initializing'
  | 'Online'
  | 'Degraded'
  | 'Offline'
  | 'Unknown';

export type IncidentStatus =
  | 'No Incident'
  | 'Attack Detected'
  | 'Investigation'
  | 'Confirmed'
  | 'Contained'
  | 'Controlled'
  | 'Safe'
  | 'Resolved';

export interface IncidentButtonControls {
  show_confirm_incident: boolean;
  enable_confirm_incident: boolean;
  show_check_integration: boolean;
  enable_check_integration: boolean;
  hide_on_dashboard: boolean;
}

export interface IncidentHistoryEntry {
  id: number;
  incident_id: string;
  from_status: string | null;
  to_status: string;
  action: string;
  actor_user_id: number | null;
  actor_email: string | null;
  note: string | null;
  created_at: string | null;
}

export interface ActiveIncidentSummary {
  id: string | null;
  site_id?: number;
  status: IncidentStatus;
  severity: string | null;
  summary: string | null;
  detected_at: string | null;
  confirmed_at: string | null;
  confirmed_by_email: string | null;
  resolved_at: string | null;
  resolved_by_email: string | null;
  allowed_transitions: IncidentStatus[];
  controls: IncidentButtonControls;
  history?: IncidentHistoryEntry[] | null;
}

export type OnboardingState =
  | 'not_configured'
  | 'key_created'
  | 'awaiting_connection'
  | 'connected'
  | 'connection_error';

export interface ActiveApiKeyInfo {
  id: string;
  key_prefix: string;
  created_at: string;
  last_used_at: string | null;
}

export interface MonitoredSite {
  id: number;
  tenant_id: number;
  name: string;
  description?: string | null;
  url: string;
  domain: string;
  runtime: string;
  runtime_label: string;
  verification_method: 'well_known' | 'dns_txt';
  verification_token: string | null;
  verification_token_expires_at?: string | null;
  verification_record: string;
  verification_value: string | null;
  domain_verified: boolean;
  domain_verified_at: string | null;
  last_verification_error: string | null;
  onboarding_state: OnboardingState;
  health_status: SiteHealthStatus;
  connection_status?: TargetConnectionStatus;
  deployment_confirmed: boolean;
  incident_confirmed: boolean;
  incident_note: string | null;
  active_incident?: ActiveIncidentSummary | null;
  last_heartbeat_at: string | null;
  last_event_at: string | null;
  last_error: string | null;
  heartbeat_interval_seconds: number;
  schema_scan_authorized: boolean;
  schema_scan_authorized_at: string | null;
  schema_scan_interval_seconds: number;
  last_schema_scan_at: string | null;
  last_schema_fingerprint: string | null;
  last_schema_error: string | null;
  is_authorized_demo_lab: boolean;
  demo_test_base_url: string | null;
  active_key: ActiveApiKeyInfo | null;
  created_at: string;
}

export interface SecurityEvent {
  id: string;
  timestamp: string;
  relativeTime: string;
  sourceIp: string;
  targetDatabase: string;
  eventType: string;
  query: string;
  severity: SeverityLevel;
  isNew?: boolean;
  username?: string;
  schemaName?: string;
  tableName?: string;
  detectionReason?: string;
  eventStatus?: EventStatus;
  responseAction?: string;
  attackVector?: string;
  siteId?: number | null;
  sourceType?: string;
  httpMethod?: string | null;
  requestPath?: string | null;
  statusCode?: number | null;
  userAgent?: string | null;
  deviceSessionId?: string | null;
  alertId?: string | null;
  isAuthorizedTest?: boolean;
  containmentStatus?: string;
  containmentScope?: string | null;
  containmentVerified?: boolean;
}

export interface MetricCardData {
  id: string;
  title: string;
  value: number | string;
  delta?: string;
  deltaType?: 'increase' | 'decrease' | 'neutral';
  description?: string;
  statusColor?: string;
}

export interface AlertTimeSeriesPoint {
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface SourceBreakdownPoint {
  source: string;
  events_count: number;
  high_or_critical: number;
  other_events: number;
}

export interface DatabaseEventComparison {
  database: string;
  eventsCount: number;
  decoyAlerts: number;
  normalTraffic: number;
}

export type NavigationTab =
  | 'dashboard'
  | 'database-schema'
  | 'targets'
  | 'schema-intelligence'
  | 'deception'
  | 'alerts'
  | 'events'
  | 'monitoring'
  | 'users'
  | 'settings';

export interface SiteSchemaColumn {
  name: string;
  data_type: string;
  nullable: boolean;
  is_primary_key: boolean;
}

export interface SiteSchemaForeignKey {
  constraint_name?: string | null;
  source_schema: string;
  source_table: string;
  source_column: string;
  target_schema: string;
  target_table: string;
  target_column: string;
}

export interface SiteSchemaTable {
  schema_name: string;
  table_name: string;
  columns: SiteSchemaColumn[];
  foreign_keys: SiteSchemaForeignKey[];
}

export interface SiteSchemaGroup {
  schema_name: string;
  tables: SiteSchemaTable[];
}

export interface SiteSchemaSnapshotData {
  id: number;
  schema_kind?: 'real' | 'decoy';
  engine: string;
  database_name: string;
  schema_fingerprint: string;
  schemas: SiteSchemaGroup[];
  total_tables: number;
  total_relationships: number;
  scanned_at: string;
}

export interface ActiveAttackTarget {
  event_id: string;
  alert_id?: string | null;
  schema_name: string;
  table_name: string | null;
  schema_kind?: 'real' | 'decoy';
  severity: SeverityLevel;
  event_type: EventType;
  status: EventStatus;
  source_ip?: string | null;
  device_session_id?: string | null;
  containment_status?: string;
  containment_verified?: boolean;
  timestamp: string | null;
  detection_reason: string | null;
  is_authorized_test: boolean;
}

export interface SiteDatabaseSchemaResponse {
  site: MonitoredSite;
  snapshot: SiteSchemaSnapshotData | null;
  real_snapshot?: SiteSchemaSnapshotData | null;
  decoy_snapshot?: SiteSchemaSnapshotData | null;
  active_attack_targets: ActiveAttackTarget[];
}
