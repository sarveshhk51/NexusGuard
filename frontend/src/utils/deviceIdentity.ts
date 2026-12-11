import { apiFetch } from './apiConfig';

const BROWSER_DEVICE_ID_KEY = 'nexusguard_device_id';
const UUID_V4_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type IpClassification = 'public' | 'private' | 'unknown';
export type DeviceOnlineStatus = 'online' | 'offline' | 'revoked';

export interface ClientIdentityInfo {
  observed_ip: string | null;
  ip_type: IpClassification;
  public_ip: string | null;
  private_ip: string | null;
  proxy_verified: boolean;
  source_header?: string | null;
  device_type: string;
  operating_system: string;
  browser: string;
  server_time?: string;
}

export interface RegisteredDeviceItem {
  device_id: string;
  user_id?: number | null;
  target_id?: number | null;
  device_name: string;
  device_type: string;
  operating_system: string;
  browser: string;
  first_seen: string | null;
  last_seen: string | null;
  last_heartbeat_at: string | null;
  status: DeviceOnlineStatus;
  registration_source: string;
  latest_ip: string | null;
  latest_ip_type: IpClassification;
  public_ip?: string | null;
  private_ip?: string | null;
  revoked_at: string | null;
  revoked_reason?: string | null;
}

export interface IPObservationItem {
  observation_id: string;
  device_id: string | null;
  user_id: number | null;
  target_id: number | null;
  observed_ip: string | null;
  ip_type: IpClassification;
  observed_at: string | null;
  associated_event_id: number | null;
  source_context: string;
}

export interface DeviceActivityResponse {
  device: RegisteredDeviceItem;
  ip_observations: IPObservationItem[];
  security_events: Array<{
    id: number;
    timestamp: string | null;
    event_type: string;
    severity: string;
    source_ip: string;
    request_path?: string | null;
    status: string;
    detection_reason?: string | null;
  }>;
}

function generateUuidV4(): string | null {
  if (typeof window === 'undefined') return null;
  if (window.crypto && typeof window.crypto.randomUUID === 'function') {
    return window.crypto.randomUUID();
  }
  if (window.crypto && typeof window.crypto.getRandomValues === 'function') {
    const bytes = new Uint8Array(16);
    window.crypto.getRandomValues(bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }
  return null;
}

/**
 * Return the persisted random UUIDv4 browser installation identifier, creating it once if absent.
 * This is a random installation UUID (not a hardware fingerprint).
 */
export function ensureBrowserDeviceId(): string | null {
  if (typeof window === 'undefined') return null;
  try {
    const existing = window.localStorage.getItem(BROWSER_DEVICE_ID_KEY);
    if (existing && UUID_V4_PATTERN.test(existing)) {
      return existing;
    }
    const created = generateUuidV4();
    if (created) {
      window.localStorage.setItem(BROWSER_DEVICE_ID_KEY, created);
      return created;
    }
  } catch {
    // Fallback ephemeral UUID in restricted storage environments
    return generateUuidV4();
  }
  return null;
}

export async function fetchClientIdentity(): Promise<ClientIdentityInfo | null> {
  const res = await apiFetch('/api/devices/client-identity', { deduplicate: false });
  if (!res.ok) return null;
  return res.json();
}

export async function registerCurrentDevice(params?: {
  device_id?: string | null;
  target_id?: number | null;
  device_name?: string;
}): Promise<{ is_new_device: boolean; device: RegisteredDeviceItem } | { revoked: true; detail: string } | null> {
  const deviceId = params?.device_id ?? ensureBrowserDeviceId();
  if (!deviceId) return null;
  const res = await apiFetch('/api/devices/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      device_id: deviceId,
      target_id: params?.target_id ?? null,
      device_name: params?.device_name || 'NexusGuard SOC Browser',
      registration_source: 'main_dashboard',
    }),
  });
  if (res.status === 403) {
    const body = await res.json().catch(() => ({}));
    return { revoked: true, detail: body.detail || 'This device identifier has been revoked.' };
  }
  if (!res.ok) return null;
  return res.json();
}

export async function sendCurrentDeviceHeartbeat(params?: {
  device_id?: string | null;
  target_id?: number | null;
}): Promise<{ status: string; ip_changed: boolean; device: RegisteredDeviceItem } | { revoked: true; detail: string } | null> {
  const deviceId = params?.device_id ?? ensureBrowserDeviceId();
  if (!deviceId) return null;
  const res = await apiFetch('/api/devices/heartbeat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      device_id: deviceId,
      target_id: params?.target_id ?? null,
    }),
  });
  if (res.status === 403) {
    const body = await res.json().catch(() => ({}));
    return { revoked: true, detail: body.detail || 'This device identifier has been revoked.' };
  }
  if (!res.ok) return null;
  return res.json();
}

export async function fetchRegisteredDevices(params?: {
  targetId?: number | null;
  status?: string;
}): Promise<RegisteredDeviceItem[]> {
  const qs = new URLSearchParams();
  if (params?.targetId) qs.set('target_id', String(params.targetId));
  if (params?.status) qs.set('status', params.status);
  const query = qs.toString();
  const res = await apiFetch(`/api/devices${query ? `?${query}` : ''}`, { deduplicate: false });
  if (!res.ok) return [];
  const data = await res.json().catch(() => ({}));
  return Array.isArray(data.devices) ? data.devices : [];
}

export async function fetchIpObservations(params?: {
  deviceId?: string;
  targetId?: number | null;
  limit?: number;
}): Promise<IPObservationItem[]> {
  const qs = new URLSearchParams();
  if (params?.deviceId) qs.set('device_id', params.deviceId);
  if (params?.targetId) qs.set('target_id', String(params.targetId));
  if (params?.limit) qs.set('limit', String(params.limit));
  const query = qs.toString();
  const res = await apiFetch(`/api/devices/ip-observations${query ? `?${query}` : ''}`, {
    deduplicate: false,
  });
  if (!res.ok) return [];
  const data = await res.json().catch(() => ({}));
  return Array.isArray(data.observations) ? data.observations : [];
}

export async function fetchDeviceActivity(deviceId: string): Promise<DeviceActivityResponse | null> {
  const res = await apiFetch(`/api/devices/${encodeURIComponent(deviceId)}/activity`, {
    deduplicate: false,
  });
  if (!res.ok) return null;
  return res.json();
}

export async function revokeRegisteredDevice(deviceId: string): Promise<RegisteredDeviceItem | null> {
  const res = await apiFetch(`/api/devices/${encodeURIComponent(deviceId)}/revoke`, {
    method: 'POST',
  });
  if (!res.ok) return null;
  const data = await res.json().catch(() => ({}));
  return data.device || null;
}

export async function reenrollRegisteredDevice(deviceId: string): Promise<RegisteredDeviceItem | null> {
  const res = await apiFetch(`/api/devices/${encodeURIComponent(deviceId)}/re-enroll`, {
    method: 'POST',
  });
  if (!res.ok) return null;
  const data = await res.json().catch(() => ({}));
  return data.device || null;
}
