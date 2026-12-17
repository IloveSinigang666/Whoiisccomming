import type { FlowEvent } from './types'

const API = (import.meta as any).env?.VITE_API_URL ?? 'http://localhost:8000'

export type FirewallAction = 'block' | 'block24' | 'ratelimit' | 'allow'

export async function firewallAction(action: FirewallAction, ip: string, ttlMinutes = 0): Promise<boolean> {
  try {
    const res = await fetch(`${API}/api/firewall`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action, ip, ttl: ttlMinutes }),
    })
    return res.ok
  } catch {
    return false // API not running — caller applies optimistic state
  }
}

// ---- PTR hostnames (server-side cached reverse DNS) ----

export async function fetchResolve(ips: string[]): Promise<Record<string, string> | null> {
  if (!ips.length) return {}
  try {
    const res = await fetch(`${API}/api/resolve?ips=${encodeURIComponent(ips.join(','))}`)
    if (!res.ok) return null
    return (await res.json()) as Record<string, string>
  } catch {
    return null
  }
}

// ---- data retention ----

export interface RetentionInfo {
  days: number
  mode: 'none' | 'policy' | 'delete'
}

export async function fetchRetention(): Promise<RetentionInfo | null> {
  try {
    const res = await fetch(`${API}/api/retention`)
    if (!res.ok) return null
    return (await res.json()) as RetentionInfo
  } catch {
    return null
  }
}

export async function setRetention(days: number): Promise<RetentionInfo | null> {
  try {
    const res = await fetch(`${API}/api/retention?days=${days}`, { method: 'POST' })
    if (!res.ok) return null
    return (await res.json()) as RetentionInfo
  } catch {
    return null
  }
}

// ---- flows / stats ----

export interface StatsSnapshot {
  activeFlows: number
  flowTrend: string
  trafficGb: number
  threats: number
  countries: number
  bySource?: Record<string, { activeFlows: number; bytes24h?: number }>
  baseline?: { avgMb: number; nowMb: number; ratio: number; flag: boolean }
}

export async function fetchStats(): Promise<StatsSnapshot | null> {
  try {
    const res = await fetch(`${API}/api/stats`)
    return res.ok ? await res.json() : null
  } catch {
    return null
  }
}

export async function fetchHealth(): Promise<{ ok: boolean; mode: string } | null> {
  try {
    const res = await fetch(`${API}/health`)
    return res.ok ? await res.json() : null
  } catch {
    return null
  }
}

// ---- history (TimescaleDB-backed; null = unavailable) ----

export interface HistoryBucket {
  t: string
  flows: number
  attacks: number
  susp: number
  bytes: number
}

export async function fetchHistory(minutes: number, bucket: string): Promise<HistoryBucket[] | null> {
  try {
    const res = await fetch(`${API}/api/history?minutes=${minutes}&bucket=${encodeURIComponent(bucket)}`)
    if (!res.ok) return null
    const data = await res.json()
    return (data.buckets ?? []) as HistoryBucket[]
  } catch {
    return null
  }
}

export interface TopSource {
  src_country: string
  events: number
  bytes: number
}

export async function fetchTopSources(minutes: number): Promise<TopSource[] | null> {
  try {
    const res = await fetch(`${API}/api/history/top-sources?minutes=${minutes}`)
    if (!res.ok) return null
    const data = await res.json()
    return (data.sources ?? []) as TopSource[]
  } catch {
    return null
  }
}

export interface ThreatRecord {
  ts: string
  kind: string
  severity: string
  src: string
  src_country: string
  descr: string
}

export async function fetchThreatHistory(limit = 50): Promise<ThreatRecord[] | null> {
  try {
    const res = await fetch(`${API}/api/threats/recent?limit=${limit}`)
    if (!res.ok) return null
    const data = await res.json()
    return (data.threats ?? []) as ThreatRecord[]
  } catch {
    return null
  }
}

// ---- host data (real WAN IP, system, devices) ----

export interface DeviceRecord {
  ip: string
  mac: string
  vendor: string
  lastSeen: number
  online: boolean
}

export interface SystemInfo {
  hostname: string
  cpuPercent: number
  memPercent: number
  memTotalGb: number
  ts: number
  online: boolean
  lastSeenAge?: number
}

export async function fetchWan(): Promise<{ ip: string; mode: string; lat?: number; lon?: number } | null> {
  try {
    const res = await fetch(`${API}/api/wan`)
    return res.ok ? await res.json() : null
  } catch {
    return null
  }
}

export async function setWan(ip: string): Promise<boolean> {
  try {
    const res = await fetch(`${API}/api/wan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip }),
    })
    return res.ok
  } catch {
    return false
  }
}

/** Push the manual home position to the API so its RTT geo-plausibility check
 *  uses the same vantage point as the map marker. Fire-and-forget friendly. */
export async function setWanGeo(lat: number, lon: number): Promise<boolean> {
  try {
    const res = await fetch(`${API}/api/wan/geo`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ lat, lon }),
    })
    return res.ok
  } catch {
    return false
  }
}

/** Deep inspect: queue a user-approved ICMP probe burst (collected by the
 *  Windows collector), then poll for the measurements. */
export async function requestDeepInspect(ip: string): Promise<{ ok: boolean; message: string } | null> {
  try {
    const res = await fetch(`${API}/api/deep-inspect/request`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip }),
    })
    if (!res.ok) return null
    return await res.json()
  } catch {
    return null
  }
}

export interface DeepInspectResult {
  ip: string
  minRttMs: number
  maxKm: number
  hops: { ip: string; ptr?: string; rttMs: number }[]
  landmarks: { name: string; ip: string; rttMs: number }[]
  verdict: string
  ts: number
}

export async function fetchDeepInspect(ip: string): Promise<DeepInspectResult | null> {
  try {
    const res = await fetch(`${API}/api/deep-inspect/${encodeURIComponent(ip)}`)
    if (!res.ok) return null
    const data = await res.json()
    return (data.result as DeepInspectResult) ?? null
  } catch {
    return null
  }
}

export async function fetchSystem(): Promise<SystemInfo | null> {
  try {
    const res = await fetch(`${API}/api/system`)
    return res.ok ? await res.json() : null
  } catch {
    return null
  }
}

export async function fetchDevices(): Promise<DeviceRecord[] | null> {
  try {
    const res = await fetch(`${API}/api/devices`)
    if (!res.ok) return null
    const data = await res.json()
    return (data.devices ?? []) as DeviceRecord[]
  } catch {
    return null
  }
}

// ---- Servers & IP Intel + Overview ----

export interface ServerRecord {
  ip: string
  name: string
  online: boolean
  flows60s: number
  bytes24h: number
  lastSeen: number
  lat: number | null
  lon: number | null
}

export async function fetchServerRegistry(): Promise<ServerRecord[] | null> {
  try {
    const res = await fetch(`${API}/api/servers`)
    if (!res.ok) return null
    const data = await res.json()
    return (data.servers ?? []) as ServerRecord[]
  } catch {
    return null
  }
}

export async function addServer(ip: string, name: string): Promise<boolean> {
  try {
    const res = await fetch(`${API}/api/servers`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip, name }),
    })
    return res.ok
  } catch {
    return false
  }
}

export async function removeServer(ip: string): Promise<boolean> {
  try {
    const res = await fetch(`${API}/api/servers/${ip}`, { method: 'DELETE' })
    return res.ok
  } catch {
    return false
  }
}

export interface IpIntelResult {
  ip: string
  geo: {
    country: string
    countryCode: string
    city: string
    isp: string
    as: string
    lat: number
    lon: number
  }
  knownBad: boolean
  probe: {
    ports: { port: number; open: boolean; ms: number | null }[]
    latencyMs: number | null
  }
  relationship: {
    flows: number
    bytes: number
    firstSeen: string | null
    lastSeen: string | null
    byDir: Record<string, { flows: number; bytes: number }>
    topPorts: { port: number; events: number; bytes: number }[]
  }
}

export async function fetchIpIntel(ip: string): Promise<IpIntelResult | null> {
  try {
    const res = await fetch(`${API}/api/ipintel`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip }),
    })
    if (!res.ok) return null
    const data = await res.json()
    if (data.error) return null
    return data as IpIntelResult
  } catch {
    return null
  }
}

export interface OverviewData {
  flowsPerMinReal: number
  inPerMin: number
  outPerMin: number
  devicesOnline: number
  threatsToday: number
  beaconsToday?: number
  reportsRows: number
  servers: number
  sensorsOnline: number
  cpu: number | null
  mem: number | null
}

export async function fetchOverview(): Promise<OverviewData | null> {
  try {
    const res = await fetch(`${API}/api/overview`)
    return res.ok ? await res.json() : null
  } catch {
    return null
  }
}

export interface SensorRecord {
  id: string
  source: string
  flows: number
  lastSeen: number
  online: boolean
}

export async function fetchSensors(): Promise<SensorRecord[] | null> {
  try {
    const res = await fetch(`${API}/api/fleet`)
    if (!res.ok) return null
    const data = await res.json()
    return (data.sensors ?? []) as SensorRecord[]
  } catch {
    return null
  }
}

// ---- Batch 3: replay, watchlist, quarantine ----

export interface ReplayFlow {
  id: string
  src: string
  srcCountry: string
  port: number
  vol: number
  type: string
  ts: number
  lat: number
  lon: number
  source: string
  dir: string
}

export async function fetchReplay(minutes: number, limit = 3000): Promise<ReplayFlow[] | null> {
  try {
    const res = await fetch(`${API}/api/replay?minutes=${minutes}&limit=${limit}`)
    if (!res.ok) return null
    const data = await res.json()
    return (data.flows ?? []) as ReplayFlow[]
  } catch {
    return null
  }
}

export interface WatchlistRow {
  ip: string
  flows: number
  bytes: number
  lastSeen: string | null
  knownBad: boolean
}

export async function fetchWatchlistStats(ips: string[]): Promise<WatchlistRow[] | null> {
  try {
    const res = await fetch(`${API}/api/watchlist`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ips }),
    })
    if (!res.ok) return null
    const data = await res.json()
    return (data.rows ?? []) as WatchlistRow[]
  } catch {
    return null
  }
}

export async function setQuarantine(on: boolean): Promise<boolean> {
  try {
    const res = await fetch(`${API}/api/firewall/quarantine`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ on }),
    })
    return res.ok
  } catch {
    return false
  }
}

// ---- R6 alerts + R8 protocols ----

export interface AlertRecord {
  kind: string
  msg: string
  severity: string
  ts: number
}

export async function fetchAlerts(): Promise<AlertRecord[] | null> {
  try {
    const res = await fetch(`${API}/api/alerts`)
    if (!res.ok) return null
    const data = await res.json()
    return (data.alerts ?? []) as AlertRecord[]
  } catch {
    return null
  }
}

export interface ProtocolRow {
  proto: string
  flows: number
  bytes: number
}

export async function fetchProtocols(minutes = 1440): Promise<ProtocolRow[] | null> {
  try {
    const res = await fetch(`${API}/api/protocols?minutes=${minutes}`)
    if (!res.ok) return null
    const data = await res.json()
    return (data.protocols ?? []) as ProtocolRow[]
  } catch {
    return null
  }
}
