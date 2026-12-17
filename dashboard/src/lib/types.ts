export type FlowType = 'normal' | 'susp' | 'attack'
export type MapView = 'global' | 'mynet'
export type MapMode = 'arcs' | 'lines'

export interface FlowEvent {
  id: string
  src: string
  srcCountry: string
  port: number
  srcPort?: number
  vol: number
  type: FlowType
  ts: number
  lat: number
  lon: number
  source?: 'sim' | 'agent' | 'agent-win' | 'honeypot'
  dir?: 'in' | 'out'
  proto?: 'tcp' | 'udp' | 'other'
  sensor?: string
  knownBad?: boolean
  probe?: boolean
  isp?: string   // network owner (enrichment)
  asn?: string   // AS number + org (enrichment)
  proc?: string  // owning process name (Windows collector, outbound)
  domain?: string // DNS/SNI domain seen for this remote
  pkts?: number  // real packet count in the export window (0 = unknown)
  rttMs?: number  // real measured RTT (ICMP echo), -1 unknown
  geoPlausible?: boolean | null // false = claimed geo violates measured RTT (rendered dashed)
  geoConfidence?: string // high | med | low — provider consensus ("low" = dashed)
  geoSource?: string // geofeed | rdns-pop — authoritative position refinement
}

export interface ThreatEvent {
  id: string
  kind: string
  desc: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  src: string       // remote endpoint; for dir 'out' this is the DESTINATION
  srcCountry: string
  ts: number
  dir?: string      // 'out' = traffic your host sent (Data Exfil) — src is the destination
  host?: string     // your public IP at alert time (outbound detections, when known)
}

export interface DeviceEvent {
  id: string
  name: string
  ip: string
  kbPerSec?: number // deprecated: rate isn't measured per device; kept optional
  ts?: number
}

export interface StatsSnapshot {
  activeFlows: number
  flowTrend: string
  trafficGb: number
  threats: number
  countries: number
  bySource?: Record<string, { activeFlows: number; bytes24h?: number }>
  baseline?: { avgMb: number; nowMb: number; ratio: number; flag: boolean }
}

export interface DeviceRecord {
  ip: string
  mac: string
  vendor: string
  lastSeen: number
  online: boolean
  firstSeen?: number
  new?: boolean
}

export interface SystemInfo {
  hostname: string
  cpuPercent: number
  memPercent: number
  memTotalGb: number
  ts: number
  online: boolean
  lastSeenAge?: number // seconds since last collector heartbeat
}

export type ActionStatus = 'watching' | 'blocked' | 'blocked24' | 'ratelimit' | 'allowed'

export interface ActionEntry {
  ip: string
  type: FlowType
  port: number
  country: string
  attacks: number
  status: ActionStatus
  firstSeen: number
}

export interface AlertEvent {
  kind: string
  msg: string
  severity: string
  ts: number
}