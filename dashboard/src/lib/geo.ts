import type { MapView } from './types'
import { bus } from './bus'

export const HOME: [number, number] = [14.5995, 120.9842] // Manila, PH

// Manual home override (lat/lon). IP geolocation only resolves to the ISP's
// registered city (often hundreds of km off), so the user can pin the real
// home position in Settings. Stored in localStorage, emitted on the bus so
// the map moves the marker + arc origin live.
const HOME_KEY = 'wic-home-override'

export function getHomeOverride(): [number, number] | null {
  try {
    const raw = localStorage.getItem(HOME_KEY)
    if (!raw) return null
    const [lat, lon] = JSON.parse(raw)
    if (typeof lat === 'number' && typeof lon === 'number'
        && Math.abs(lat) <= 90 && Math.abs(lon) <= 180) return [lat, lon]
  } catch { /* private mode */ }
  return null
}

export function setHomeOverride(pos: [number, number] | null) {
  try {
    if (pos) localStorage.setItem(HOME_KEY, JSON.stringify(pos))
    else localStorage.removeItem(HOME_KEY)
  } catch { /* private mode */ }
  bus.emit<[number, number] | null>('homePos', pos)
}

/** Effective home position: manual override wins, else the Manila fallback
 *  (the map then refines to the WAN IP's geo via /api/wan polling). */
export function getHomePosition(): [number, number] {
  return getHomeOverride() ?? HOME
}

/** Precise home position via the browser's W3C Geolocation API (GPS/WiFi
 *  triangulation, consent-based). Returns null on denial/unsupported/timeout. */export function requestPreciseHome(): Promise<{ pos: [number, number]; accuracyM: number } | null> {
  return new Promise(resolve => {
    if (typeof navigator === 'undefined' || !navigator.geolocation) return resolve(null)
    navigator.geolocation.getCurrentPosition(
      p => resolve({ pos: [p.coords.latitude, p.coords.longitude], accuracyM: p.coords.accuracy }),
      () => resolve(null),
      { enableHighAccuracy: true, timeout: 12000, maximumAge: 0 },
    )
  })
}

/** Public anycast resolvers — anycast means these IPs have NO single location;
 *  the nearest POP answers. Geo DBs print the operator's registration city
 *  (e.g. 1.1.1.1 → APNIC HQ, Brisbane), which draws provably false arcs.
 *  Same precedent as XX-geo: tables-only, not drawn on the map. */export const ANYCAST_RESOLVERS: ReadonlySet<string> = new Set([
  '1.1.1.1', '1.0.0.1',        // Cloudflare DNS
  '8.8.8.8', '8.8.4.4',        // Google DNS
  '9.9.9.9', '149.112.112.112', // Quad9
  '208.67.222.222', '208.67.220.220', // OpenDNS
])

/** The drawn position is approximate: either the RTT physics check flagged the
 *  claimed geo as impossible (geoPlausible === false), or the geo providers
 *  disagreed on the country (geoConfidence "low"). Rendered as a dashed arc /
 *  ≈geo marker — we flag, we never re-invent coordinates. */
export function isGeoApprox(f: { geoPlausible?: boolean | null; geoConfidence?: string }): boolean {
  return f.geoPlausible === false || f.geoConfidence === 'low'
}

/** Great-circle distance in km (haversine, R = 6371). */
export function haversineKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const p1 = (lat1 * Math.PI) / 180, p2 = (lat2 * Math.PI) / 180
  const dp = p2 - p1
  const dl = ((lon2 - lon1) * Math.PI) / 180
  const a = Math.sin(dp / 2) ** 2 + Math.cos(p1) * Math.cos(p2) * Math.sin(dl / 2) ** 2
  return 6371 * 2 * Math.asin(Math.sqrt(a))
}

/** Point at fraction `frac` along the great circle from a to b (slerp).
 *  Used to cut RTT-impossible arcs at the measured reach: the stub endpoint
 *  is the constraint boundary (distance the RTT allows), never a location. */
export function interpolateGeo(a: [number, number], b: [number, number], frac: number): [number, number] {
  if (frac >= 1) return [b[0], b[1]]
  if (frac <= 0) return [a[0], a[1]]
  const rad = Math.PI / 180
  const φ1 = a[0] * rad, λ1 = a[1] * rad, φ2 = b[0] * rad, λ2 = b[1] * rad
  const d = 2 * Math.asin(Math.sqrt(
    Math.sin((φ2 - φ1) / 2) ** 2 + Math.cos(φ1) * Math.cos(φ2) * Math.sin((λ2 - λ1) / 2) ** 2,
  ))
  if (d < 1e-9) return [b[0], b[1]]
  const A = Math.sin((1 - frac) * d) / Math.sin(d)
  const B = Math.sin(frac * d) / Math.sin(d)
  const x = A * Math.cos(φ1) * Math.cos(λ1) + B * Math.cos(φ2) * Math.cos(λ2)
  const y = A * Math.cos(φ1) * Math.sin(λ1) + B * Math.cos(φ2) * Math.sin(λ2)
  const z = A * Math.sin(φ1) + B * Math.sin(φ2)
  return [Math.atan2(z, Math.sqrt(x * x + y * y)) / rad, Math.atan2(y, x) / rad]
}

/** code -> [lat, lon, flag, name] */
export const COUNTRIES: Record<string, [number, number, string, string]> = {
  US: [37.09, -95.71, '🇺🇸', 'United States'],
  CN: [35.86, 104.19, '🇨🇳', 'China'],
  JP: [36.20, 138.25, '🇯🇵', 'Japan'],
  RU: [61.52, 105.31, '🇷🇺', 'Russia'],
  DE: [51.16, 10.45, '🇩🇪', 'Germany'],
  SG: [1.35, 103.81, '🇸🇬', 'Singapore'],
  AU: [-25.27, 133.77, '🇦🇺', 'Australia'],
  GB: [55.37, -3.43, '🇬🇧', 'United Kingdom'],
  KR: [35.90, 127.76, '🇰🇷', 'South Korea'],
  IN: [20.59, 78.96, '🇮🇳', 'India'],
  BR: [-14.23, -51.92, '🇧🇷', 'Brazil'],
  VN: [14.05, 108.27, '🇻🇳', 'Vietnam'],
  NL: [52.13, 5.29, '🇳🇱', 'Netherlands'],
  CA: [56.13, -106.34, '🇨🇦', 'Canada'],
}

export const PORTS: Record<number, string> = {
  22: 'SSH', 53: 'DNS', 80: 'HTTP', 443: 'HTTPS',
  3306: 'MySQL', 3389: 'RDP', 8080: 'HTTP',
}

export const MYNET_CENTER: [number, number] = [20, 110]
export const GLOBAL_CENTER: [number, number] = [25, 110]

export function countryFlag(code: string): string {
  return COUNTRIES[code]?.[2] ?? '🌐'
}
export function countryName(code: string): string {
  return COUNTRIES[code]?.[3] ?? 'Unknown'
}
export function viewCenter(v: MapView): [number, number] {
  return v === 'mynet' ? MYNET_CENTER : GLOBAL_CENTER
}
