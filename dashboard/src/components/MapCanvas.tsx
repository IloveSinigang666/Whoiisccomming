import { useEffect, useRef, useState } from 'react'
import L from 'leaflet'
import { bus } from '../lib/bus'
import { getHomePosition, getHomeOverride, ANYCAST_RESOLVERS, isGeoApprox, haversineKm, interpolateGeo, viewCenter, countryFlag, COUNTRIES } from '../lib/geo'
import type { FlowEvent, MapView, MapMode } from '../lib/types'

interface Props {
  view: MapView
  mode: MapMode
}

const COLORS: Record<string, string> = {
  attack: '#ef4444',
  susp: '#eab308',
  normal: '#d4d4d8',
}

function isPrivateIP(ip: string): boolean {
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4) return true
  if (parts[0] === 10) return true
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true
  if (parts[0] === 192 && parts[1] === 168) return true
  if (parts[0] === 169 && parts[1] === 254) return true
  if (parts[0] === 127) return true
  return false
}

const PROVIDERS = [
  { id: 'esri', url: 'https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}', label: 'TILES OK' },
  { id: 'osm', url: 'https://tile.openstreetmap.org/{z}/{x}/{y}.png', label: 'FALLBACK TILES' },
  { id: 'none', url: '', label: 'OFFLINE MODE' },
]

// ---- quadratic bezier in screen space ----

type Pt = { x: number; y: number }

function bez(p0: Pt, p1: Pt, p2: Pt, t: number): Pt {
  const a = (1 - t) * (1 - t)
  const b = 2 * (1 - t) * t
  const c = t * t
  return { x: a * p0.x + b * p1.x + c * p2.x, y: a * p0.y + b * p1.y + c * p2.y }
}

// sub-segment of a quadratic via de Casteljau — control points for [t0,t1]
function qseg(p0: Pt, p1: Pt, p2: Pt, t0: number, t1: number): [Pt, Pt, Pt] {
  if (t0 <= 0 && t1 >= 1) return [p0, p1, p2]
  const q0 = bez(p0, p1, p2, t0)
  const q2 = bez(p0, p1, p2, t1)
  const m01 = { x: p0.x + (p1.x - p0.x) * t0, y: p0.y + (p1.y - p0.y) * t0 }
  const m12 = { x: p1.x + (p2.x - p1.x) * t0, y: p1.y + (p2.y - p1.y) * t0 }
  const u = t1 >= 1 ? 1 : (t1 - t0) / (1 - t0)
  const q1 = { x: q0.x + (m12.x - q0.x) * u, y: q0.y + (m12.y - q0.y) * u }
  return [q0, q1, q2]
}

// one animated arc (drawn on the 2D canvas overlay — no SVG nodes, nothing to leak)
interface Arc {
  from: [number, number] // lat/lng
  to: [number, number]
  color: string
  weight: number
  dashed?: boolean // geo flagged implausible (RTT physics) — approximate, not false
  t0: number // performance.now start
  dur: number // ms
  inbound: boolean
  ip: string
  port: number
  country: string
  title: string
  rippleAt: number | null // perf.now when the head landed (remote ripple)
}

function MapInner(props: { view: MapView; mode: MapMode }) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const elRef = useRef<HTMLDivElement>(null)
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const mapRef = useRef<L.Map | null>(null)
  const threatLayer = useRef<L.LayerGroup | null>(null)
  const bubbleLayer = useRef<L.LayerGroup | null>(null)
  const homeMarkerRef = useRef<L.Marker | null>(null)
  const homePos = useRef<[number, number]>(getHomePosition())
  // last WAN-derived position, used when the manual override is cleared
  const wanPosRef = useRef<[number, number] | null>(null)
  const viewRef = useRef(props.view)
  const modeRef = useRef(props.mode)
  const [status, setStatus] = useState('TILES OK')

  viewRef.current = props.view
  modeRef.current = props.mode

  useEffect(() => {
    if (!elRef.current || mapRef.current) return
    const map = L.map(elRef.current, {
      center: viewCenter(props.view),
      zoom: 3,
      minZoom: 2,
      maxZoom: 12,
      worldCopyJump: true,
      zoomControl: true,
      attributionControl: false,
    })
    mapRef.current = map
    ;(window as any).__wcMap = map // diagnostics: arc/marker alignment checks
    bubbleLayer.current = L.layerGroup().addTo(map)
    threatLayer.current = L.layerGroup().addTo(map)
    const homeMk = L.marker(getHomePosition(), {
      icon: L.divIcon({ className: '', html: '<div class="mk mk-home" style="width:13px;height:13px"></div>', iconSize: [13, 13], iconAnchor: [6, 6] }),
    }).bindPopup('<b>Home Network</b>').addTo(map)
    homeMarkerRef.current = homeMk

    let providerIdx = 0
    let errors = 0
    let tileLayer: L.TileLayer | null = null
    const useProvider = (idx: number) => {
      providerIdx = idx
      errors = 0
      if (tileLayer) map.removeLayer(tileLayer)
      const p = PROVIDERS[idx]
      if (p.url) {
        tileLayer = L.tileLayer(p.url, { maxZoom: 19, className: p.id === 'osm' ? 'map-fallback-osm' : '' })
        tileLayer.on('tileerror', () => {
          errors++
          if (errors >= 8 && providerIdx < PROVIDERS.length - 1) useProvider(providerIdx + 1)
        })
        tileLayer.addTo(map)
      } else if (wrapRef.current) {
        wrapRef.current.classList.add('map-offline')
      }
      setStatus(p.label)
    }
    useProvider(0)

    return () => { map.remove(); mapRef.current = null }
  }, [])

  useEffect(() => {
    const map = mapRef.current
    if (!map) return
    threatLayer.current?.clearLayers()
    bubbleLayer.current?.clearLayers()
    arcsRef.current.length = 0
    bubblesRef.current.clear()
    map.setView(viewCenter(props.view), 3)
  }, [props.view])

  // ---- canvas arc engine (refs: one instance shared by all effects) ----
  const arcsRef = useRef<Arc[]>([])
  const bubblesRef = useRef(new Map<string, { lat: number; lon: number; code: string; bytes: number; atk: number; t: number }>())

  useEffect(() => {
    const canvas = canvasRef.current
    const map = mapRef.current
    if (!canvas || !map) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return
    const arcs = arcsRef.current
    const bubbles = bubblesRef.current

    // DPR-aware sizing that tracks the wrap
    let cssW = 0, cssH = 0
    const resize = () => {
      const wrap = wrapRef.current
      if (!wrap) return
      const r = wrap.getBoundingClientRect()
      const dpr = Math.min(2, window.devicePixelRatio || 1)
      cssW = r.width; cssH = r.height
      canvas.width = Math.max(1, Math.round(r.width * dpr))
      canvas.height = Math.max(1, Math.round(r.height * dpr))
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    }
    resize()
    const ro = new ResizeObserver(resize)
    if (wrapRef.current) ro.observe(wrapRef.current)
    map.on('resize', resize)

    // rolling per-endpoint volume — mirrors the detector's window logic. A
    // 200MB transfer arrives as HUNDREDS of small rows (2-80KB each); no
    // single row is heavy, so colour must come from the AGGREGATE.
    const agg = new Map<string, { t: number; b: number }[]>()
    const heavyInfo = new Map<string, { until: number; mb: number }>()
    // one arc per remote endpoint while one is still animating (collapses bursts)
    const activeArcs = new Map<string, number>()

    const drawFlow = (f: any) => {
      const v = viewRef.current
      if (v === 'mynet' && f.source === 'sim') return
      if (v === 'mynet' && f.src && isPrivateIP(f.src)) return
      if (!f.lat && !f.lon) return
      // public anycast resolvers have NO single location (nearest POP answers;
      // geo DBs print the operator HQ) — tables-only, same precedent as XX-geo
      if (ANYCAST_RESOLVERS.has(f.src)) return
      if (f.srcCountry === 'XX' && f.source !== 'sim') return
      // rolling per-endpoint aggregation (10s window, detector-mirrored)
      const akey = f.src + '|' + (f.dir === 'out' ? 'out' : 'in')
      const alist = agg.get(akey) ?? []
      alist.push({ t: Date.now(), b: f.vol })
      if (alist.length > 500) alist.shift()
      agg.set(akey, alist)
      const norm = Math.min(1, Math.log10(Math.max(1, f.vol / 1024)) / 4)
      const dur = 2.1 - norm * 1.0
      const inbound = f.dir !== 'out'
      // constraint-based geo check (API): provider disagreement (conf low)
      // renders DASHED at the claimed position — approximate, not false.
      // When the MEASURED RTT proves the claimed location impossible (e.g.
      // "Toronto" at 4 ms), the arc is CUT at the measured maximum reach
      // (rtt × 100 km/ms × 1.6) along the claimed bearing: a dashed stub
      // whose length IS the physics constraint. Bursts stay visible without
      // ever drawing a trajectory into a city we've proven wrong.
      const dashed = isGeoApprox(f)
      let remote: [number, number] = [f.lat, f.lon]
      if (f.geoPlausible === false && f.rttMs > 0) {
        const home = homePos.current
        const claimedKm = haversineKm(home[0], home[1], f.lat, f.lon)
        if (claimedKm > 1) {
          const frac = Math.max(0.05, Math.min(1, (f.rttMs * 100 * 1.6) / claimedKm))
          remote = interpolateGeo(home, [f.lat, f.lon], frac)
        }
      }
      const from: [number, number] = inbound ? remote : homePos.current
      const to: [number, number] = inbound ? homePos.current : remote
      // red = attack OR aggregate-heavy endpoint (>=2MB per 10s window —
      // home-link scale: above the detector's 1MB medium spike, below its
      // 4MB critical) OR one massive single event — a fragmented 200MB
      // burst reads as critical even though each row is tiny
      const hi = heavyInfo.get(akey)
      const heavy = f.vol >= 10 * 1048576 || (hi ? hi.until > Date.now() : false)
      const color = f.type === 'attack' || heavy ? COLORS.attack : (COLORS[f.type] || COLORS.normal)
      const weight = (f.type === 'attack' || heavy ? 2.2 : 1.1) + norm * 1.2
      const total = 1.2 + dur
      // DEDUPE: bursts repeat the same src->dst 15x/sec — draw ONE arc per
      // (direction, remote location) until the current one finishes animating.
      const arcKey = (inbound ? 'in:' : 'out:') + f.lat + ',' + f.lon
      const tnow = Date.now()
      // attacks bypass the dedupe window — a red arc must never be swallowed
      if ((activeArcs.get(arcKey) ?? 0) > tnow && f.type !== 'attack') return
      // short dedupe window: each endpoint re-pulses ~1x/1.4s so a sustained
      // burst stays VISIBLE, while per-endpoint draw rate stays bounded
      activeArcs.set(arcKey, tnow + Math.min(total * 1000, 1400))
      if (activeArcs.size > 500) { for (const [k, exp] of activeArcs) { if (exp <= tnow) activeArcs.delete(k) } }
      const title = f.type === 'attack'
        ? 'Attack'
        : (hi && hi.until > Date.now() ? hi.mb.toFixed(1) + 'MB burst' : (f.vol / 1048576).toFixed(1) + 'MB transfer')
      arcs.push({
        from, to, color, weight,
        dashed,
        t0: performance.now(),
        dur: total * 1000,
        inbound,
        ip: f.src,
        port: f.port,
        country: f.srcCountry,
        title,
        rippleAt: null,
      })
      while (arcs.length > 60) arcs.shift()
      if ((f.type === 'attack' || heavy) && threatLayer.current) {
        const remoteEnd: [number, number] = inbound ? from : to
        const mk = L.marker(remoteEnd, { icon: L.divIcon({ className: '', html: '<div class="mk mk-atk"></div>', iconSize: [11, 11], iconAnchor: [5, 5] }) }).bindPopup((inbound ? '<- in ' : 'out -> ') + countryFlag(f.srcCountry) + ' <b>' + title + '</b><br>' + f.src + '<br>port ' + f.port)
        mk.addTo(threatLayer.current)
        const tl = threatLayer.current
        setTimeout(() => tl.removeLayer(mk), 5000)
      }
    }

    // batch consumer: socket.ts flushes ~3x/sec as ONE array — one render pass
    // per batch instead of one per event; dedupe/cap inside drawFlow absorb bursts
    const off = bus.on<FlowEvent[]>('flows', (batch) => {
      for (const f of batch) {
        drawFlow(f)
        // country heat accumulation (real bytes, 60s window) — only flows with
        // real geo (XX rows carry lat/lon 0 and would bubble at Null Island);
        // RTT-impossible claims are skipped with the arc (tables-only)
        const code: string = f.srcCountry
        if (!code || code === 'XX' || (!f.lat && !f.lon) || f.geoPlausible === false) continue
        const c = COUNTRIES[code]
        const key = c ? 'c:' + code : 'p:' + f.lat.toFixed(1) + ',' + f.lon.toFixed(1)
        const b = bubbles.get(key) ?? { lat: c ? c[0] : f.lat, lon: c ? c[1] : f.lon, code: c ? code : '', bytes: 0, atk: 0, t: 0 }
        b.bytes += f.vol
        if (f.type === 'attack') b.atk += f.vol
        b.t = Date.now()
        bubbles.set(key, b)
      }
      kick()
    })

    // ---- render loop (runs only while arcs are alive) ----
    let raf = 0
    const kick = () => { if (!raf) raf = requestAnimationFrame(frame) }

    const frame = () => {
      raf = 0
      if (!ctx || !mapRef.current) return
      const map = mapRef.current
      const now = performance.now()
      ctx.clearRect(0, 0, cssW, cssH)
      let alive = false

      // group simultaneous arcs per REMOTE endpoint so a burst renders ONE
      // curve (outbound arcs all share home as their `from` — key by the
      // remote end instead, or every destination but one gets suppressed)
      const centerLng = map.getCenter().lng
      // shift a longitude onto the world copy nearest the current view —
      // after dateline panning (worldCopyJump) raw lngs land off-canvas and
      // arcs silently disappear
      const wrapLng = (lng: number) => {
        let x = lng
        while (x < centerLng - 180) x += 360
        while (x > centerLng + 180) x -= 360
        return x
      }
      const seen = new Set<string>()
      for (const a of arcs) {
        const p = (now - a.t0) / a.dur
        if (p >= 1) continue
        const remote: [number, number] = a.inbound ? a.from : a.to
        const key = (a.inbound ? 'in:' : 'out:') + remote[0].toFixed(3) + ',' + remote[1].toFixed(3)
        if (seen.has(key) && a.color !== COLORS.attack) continue
        seen.add(key)
        alive = true

        const p0ll = map.latLngToContainerPoint([a.from[0], wrapLng(a.from[1])])
        const p2ll = map.latLngToContainerPoint([a.to[0], wrapLng(a.to[1])])
        if (p0ll.x < -400 && p2ll.x < -400) continue
        const bowBase = (a.inbound ? 0.22 : -0.22)
        const ctrl = modeRef.current === 'arcs'
          ? {
              x: (p0ll.x + p2ll.x) / 2 - (p2ll.y - p0ll.y) * bowBase,
              y: (p0ll.y + p2ll.y) / 2 + (p2ll.x - p0ll.x) * bowBase,
            }
          : { x: (p0ll.x + p2ll.x) / 2, y: (p0ll.y + p2ll.y) / 2 }

        // head grows for the first 45% of life, tail retracts over the rest
        const head = Math.min(1, p / 0.45)
        const tail = Math.max(0, (p - 0.55) / 0.45)
        if (head <= tail) continue
        const [q0, q1, q2] = qseg(p0ll, ctrl, p2ll, tail, head)

        const alpha = 0.9 * Math.min(1, p * 8, (1 - p) * 8)
        ctx.globalAlpha = Math.max(0.06, alpha)
        ctx.strokeStyle = a.color
        ctx.lineWidth = a.weight
        ctx.lineCap = 'round'
        // dashed = geo flagged approximate (RTT physics) — never invent a better one
        ctx.setLineDash(a.dashed ? [6, 5] : [])
        ctx.beginPath()
        ctx.moveTo(q0.x, q0.y)
        ctx.quadraticCurveTo(q1.x, q1.y, q2.x, q2.y)
        ctx.stroke()
        ctx.setLineDash([])

        // moving dot at the head
        if (head < 1) {
          const d = bez(p0ll, ctrl, p2ll, head)
          ctx.globalAlpha = Math.min(1, alpha + 0.15)
          ctx.fillStyle = a.color
          ctx.beginPath()
          ctx.arc(d.x, d.y, a.color === COLORS.attack ? 3.4 : 2.3, 0, Math.PI * 2)
          ctx.fill()
        } else if (a.rippleAt == null) {
          a.rippleAt = now // head arrived at the destination — start ripple
        }

        // landing ripple where the head arrived (the `to` end: the remote for
        // outbound, home for inbound)
        if (a.rippleAt != null) {
          const rk = (now - a.rippleAt) / 600
          if (rk < 1) {
            alive = true
            const rp = map.latLngToContainerPoint([a.to[0], wrapLng(a.to[1])])
            ctx.globalAlpha = 0.7 * (1 - rk)
            ctx.strokeStyle = a.color
            ctx.lineWidth = 1.4
            ctx.beginPath()
            ctx.arc(rp.x, rp.y, 2 + rk * 15, 0, Math.PI * 2)
            ctx.stroke()
          }
        }
      }
      ctx.globalAlpha = 1

      if (!alive) arcs.length = 0
      else kick()
    }

    // safety sweep: prune expired arcs + old aggregates + refresh bubbles.
    // Nothing outlives its deadline — the canvas can never accumulate garbage.
    const gc = setInterval(() => {
      const t = Date.now()
      for (let i = arcs.length - 1; i >= 0; i--) {
        if (performance.now() - arcs[i].t0 > arcs[i].dur + 700) arcs.splice(i, 1)
      }
      for (const [k, list] of agg) {
        const recent = list.filter(x => t - x.t < 10000)
        if (!recent.length) { agg.delete(k); continue }
        agg.set(k, recent)
        const mb = recent.reduce((s, x) => s + x.b, 0) / 1048576
        if (mb >= 2) heavyInfo.set(k, { until: t + 6000, mb })
      }
      for (const [k, v] of heavyInfo) { if (v.until <= t) heavyInfo.delete(k) }
      kick()

      // country heat bubbles: log-sized circle markers, refreshed 1x/sec
      const bl = bubbleLayer.current
      if (!bl) return
      bl.clearLayers()
      for (const [k, b] of bubbles) {
        if (t - b.t > 60000) { bubbles.delete(k); continue }
      }
      const maxB = Math.max(1, ...[...bubbles.values()].map(b => b.bytes))
      for (const [, b] of bubbles) {
        const frac = Math.log10(1 + (b.bytes / maxB) * 1023) / Math.log10(1024) // log-scaled 0..1
        const atkShare = b.bytes ? b.atk / b.bytes : 0
        const m = L.circleMarker([b.lat, b.lon], {
          radius: 4 + frac * 20,
          color: atkShare >= 0.5 ? COLORS.attack : '#a1a1aa',
          weight: 1,
          opacity: 0.35,
          fillColor: atkShare >= 0.5 ? COLORS.attack : '#71717a',
          fillOpacity: 0.10 + frac * 0.10,
        })
        m.bindTooltip(
          (b.code ? countryFlag(b.code) : '🌐') + ' ' + fmtBytes(b.bytes) + (b.atk > 0 ? ` · ${fmtBytes(b.atk)} attack` : ''),
          { direction: 'top', opacity: 0.9 },
        )
        m.addTo(bl)
      }
    }, 1000)

    // arc click → IP drawer: find the nearest live arc endpoint to the click
    const onClick = (e: L.LeafletMouseEvent) => {
      const centerLng = map.getCenter().lng
      const wrapLng = (lng: number) => {
        let x = lng
        while (x < centerLng - 180) x += 360
        while (x > centerLng + 180) x -= 360
        return x
      }
      let best: Arc | null = null
      let bestD = 16
      for (let i = arcs.length - 1; i >= 0; i--) {
        const a = arcs[i]
        const remote: [number, number] = a.inbound ? a.from : a.to
        const rp = map.latLngToContainerPoint([remote[0], wrapLng(remote[1])])
        const d = Math.hypot(rp.x - e.containerPoint.x, rp.y - e.containerPoint.y)
        if (d < bestD) { bestD = d; best = a }
      }
      if (best) bus.emit('openDrawer', { ip: best.ip })
    }
    map.on('click', onClick)

    // mapPin: "show on map" buttons (Servers/Drawer) fly here + drop a pin
    const offPin = bus.on<{ lat: number; lon: number; label: string }>('mapPin', ({ lat, lon, label }) => {
      if (!lat && !lon) return
      map.setView([lat, lon], Math.max(map.getZoom(), 6))
      const mk = L.marker([lat, lon], {
        icon: L.divIcon({ className: '', html: '<div class="mk mk-pin"></div>', iconSize: [11, 11], iconAnchor: [5, 5] }),
      }).bindPopup('<b>' + label + '</b>').addTo(map)
      setTimeout(() => { try { map.removeLayer(mk) } catch { /* gone */ } }, 10000)
    })

    // deepInspect: constraint circle (home → maxKm, the honest "the target
    // CANNOT be outside this") + hop polyline for hops with resolvable geo.
    // Auto-clears after 2 min or on the next run.
    let deepLayer: L.LayerGroup | null = null
    const offDeep = bus.on<{ minRttMs: number; maxKm: number; hops: { ip: string; rttMs: number }[] }>('deepInspect', (r) => {
      if (deepLayer) { try { map.removeLayer(deepLayer) } catch { /* gone */ } deepLayer = null }
      const home = homePos.current
      if (!home || !(r.maxKm > 0)) return
      deepLayer = L.layerGroup()
      L.circle(home, {
        radius: r.maxKm * 1000, color: '#52525b', weight: 1,
        dashArray: '4 4', fill: false, interactive: false,
      }).addTo(deepLayer)
      deepLayer.addTo(map)
      setTimeout(() => {
        if (deepLayer) { try { map.removeLayer(deepLayer) } catch { /* gone */ } deepLayer = null }
      }, 120000)
    })

    return () => {
      off()
      offPin()
      offDeep()
      clearInterval(gc)
      if (raf) cancelAnimationFrame(raf)
      ro.disconnect()
      map.off('resize', resize)
      map.off('click', onClick)
    }
  }, [])

  // WAN-derived home position (auto) — manual override wins when set
  useEffect(() => {
    const load = async () => {
      if (getHomeOverride()) return // override active: WAN geo must not move the marker
      try {
        const w = await (await fetch('http://localhost:8000/api/wan')).json()
        if (w.lat && w.lon && homeMarkerRef.current) {
          const pos: [number, number] = [w.lat, w.lon]
          wanPosRef.current = pos
          homeMarkerRef.current.setLatLng(pos)
          homePos.current = pos
        }
      } catch {}
    }
    load()
    const iv = setInterval(load, 60000)
    return () => clearInterval(iv)
  }, [])

  // live reaction to Settings → Home location (override set/cleared)
  useEffect(() => bus.on<[number, number] | null>('homePos', pos => {
    const target = pos ?? wanPosRef.current ?? getHomePosition()
    homeMarkerRef.current?.setLatLng(target)
    homePos.current = target
  }), [])

  return (
    <div id="map-wrap" ref={wrapRef}>
      <div id="map" ref={elRef} />
      <canvas id="arc-canvas" ref={canvasRef}
              style={{ position: 'absolute', inset: 0, pointerEvents: 'none', zIndex: 430 }} />
      <div id="map-status">{status}</div>
      <div id="map-viewlabel">
        {props.view === 'mynet' ? 'MY NETWORK - your host in/out only' : 'GLOBAL - all visible sources'}
        <span style={{ marginLeft: 10, color: '#3f3f46' }}>click an arc endpoint to inspect the IP</span>
      </div>
    </div>
  )
}

function fmtBytes(n: number): string {
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB'
  if (n >= 1024) return (n / 1024).toFixed(0) + ' KB'
  return n + ' B'
}

export default function MapCanvas(props: { view: MapView; mode: MapMode }) {
  const [failed, setFailed] = useState(false)
  useEffect(() => {
    const onErr = (e: ErrorEvent) => {
      if (e.message.includes('leaflet') || e.message.includes('Map container')) setFailed(true)
    }
    window.addEventListener('error', onErr)
    return () => window.removeEventListener('error', onErr)
  }, [])
  if (failed) {
    return (
      <div id="map-wrap">
        <div style={{ position: 'fixed', inset: 0, display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#52525b', fontSize: 13 }}>
          Map unavailable - check browser console (F12)
        </div>
      </div>
    )
  }
  return <MapInner {...props} />
}
