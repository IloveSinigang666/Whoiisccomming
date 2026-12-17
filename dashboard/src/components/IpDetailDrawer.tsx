import { useEffect, useRef, useState } from 'react'
import { fetchIpIntel, firewallAction, requestDeepInspect, fetchDeepInspect, type IpIntelResult, type DeepInspectResult } from '../lib/api'
import { copyText } from '../lib/clipboard'
import { intelLinks } from '../lib/intel_links'
import { addToWatchlist, removeFromWatchlist, inWatchlist } from '../lib/watchlist'
import { countryFlag } from '../lib/geo'
import { bus } from '../lib/bus'
import { fmtDbTime } from '../lib/time'

interface Props {
  ip: string
  onClose: () => void
}

export default function IpDetailDrawer({ ip, onClose }: Props) {
  const [intel, setIntel] = useState<IpIntelResult | null>(null)
  const [loading, setLoading] = useState(true)
  const [pinned, setPinned] = useState(inWatchlist(ip))
  const [deepMsg, setDeepMsg] = useState('')
  const [deep, setDeep] = useState<DeepInspectResult | null>(null)
  const deepPoll = useRef<number | null>(null)

  useEffect(() => {
    fetchIpIntel(ip).then(r => { setIntel(r); setLoading(false) })
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [ip])

  // stop the poll when the drawer unmounts
  useEffect(() => () => {
    if (deepPoll.current) window.clearInterval(deepPoll.current)
  }, [])

  const togglePin = () => {
    if (pinned) removeFromWatchlist(ip)
    else addToWatchlist(ip)
    setPinned(!pinned)
  }

  const runDeepInspect = async () => {
    if (deepPoll.current) return // a run is already in flight
    setDeepMsg('Queuing probe burst (~25 ICMP packets, measured from your machine)…')
    setDeep(null)
    const q = await requestDeepInspect(ip)
    if (!q || !q.ok) {
      setDeepMsg(q?.message || 'Deep inspect unavailable (API down?)')
      return
    }
    // poll every 1.5 s until done or 60 s timeout
    const started = Date.now()
    deepPoll.current = window.setInterval(async () => {
      const r = await fetchDeepInspect(ip)
      if (r && r.ts > started / 1000 - 5) {
        window.clearInterval(deepPoll.current!)
        deepPoll.current = null
        setDeep(r)
        setDeepMsg('')
        bus.emit('deepInspect', r) // map: constraint circle + hop polyline
      } else if (Date.now() - started > 60000) {
        window.clearInterval(deepPoll.current!)
        deepPoll.current = null
        setDeepMsg('No result after 60 s — collector offline or target silent.')
      }
    }, 1500)
  }

  return (
    <div className="ip-drawer fadein">
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '12px 14px', borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
        <span className="mono" style={{ fontSize: 14, fontWeight: 700, color: '#fafafa' }}>{ip}</span>
        {intel?.knownBad && <span className="badge b-attack">known-bad</span>}
        <div style={{ flex: 1 }} />
        <button className="abtn" onClick={togglePin}>{pinned ? 'Pinned' : 'Pin'}</button>
        <button className="abtn" onClick={() => copyText(ip)}>Copy</button>
        <button className="abtn" onClick={onClose}>X</button>
      </div>

      <div style={{ flex: 1, overflowY: 'auto', padding: 14 }}>
        {loading ? <div className="act-empty">Loading intel...</div> : !intel ? (
          <div className="act-empty">Intel unavailable.</div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div className="glass" style={{ borderRadius: 10, padding: 10 }}>
              <div style={{ fontSize: 11, fontWeight: 600, color: '#fafafa', marginBottom: 6 }}>Location & Network</div>
              <Row k="Country" v={countryFlag(intel.geo.countryCode) + ' ' + (intel.geo.country || '-')} />
              <Row k="City" v={intel.geo.city || '-'} />
              <Row k="ISP" v={intel.geo.isp || '-'} />
              <Row k="ASN" v={intel.geo.as || '-'} />
              <button className="abtn" style={{ marginTop: 6 }}
                onClick={() => bus.emit('mapPin', { lat: intel.geo.lat, lon: intel.geo.lon, label: ip })}>
                Show on map
              </button>
            </div>

            <div className="glass" style={{ borderRadius: 10, padding: 10 }}>
              <div style={{ fontSize: 11, fontWeight: 600, color: '#fafafa', marginBottom: 6 }}>TCP Probe</div>
              {intel.probe.latencyMs != null && <Row k="Latency" v={intel.probe.latencyMs + ' ms'} />}
              {intel.probe.ports.filter(p => p.open).map(p => (
                <Row key={p.port} k={'Port ' + p.port} v={'open - ' + p.ms + ' ms'} good />
              ))}
            </div>

            {intel.relationship.flows > 0 && (
              <div className="glass" style={{ borderRadius: 10, padding: 10 }}>
                <div style={{ fontSize: 11, fontWeight: 600, color: '#fafafa', marginBottom: 6 }}>Your traffic with this IP</div>
                <Row k="Total flows" v={String(intel.relationship.flows)} />
                <Row k="Total bytes" v={(intel.relationship.bytes / 1024 / 1024).toFixed(1) + ' MB'} />
                {intel.relationship.firstSeen && <Row k="First seen" v={fmtDbTime(intel.relationship.firstSeen)} />}
                {intel.relationship.topPorts.slice(0, 5).map(p => (
                  <Row key={p.port} k={'Port ' + p.port} v={p.events + ' events, ' + (p.bytes / 1024).toFixed(0) + ' KB'} />
                ))}
              </div>
            )}

            <div className="glass" style={{ borderRadius: 10, padding: 10 }}>
              <div style={{ fontSize: 11, fontWeight: 600, color: '#fafafa', marginBottom: 6 }}>Deep inspect</div>
              <p style={{ fontSize: 10.5, color: '#71717a', margin: '0 0 8px' }}>
                Sends a short ICMP burst from YOUR machine (RTT ranging, TTL
                traceroute, landmark bracketing — ~25 packets) and checks the
                claimed geo against physics. Measurements only; no invented
                coordinates.
              </p>
              <button className="abtn" onClick={runDeepInspect} disabled={!!deepPoll.current}>
                {deepPoll.current ? 'Probing…' : 'Run deep inspect'}
              </button>
              {deepMsg && <p style={{ fontSize: 10.5, color: '#a1a1aa', margin: '8px 0 0' }}>{deepMsg}</p>}
              {deep && (
                <div style={{ marginTop: 8 }}>
                  <Row k="Min RTT" v={deep.minRttMs >= 0 ? deep.minRttMs.toFixed(1) + ' ms' : 'no reply'} />
                  {deep.maxKm > 0 && <Row k="Max distance" v={'≤ ' + deep.maxKm.toFixed(0) + ' km from you'} />}
                  {deep.hops.slice(0, 12).map((h, i) => (
                    <Row key={i} k={'Hop ' + (i + 1)} v={h.ptr ? `${h.ip} (${h.ptr}) · ${h.rttMs.toFixed(1)} ms` : `${h.ip} · ${h.rttMs.toFixed(1)} ms`} />
                  ))}
                  {deep.landmarks.length > 0 && (
                    <Row k="Landmarks" v={deep.landmarks.map(l => `${l.name.split(' ')[0]} ${l.rttMs.toFixed(0)}ms`).join(' · ')} />
                  )}
                  <p style={{ fontSize: 10.5, color: deep.verdict.includes('IMPLAUSIBLE') ? '#ef4444' : '#a1a1aa', margin: '8px 0 0' }}>{deep.verdict}</p>
                </div>
              )}
            </div>

            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 10 }}>
              <button className="abtn danger" onClick={async () => { await firewallAction('block', ip) }}>Block IP</button>
              <button className="abtn danger" onClick={async () => { await firewallAction('block24', ip) }}>Block /24</button>
              <button className="abtn ok" onClick={async () => { await firewallAction('allow', ip) }}>Whitelist</button>
            </div>

            <div style={{ marginTop: 10 }}>
              <div style={{ fontSize: 11, fontWeight: 600, color: '#fafafa', marginBottom: 6 }}>External lookup</div>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                {intelLinks(ip).map(l => (
                  <a key={l.name} href={l.url} target="_blank" rel="noopener noreferrer" className="abtn" style={{ textDecoration: 'none' }}>
                    {l.name}
                  </a>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

function Row({ k, v, good }: { k: string; v: string; good?: boolean }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5, padding: '2px 0' }}>
      <span style={{ color: '#71717a' }}>{k}</span>
      <span className="mono" style={{ color: good ? '#34d399' : '#d4d4d8' }}>{v}</span>
    </div>
  )
}
