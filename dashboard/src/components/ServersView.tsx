import { useEffect, useRef, useState } from 'react'
import { bus } from '../lib/bus'
import { copyText } from '../lib/clipboard'
import {
  addServer,
  fetchIpIntel,
  fetchServerRegistry,
  fetchSensors,
  removeServer,
  type IpIntelResult,
  type SensorRecord,
  type ServerRecord,
} from '../lib/api'
import { countryFlag } from '../lib/geo'

interface Props {
  onClose: () => void
}

function toast(msg: string) {
  const t = document.getElementById('toast')
  if (!t) return
  t.textContent = msg
  t.classList.add('show')
  clearTimeout((t as any)._h)
  ;(t as any)._h = setTimeout(() => t.classList.remove('show'), 2200)
}

export default function ServersView({ onClose }: Props) {
  const [input, setInput] = useState('')
  const [intel, setIntel] = useState<IpIntelResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [servers, setServers] = useState<ServerRecord[]>([])
  const [sensors, setSensors] = useState<SensorRecord[]>([])
  const [error, setError] = useState('')
  const [deploy, setDeploy] = useState(false)
  const host = typeof window !== 'undefined' ? window.location.hostname || 'localhost' : 'localhost'

  const load = async () => {
    const [s, se] = await Promise.all([fetchServerRegistry(), fetchSensors()])
    setServers(s ?? [])
    setSensors(se ?? [])
  }

  useEffect(() => {
    load()
    const iv = setInterval(load, 8000)
    return () => clearInterval(iv)
  }, [])

  // CommandPalette "Probe IP" lands here: prefill + auto-probe
  const probeRef = useRef<() => void>(() => {})
  useEffect(() => {
    const off = bus.on<{ ip: string }>('intelRequest', ({ ip }) => {
      if (!ip) return
      setInput(ip)
      probeRef.current()
    })
    return off
  }, [])

  const probe = async () => {
    const ip = input.trim()
    if (!ip) return
    setLoading(true)
    setError('')
    const r = await fetchIpIntel(ip)
    setLoading(false)
    if (!r) { setError('Probe failed — is the API running?'); return }
    setIntel(r)
  }
  probeRef.current = probe

  return (
    <div className="center-overlay fadein">
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '12px 16px', borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
        <span style={{ fontSize: 15, fontWeight: 700, color: '#fafafa' }}>🖧 Servers & IP Intel</span>
        <span style={{ fontSize: 11, color: '#52525b' }}>MONITOR YOUR SERVERS · LOOK UP ANY IP</span>
        <div style={{ flex: 1 }} />
        <button className="abtn" onClick={onClose}>✕ Close</button>
      </div>

      <div style={{ flex: 1, overflowY: 'auto', padding: 16, minHeight: 0, display: 'flex', flexDirection: 'column', gap: 14 }}>

        {/* input row */}
        <div style={{ display: 'flex', gap: 8 }}>
          <input className="flow-search" style={{ maxWidth: 320 }} placeholder="Enter IP or hostname (e.g. 1.1.1.1)"
                 value={input} onChange={e => setInput(e.target.value)}
                 onKeyDown={e => e.key === 'Enter' && probe()} />
          <button className={`abtn ${loading ? 'ok' : ''}`} onClick={probe} disabled={loading}>
            {loading ? 'probing…' : '🔍 Probe'}
          </button>
        </div>

        {/* intel results */}
        {intel && (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 10 }}>
            {/* geo card */}
            <div className="glass" style={{ borderRadius: 12, padding: 12 }}>
              <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa', marginBottom: 8 }}>🌐 Location & Network</div>
              <Row k="IP" v={intel.ip} />
              <Row k="Country" v={`${countryFlag(intel.geo.countryCode)} ${intel.geo.country || '—'}`} />
              <Row k="City" v={intel.geo.city || '—'} />
              <Row k="ISP" v={intel.geo.isp || '—'} />
              <Row k="ASN" v={intel.geo.as || '—'} />
              <button className="abtn" style={{ marginTop: 8 }}
                      onClick={() => bus.emit('mapPin', { lat: intel.geo.lat, lon: intel.geo.lon, label: intel.ip })}>
                📍 Show exact location on map
              </button>
            </div>

            {/* reputation card */}
            <div className="glass" style={{ borderRadius: 12, padding: 12 }}>
              <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa', marginBottom: 8 }}>🛡 Reputation</div>
              <Row k="Known-bad (FireHOL)" v={intel.knownBad ? '⚠ LISTED' : '✓ clean'} bad={intel.knownBad} />
              <Row k="Threat context" v={intel.knownBad ? 'botnet / malware range' : 'no intel hit'} />
              <p style={{ fontSize: 10.5, color: '#71717a', margin: '8px 0 0' }}>
                Sources: FireHOL level-1 + DShield (auto-refreshed). Add GreyNoise/AbuseIPDB later for deeper scoring.
              </p>
            </div>

            {/* probe card */}
            <div className="glass" style={{ borderRadius: 12, padding: 12 }}>
              <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa', marginBottom: 8 }}>📡 TCP Probe</div>
              {intel.probe.latencyMs != null && (
                <Row k="Latency" v={`${intel.probe.latencyMs} ms`} />
              )}
              {intel.probe.ports.length === 0 && <div className="act-empty">No open common ports found (host up, ports filtered/down).</div>}
              {intel.probe.ports.map(p => (
                <Row key={p.port} k={`Port ${p.port}`} v={p.open ? `open · ${p.ms} ms` : 'closed/filtered'} good={p.open} />
              ))}
            </div>
          </div>
        )}

        {error && <div className="act-empty" style={{ color: '#f87171' }}>{error}</div>}

        {/* monitored servers */}
        <div className="glass" style={{ borderRadius: 12, padding: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
            <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa' }}>Monitored servers</div>
            <span style={{ fontSize: 10.5, color: '#52525b' }}>(sensors reporting from machines you own)</span>
          </div>
          {servers.length === 0 && (
            <div className="act-empty" style={{ textAlign: 'left', padding: '8px 0' }}>
              No servers registered yet. Run the <b>agent</b> on a Linux server or the <b>collector</b> on a
              Windows machine with a SENSOR_ID env pointing at your ingestion URL —
              it registers itself here automatically.
            </div>
          )}
          {servers.map(s => (
            <div key={s.ip} className="act-item" style={{ marginBottom: 6 }}>
              <div className="row1">
                <span style={{ width: 8, height: 8, borderRadius: '50%', background: s.online ? '#10b981' : '#52525b' }} />
                <span className="mono" style={{ color: '#d4d4d8', fontSize: 11 }}>{s.ip}</span>
                <span style={{ fontSize: 11, color: '#a1a1aa' }}>{s.name}</span>
                <span className="mono" style={{ marginLeft: 'auto', color: '#71717a', fontSize: 10.5 }}>
                  {s.flows60s} flows/min · {(s.bytes24h / 1024 / 1024).toFixed(1)} MB/24h
                </span>
                <button className="abtn" onClick={() => s.lat && s.lon && bus.emit('mapPin', { lat: s.lat, lon: s.lon, label: s.ip })}>
                  📍
                </button>
                <button className="abtn danger" onClick={async () => { await removeServer(s.ip); load() }}>✕</button>
              </div>
              <div className="act-status">last seen {new Date(s.lastSeen * 1000).toLocaleTimeString()}</div>
            </div>
          ))}
        </div>

        {/* sensors (raw fleet) */}
        <div className="glass" style={{ borderRadius: 12, padding: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
            <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa' }}>Sensor fleet (live)</div>
            <button className="abtn" style={{ marginLeft: 4 }} onClick={() => setDeploy(v => !v)}>
              ⚓ Deploy helper
            </button>
            <span style={{ fontSize: 10.5, color: '#52525b' }}>paste one-liners on a new machine</span>
          </div>
          {deploy && (
            <div className="act-item" style={{ marginBottom: 10 }}>
              <div className="row1"><span>eBPF agent (Linux server)</span></div>
              <div className="meta mono" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                sudo INGEST_URL=http://{host}:9100/v1/flows API_URL=http://{host}:8000 SENSOR_ID=$HOSTNAME ./netscope-agent
              </div>
              <div className="row1" style={{ marginTop: 6 }}><span>Windows collector</span></div>
              <div className="meta mono" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                {'set INGEST_URL=http://' + host + ':9100/v1/flows\nset API_URL=http://' + host + ':8000\nagent-windows\\netscope-collector.exe   (run as Administrator)'}
              </div>
              <div className="btns">
                <button className="abtn" onClick={() => {
                  copyText(`sudo INGEST_URL=http://${host}:9100/v1/flows API_URL=http://${host}:8000 SENSOR_ID=$HOSTNAME ./netscope-agent`)
                  toast('Linux agent command copied')
                }}>⧉ Copy Linux</button>
                <button className="abtn" onClick={() => {
                  copyText(`set INGEST_URL=http://${host}:9100/v1/flows\r\nset API_URL=http://${host}:8000\r\nagent-windows\\netscope-collector.exe`)
                  toast('Windows collector commands copied')
                }}>⧉ Copy Windows</button>
              </div>
              <div className="act-status">replace {host} with this console's IP if deploying from another machine</div>
            </div>
          )}
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            {sensors.map(s => (
              <span key={s.id} className="badge" style={{
                background: s.online ? 'rgba(16,185,129,.12)' : 'rgba(255,255,255,.06)',
                color: s.online ? '#34d399' : '#a1a1aa',
                border: `1px solid ${s.online ? 'rgba(16,185,129,.3)' : 'rgba(255,255,255,.1)'}`,
              }}>
                {s.online ? '●' : '○'} {s.id} · {s.flows} flows
              </span>
            ))}
            {sensors.length === 0 && <span className="act-empty">No sensors reporting.</span>}
          </div>
        </div>
      </div>
    </div>
  )
}

function Row({ k, v, bad, good }: { k: string; v: string; bad?: boolean; good?: boolean }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, padding: '3px 0' }}>
      <span style={{ color: '#71717a' }}>{k}</span>
      <span className="mono" style={{ color: bad ? '#f87171' : good ? '#34d399' : '#d4d4d8' }}>{v}</span>
    </div>
  )
}
