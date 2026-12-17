import { useEffect, useMemo, useRef, useState } from 'react'
import { bus } from '../lib/bus'
import { countryFlag, isGeoApprox } from '../lib/geo'
import { portMeta } from '../lib/ports'
import { useHostnames } from '../lib/hostnames'
import type { FlowEvent, ThreatEvent, DeviceEvent, MapView } from '../lib/types'
import ActionPanel from './ActionPanel'

const SEV_COLORS: Record<string, string> = {
  critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#71717a',
}

type Tab = 'flows' | 'talkers' | 'threats' | 'devices' | 'firewall'

interface Props {
  view: MapView
  onBlockFlow?: (ip: string) => void
  devicesCount: number
}

function HostCell({ ip }: { ip: string }) {
  const names = useHostnames([ip])
  const h = names[ip]
  return h ? (
    <span title={h} style={{ display: 'block', fontSize: 11, color: '#a1a1aa', maxWidth: 150, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{h}</span>
  ) : null
}

/** 60s rolling top talkers by real bytes (in+out), updated from the flow bus. */
function Talkers() {
  const [rows, setRows] = useState<{ ip: string; bytes: number; inB: number; outB: number; country: string; events: number; geoApprox: boolean }[]>([])
  const aggRef = useRef(new Map<string, { bytes: number; inB: number; outB: number; country: string; events: number; geoApprox: boolean; t: number }>())

  useEffect(() => {
    const off = bus.on<FlowEvent[]>('flows', batch => {
      const m = aggRef.current
      const now = Date.now()
      for (const f of batch) {
        const e = m.get(f.src) ?? { bytes: 0, inB: 0, outB: 0, country: f.srcCountry, events: 0, geoApprox: false, t: now }
        e.bytes += f.vol
        if (f.dir === 'out') e.outB += f.vol
        else e.inB += f.vol
        e.events++
        e.country = f.srcCountry || e.country
        // RTT-physics check failed OR geo providers disagree — surface it
        if (isGeoApprox(f)) e.geoApprox = true
        e.t = now
        m.set(f.src, e)
      }
      // prune entries idle > 60s
      for (const [ip, e] of m) if (now - e.t > 60000) m.delete(ip)
    })
    // re-render top list every 2s
    const iv = setInterval(() => {
      const now = Date.now()
      const list = [...aggRef.current.entries()]
        .filter(([, e]) => now - e.t <= 60000)
        .map(([ip, e]) => ({ ip, bytes: e.bytes, inB: e.inB, outB: e.outB, country: e.country, events: e.events, geoApprox: e.geoApprox }))
        .sort((a, b) => b.bytes - a.bytes)
        .slice(0, 8)
      setRows(list)
    }, 2000)
    return () => { off(); clearInterval(iv) }
  }, [])

  const max = rows[0]?.bytes || 1
  if (!rows.length) return <div className="act-empty" style={{ padding: 16 }}>Top talkers appear here once flows stream in (60s window, by bytes).</div>
  return (
    <div style={{ padding: 10 }}>
      <div style={{ fontSize: 10, color: '#52525b', marginBottom: 8, letterSpacing: '.08em' }}>TOP BY VOLUME · LAST 60s · REAL BYTES</div>
      {rows.map(r => (
        <div key={r.ip} style={{ marginBottom: 10 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5, marginBottom: 3 }}>
            <span>
              {countryFlag(r.country)} <span className="mono" style={{ color: '#d4d4d8' }}>{r.ip}</span>
              {r.geoApprox && (
                <span className="mono" style={{ color: '#52525b', fontSize: 10, marginLeft: 4 }} title="geolocation contradicts the measured RTT (physics check) — shown as approximate">≈geo</span>
              )}
              <span className="mono" style={{ color: '#52525b', fontSize: 10, marginLeft: 6 }}>
                {r.inB > 0 ? '↓' : ''}{r.outB > 0 ? '↑' : ''}
              </span>
            </span>
            <span className="mono" style={{ color: '#a1a1aa' }}>
              {r.bytes >= 1048576 ? (r.bytes / 1048576).toFixed(1) + ' MB' : (r.bytes / 1024).toFixed(0) + ' KB'}
            </span>
          </div>
          <div style={{ height: 4, background: 'rgba(255,255,255,0.08)', borderRadius: 2 }}>
            <div style={{ width: `${Math.max(2, Math.round((r.bytes / max) * 100))}%`, height: '100%', background: '#71717a', borderRadius: 2 }} />
          </div>
        </div>
      ))}
    </div>
  )
}

export default function RightPanel({ view, devicesCount }: Props) {
  const [tab, setTab] = useState<Tab>('flows')
  const [flows, setFlows] = useState<FlowEvent[]>([])
  const [threats, setThreats] = useState<ThreatEvent[]>([])
  const [devices, setDevices] = useState<DeviceEvent[]>([])

  const flowIps = useMemo(() => [...new Set(flows.map(f => f.src))], [flows])
  const names = useHostnames(flowIps)

  useEffect(() => {
    const offF = bus.on<FlowEvent[]>('flows', batch =>
      setFlows(prev => [...batch.slice().reverse(), ...prev].slice(0, 18)))
    const offT = bus.on<ThreatEvent>('threat', t =>
      setThreats(prev => [t, ...prev].slice(0, 10)))
    const offD = bus.on<DeviceEvent>('device', d =>
      setDevices(prev => [d, ...prev].slice(0, 8)))
    return () => { offF(); offT(); offD() }
  }, [])

  const TABS: { id: Tab; label: string; badge?: string; badgeCls?: string }[] = [
    { id: 'flows', label: 'Flows' },
    { id: 'talkers', label: 'Talkers' },
    { id: 'threats', label: 'Threats' },
    { id: 'devices', label: 'Devices', badge: String(devicesCount), badgeCls: 'b-normal' },
    { id: 'firewall', label: '🔥 Firewall', badge: '', badgeCls: '' },
  ]

  return (
    <aside className="glass panel" style={{ gridRow: 2, gridColumn: 3 }}>
      <div className="tabs">
        {TABS.map(t => (
          <button key={t.id} className={tab === t.id ? 'on' : ''} onClick={() => setTab(t.id)}>
            {t.label}
            {t.id === 'firewall' && <span className="badge b-normal" style={{ marginLeft: 4, padding: '1px 6px' }}>⌂</span>}
          </button>
        ))}
      </div>

      <div style={{ flex: 1, overflowY: 'auto', minHeight: 0 }}>
        {tab === 'flows' && (
          <table>
            <thead><tr><th>Dir</th><th>Remote</th><th>Port</th><th>Vol</th><th>State</th></tr></thead>
            <tbody>
              {flows.map(f => (
                <tr key={f.id} className="fadein">
                  <td>
                    <span title={f.dir === 'out' ? 'Outbound — your host sending' : 'Inbound — coming to you'}
                          style={{ fontSize: 13, fontWeight: 700, color: f.dir === 'out' ? '#34d399' : '#94a3b8' }}>
                      {f.dir === 'out' ? '←' : '→'}
                    </span>
                  </td>
                  <td style={{ maxWidth: 150 }}>
                    <span className="mono" style={{ color: '#e4e4e7', fontSize: 12.5 }}>{f.src}</span>
                    {(f.domain || names[f.src] || f.proc) && (
                      <span style={{ display: 'block', fontSize: 11, color: '#a1a1aa', marginTop: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                            title={[f.domain || names[f.src], f.proc].filter(Boolean).join(' · ')}>
                        {f.domain || names[f.src]}{(f.domain || names[f.src]) && f.proc ? ' · ' : ''}{f.proc}
                      </span>
                    )}
                  </td>
                  <td><span className="mono" style={{ color: '#a1a1aa' }}
                            title={(() => { const m = portMeta(f.port); return m.risk ? `${m.name} — ${m.risk}` : m.name })()}>
                            {portMeta(f.port).name}{portMeta(f.port).risk ? ' ⚠' : ''}
                  </span></td>
                  <td className="mono" style={{ color: '#71717a' }}>{(f.vol / 1024).toFixed(1)}K</td>
                  <td>
                    {f.type === 'attack' ? <span className="badge b-attack">attack</span>
                      : f.type === 'susp' ? <span className="badge b-susp">susp</span>
                      : <span className="badge b-normal">ok</span>}
                  </td>
                </tr>
              ))}
              {flows.length === 0 && <tr><td colSpan={5}><div className="act-empty">No flows yet.</div></td></tr>}
            </tbody>
          </table>
        )}

        {tab === 'talkers' && <Talkers />}

        {tab === 'threats' && (
          <div style={{ padding: 10 }}>
            {threats.length === 0 && <div className="act-empty">No live threats right now.</div>}
            {threats.map(t => (
              <div key={t.id} className="fadein" style={{
                padding: '10px 12px', borderRadius: 10, background: 'rgba(255,255,255,.04)',
                borderLeft: `3px solid ${SEV_COLORS[t.severity]}`, marginBottom: 8, fontSize: 12,
              }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 3 }}>
                  <b style={{ color: '#fafafa' }}>{t.kind}</b>
                  <span className="mono" style={{ color: '#52525b' }}>{new Date(t.ts).toLocaleTimeString()}</span>
                </div>
                <div style={{ color: '#a1a1aa', fontSize: 11, marginBottom: 5 }}>{t.desc}</div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11, color: '#71717a' }}>
                  {t.dir === 'out' ? (
                    <>
                      <span className="mono" style={{ color: '#d4d4d8' }}>{t.host || 'your host'}</span>
                      <span>→</span>
                      {countryFlag(t.srcCountry)} <span className="mono">{t.src}</span>
                    </>
                  ) : (
                    <>{countryFlag(t.srcCountry)} <span className="mono">{t.src}</span></>
                  )}
                  <span style={{ marginLeft: 'auto', display: 'inline-flex' }}>
                    <HostCell ip={t.src} />
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}

        {tab === 'devices' && (
          <div style={{ padding: 10 }}>
            {devices.length === 0 && (
              <div className="act-empty" style={{ padding: 16 }}>
                Live device chatter appears here once the Windows collector is running.<br /><br />
                <span style={{ fontSize: 10.5 }}>Full LAN list: sidebar → 🖥️ Devices</span>
              </div>
            )}
            {devices.map(d => (
              <div key={d.id} className="fadein" style={{
                padding: '10px 12px', borderRadius: 10, background: 'rgba(255,255,255,.04)',
                marginBottom: 8, fontSize: 12, display: 'flex', alignItems: 'center', gap: 10,
              }}>
                <span style={{ width: 8, height: 8, borderRadius: '50%', background: '#10b981' }} />
                <div>
                  <div style={{ color: '#fafafa', fontWeight: 500 }}>{d.name}</div>
                  <div className="mono" style={{ color: '#52525b', fontSize: 10.5 }}>{d.ip}</div>
                </div>
                <span className="mono" style={{ marginLeft: 'auto', color: '#71717a', fontSize: 10.5 }}>
                  {d.ts ? new Date(d.ts * 1000).toLocaleTimeString() : 'now'}
                </span>
              </div>
            ))}
          </div>
        )}

        {tab === 'firewall' && <ActionPanel enabled={view === 'mynet'} />}
      </div>
    </aside>
  )
}
