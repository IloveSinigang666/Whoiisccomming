import { useEffect, useState } from 'react'
import { bus } from '../lib/bus'
import { fetchAlerts, fetchThreatHistory, firewallAction, type AlertRecord, type ThreatRecord } from '../lib/api'
import { countryFlag } from '../lib/geo'
import { downloadCSV, stamp } from '../lib/csv'
import { fmtDbTime, parseDbTime } from '../lib/time'
import type { ThreatEvent } from '../lib/types'

interface Props {
  onClose: () => void
}

const SEV_COLORS: Record<string, string> = {
  critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#71717a',
}

export default function ThreatsView({ onClose }: Props) {
  const [live, setLive] = useState<ThreatEvent[]>([])
  const [history, setHistory] = useState<ThreatRecord[] | null>(null)
  const [alerts, setAlerts] = useState<AlertRecord[]>([])
  const [blocked, setBlocked] = useState<Record<string, boolean>>({})

  useEffect(() => {
    const off = bus.on<ThreatEvent>('threat', t => setLive(prev => [t, ...prev].slice(0, 50)))
    const load = () => { fetchThreatHistory(100).then(setHistory); fetchAlerts().then(a => setAlerts(a ?? [])) }
    load()
    const iv = setInterval(load, 15_000)
    return () => { off(); clearInterval(iv) }
  }, [])

  const block = async (ip: string) => {
    await firewallAction('block', ip)
    setBlocked(b => ({ ...b, [ip]: true }))
  }

  return (
    <div className="glass-strong center-overlay fadein">
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '12px 16px', borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
        <span style={{ fontSize: 15, fontWeight: 700, color: '#fafafa' }}>Threats</span>
        <span style={{ fontSize: 11, color: '#52525b' }}>LIVE + DATABASE</span>
        <button className="abtn" style={{ marginLeft: 10 }}
                onClick={() => history && history.length && downloadCSV(`whoiscomming-threats-${stamp()}.csv`, [
                  ['time_utc', 'kind', 'severity', 'src_ip', 'country', 'description'],
                  ...history.map(t => [(parseDbTime(t.ts)?.toISOString() ?? ''), t.kind, t.severity, t.src, t.src_country, t.descr]),
                ])}
                title="Download DB threat history as CSV"
                disabled={!history || history.length === 0}>⬇ CSV</button>
        <div style={{ flex: 1 }} />
        <button className="abtn" onClick={onClose}>✕ Close</button>
      </div>

      <div style={{ flex: 1, display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14, padding: 14, minHeight: 0 }}>
        {/* R6 system alerts */}
        <div style={{ overflowY: 'auto', minHeight: 0 }}>
          <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa', marginBottom: 8 }}>System alerts</div>
          {alerts.length === 0 && <div className="act-empty">No system alerts.</div>}
          {alerts.slice(0, 20).map((a, i) => (
            <div key={i} className="act-item fadein" style={{
              borderLeftColor: SEV_COLORS[a.severity] ?? '#71717a', marginBottom: 5,
            }}>
              <div className="row1">
                <span className="badge b-normal">{a.kind}</span>
                <span style={{ marginLeft: 'auto', fontSize: 10, color: '#52525b' }}>
                  {new Date(a.ts * 1000).toLocaleTimeString()}
                </span>
              </div>
              <div className="meta" style={{ marginBottom: 0 }}>{a.msg}</div>
            </div>
          ))}
        </div>
        {/* live feed */}
        <div style={{ overflowY: 'auto', minHeight: 0 }}>
          <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa', marginBottom: 8 }}>Live stream</div>
          {live.length === 0 && <div className="act-empty">No live threats right now.</div>}
          {live.map((t, i) => (
            <div key={i} className="act-item fadein"
                 style={{ borderLeftColor: SEV_COLORS[t.severity], marginBottom: 6 }}>
              <div className="row1">
                <span style={{ fontSize: 12, fontWeight: 600, color: '#fafafa' }}>{t.kind}</span>
                <span style={{ marginLeft: 'auto', fontSize: 10, color: '#52525b' }}>
                  {new Date(t.ts).toLocaleTimeString()}
                </span>
              </div>
              <div className="meta">{t.desc}</div>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 11 }}>
                {t.dir === 'out' ? (
                  // outbound detection: YOUR host is the actor, the IP is the
                  // destination — never render it as the source
                  <>
                    <span className="mono" style={{ color: '#d4d4d8' }}>{t.host || 'your host'}</span>
                    <span style={{ color: '#52525b' }}>→</span>
                    <span>{countryFlag(t.srcCountry)}</span>
                    <span className="mono" style={{ color: '#a1a1aa' }}>{t.src}</span>
                    <span style={{ color: '#52525b', fontSize: 10 }}>destination</span>
                  </>
                ) : (
                  <>
                    <span>{countryFlag(t.srcCountry)}</span>
                    <span className="mono" style={{ color: '#a1a1aa' }}>{t.src}</span>
                  </>
                )}
              </div>
            </div>
          ))}
        </div>

        {/* db history */}
        <div style={{ overflowY: 'auto', minHeight: 0 }}>
          <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa', marginBottom: 8 }}>Detection history (DB)</div>
          {history === null ? (
            <div className="act-empty">History needs TimescaleDB (docker compose up).</div>
          ) : history.length === 0 ? (
            <div className="act-empty">No recorded threats.</div>
          ) : (
            history.map((t, i) => {
              const key = t.src + t.kind + i
              const isExfil = t.kind === 'Data Exfil' // outbound: src column is the destination
              return (
                <div key={key} className="act-item fadein"
                     style={{ borderLeftColor: SEV_COLORS[t.severity] ?? '#71717a', marginBottom: 6 }}>
                  <div className="row1">
                    <span className="badge" style={{
                      background: (SEV_COLORS[t.severity] ?? '#71717a') + '26',
                      color: SEV_COLORS[t.severity] ?? '#a1a1aa',
                    }}>{t.kind}</span>
                    <span className="mono" style={{ color: '#a1a1aa', fontSize: 11 }}>
                      {isExfil ? '→ ' + t.src : t.src}
                    </span>
                    {isExfil ? (
                      // blocking the destination would cut your own connection — alert-only
                      <span className="badge" style={{ marginLeft: 'auto', background: 'rgba(255,255,255,.06)', color: '#71717a' }}
                            title="outbound: the destination is not an attacker — blocking it would cut your own connection">
                        alert-only
                      </span>
                    ) : blocked[t.src] ? (
                      <span className="badge b-attack" style={{ marginLeft: 'auto' }}>blocked</span>
                    ) : (
                      <button className="abtn danger" style={{ marginLeft: 'auto' }}
                              onClick={() => block(t.src)}>Block</button>
                    )}
                  </div>
                  <div className="meta">{t.descr}</div>
                  <div style={{ fontSize: 10, color: '#52525b' }}>
                    {countryFlag(t.src_country)} {fmtDbTime(t.ts)}
                  </div>
                </div>
              )
            })
          )}
        </div>
      </div>
    </div>
  )
}
