import { useCallback, useEffect, useState } from 'react'
import {
  fetchHistory,
  fetchProtocols,
  fetchTopSources,
  fetchThreatHistory,
  type HistoryBucket,
  type TopSource,
  type ThreatRecord,
  type ProtocolRow,
} from '../lib/api'
import { countryFlag, countryName } from '../lib/geo'
import { downloadCSV, stamp } from '../lib/csv'
import { fmtDbTime, parseDbTime } from '../lib/time'

const RANGES = [
  { label: '1H', minutes: 60, bucket: '1 minute' },
  { label: '6H', minutes: 360, bucket: '5 minutes' },
  { label: '24H', minutes: 1440, bucket: '15 minutes' },
]

const SEV_COLORS: Record<string, string> = {
  critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#71717a',
}

interface Props {
  onClose: () => void
}

export default function ReportsView({ onClose }: Props) {
  const [rangeIdx, setRangeIdx] = useState(0)
  const [history, setHistory] = useState<HistoryBucket[] | null>(null)
  const [sources, setSources] = useState<TopSource[] | null>(null)
  const [threats, setThreats] = useState<ThreatRecord[] | null>(null)
  const [protocols, setProtocols] = useState<ProtocolRow[] | null>(null)
  const [loading, setLoading] = useState(true)

  const range = RANGES[rangeIdx]

  const load = useCallback(async () => {
    setLoading(true)
    const [h, s, t, p] = await Promise.all([
      fetchHistory(range.minutes, range.bucket),
      fetchTopSources(range.minutes),
      fetchThreatHistory(50),
      fetchProtocols(range.minutes),
    ])
    setHistory(h)
    setSources(s)
    setThreats(t)
    setProtocols(p)
    setLoading(false)
  }, [range])

  useEffect(() => {
    load()
    const iv = setInterval(load, 30_000) // refresh every 30s
    return () => clearInterval(iv)
  }, [load])

  const unavailable = history === null && sources === null && threats === null && !loading

  // ---- chart geometry ----
  const W = 640, H = 170, PAD_B = 22
  const maxFlows = Math.max(1, ...(history ?? []).map(b => b.flows))
  const n = history?.length ?? 0
  const barW = n > 0 ? W / n : W
  const chartH = H - PAD_B

  const totals = (history ?? []).reduce(
    (acc, b) => ({
      flows: acc.flows + b.flows,
      attacks: acc.attacks + b.attacks,
      susp: acc.susp + b.susp,
      bytes: acc.bytes + Number(b.bytes),
    }),
    { flows: 0, attacks: 0, susp: 0, bytes: 0 },
  )

  return (
    <div className="center-overlay fadein">
      {/* header */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '12px 16px', borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
        <span style={{ fontSize: 15, fontWeight: 700, color: '#fafafa' }}>Reports</span>
        <span style={{ fontSize: 11, color: '#52525b' }}>HISTORY & DETECTION</span>

        <div className="seg" style={{ marginLeft: 16, flex: '0 0 auto' }}>
          {RANGES.map((r, i) => (
            <button key={r.label} className={rangeIdx === i ? 'on' : ''} onClick={() => setRangeIdx(i)}>
              {r.label}
            </button>
          ))}
        </div>

        {loading && <span style={{ fontSize: 11, color: '#52525b' }}>loading…</span>}

        <div style={{ flex: 1 }} />
        <button className="abtn"
                onClick={() => downloadCSV(`whoiscomming-report-${RANGES[rangeIdx].label}-${stamp()}.csv`, [
                  ['# Who is comming report', `${range.label} window (UTC)`],
                  ['bucket_utc', 'flows', 'attacks', 'suspicious', 'bytes'],
                  ...(history ?? []).map(b => [b.t, b.flows, b.attacks, b.susp, Number(b.bytes)]),
                  [],
                  ['protocol', 'flows', 'bytes'],
                  ...(protocols ?? []).map(p => [p.proto, p.flows, p.bytes]),
                  [],
                  ['threat_time', 'kind', 'severity', 'src', 'country', 'description'],
                  ...(threats ?? []).map(t => [(parseDbTime(t.ts)?.toISOString() ?? ''), t.kind, t.severity, t.src, t.src_country, t.descr]),
                ])}
                title="Download the full report as CSV">⬇ CSV</button>
        <button className="abtn" onClick={onClose}>✕ Close</button>
      </div>

      <div style={{ flex: 1, overflowY: 'auto', padding: 16, minHeight: 0 }}>
        {unavailable ? (
          <div className="act-empty" style={{ padding: 40 }}>
            History unavailable — the TimescaleDB stack isn't running.<br />
            <span style={{ fontSize: 11 }}>Start it with <code style={{ color: '#a1a1aa' }}>docker compose up</code> (api + timescaledb + ingestion).</span>
          </div>
        ) : (
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 300px', gap: 16, height: '100%' }}>
            {/* LEFT: chart + summary */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minWidth: 0 }}>
              {/* summary chips */}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 10 }}>
                <div className="stat glass" style={{ padding: '10px 12px' }}>
                  <span className="k">Flows</span>
                  <span className="v" style={{ fontSize: 18 }}>{totals.flows.toLocaleString()}</span>
                </div>
                <div className="stat glass" style={{ padding: '10px 12px' }}>
                  <span className="k">Attacks</span>
                  <span className="v" style={{ fontSize: 18, color: '#f87171' }}>{totals.attacks.toLocaleString()}</span>
                </div>
                <div className="stat glass" style={{ padding: '10px 12px' }}>
                  <span className="k">Suspicious</span>
                  <span className="v" style={{ fontSize: 18, color: '#fbbf24' }}>{totals.susp.toLocaleString()}</span>
                </div>
                <div className="stat glass" style={{ padding: '10px 12px' }}>
                  <span className="k">Volume</span>
                  <span className="v" style={{ fontSize: 18 }}>{(totals.bytes / 1024 ** 3).toFixed(2)} GB</span>
                </div>
              </div>

              {/* traffic chart */}
              <div className="glass" style={{ borderRadius: 12, padding: 14 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
                  <span style={{ fontSize: 12, fontWeight: 600, color: '#fafafa' }}>Traffic over time</span>
                  <span style={{ fontSize: 10.5, color: '#71717a' }}>
                    <span style={{ color: '#d4d4d8' }}>■</span> normal&nbsp;&nbsp;
                    <span style={{ color: '#ef4444' }}>■</span> attack
                  </span>
                </div>
                {n === 0 ? (
                  <div className="act-empty">No data in this window yet.</div>
                ) : (
                  <svg viewBox={`0 0 ${W} ${H}`} width="100%" height={H} preserveAspectRatio="none">
                    {/* bars: grey normal portion + red attack portion stacked */}
                    {history!.map((b, i) => {
                      const hFlows = (b.flows / maxFlows) * chartH
                      const hAtk = (Math.min(b.attacks, b.flows) / maxFlows) * chartH
                      const x = i * barW
                      return (
                        <g key={b.t}>
                          <rect x={x} y={chartH - hFlows} width={barW * 0.85} height={hFlows}
                                fill="rgba(212,212,216,0.35)" rx={1} />
                          <rect x={x} y={chartH - hAtk} width={barW * 0.85} height={hAtk}
                                fill="#ef4444" opacity={0.85} rx={1} />
                        </g>
                      )
                    })}
                    {/* x labels: ~6 ticks */}
                    {history!.map((b, i) =>
                      i % Math.max(1, Math.floor(n / 6)) === 0 ? (
                        <text key={'l' + b.t} x={i * barW + barW / 2} y={H - 6}
                              fill="#52525b" fontSize={9} textAnchor="middle">
                          {new Date(b.t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                        </text>
                      ) : null,
                    )}
                  </svg>
                )}
              </div>

              {/* protocol breakdown (R8) */}
              <div className="glass" style={{ borderRadius: 12, padding: 14 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
                  <span style={{ fontSize: 12, fontWeight: 600, color: '#fafafa' }}>Protocols</span>
                  <span style={{ fontSize: 10.5, color: '#71717a' }}>share of flows in window</span>
                </div>
                {(protocols ?? []).length === 0 ? (
                  <div className="act-empty">No protocol data.</div>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    {protocols!.map(p => {
                      const total = protocols!.reduce((a, x) => a + x.flows, 0) || 1
                      const pct = Math.round((p.flows / total) * 100)
                      const color = p.proto === 'udp' ? '#94a3b8' : p.proto === 'other' ? '#f97316' : '#d4d4d8'
                      return (
                        <div key={p.proto}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, marginBottom: 2 }}>
                            <span style={{ color: '#d4d4d8', textTransform: 'uppercase' }}>{p.proto}</span>
                            <span className="mono" style={{ color: '#71717a' }}>{p.flows.toLocaleString()} ({pct}%)</span>
                          </div>
                          <div style={{ height: 4, background: 'rgba(255,255,255,0.08)', borderRadius: 2 }}>
                            <div style={{ width: `${pct}%`, height: '100%', background: color, borderRadius: 2 }} />
                          </div>
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>

              {/* recent threats table */}
              <div className="glass" style={{ borderRadius: 12, padding: 14, flex: 1, minHeight: 120 }}>
                <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa', marginBottom: 8 }}>
                  Detection history
                </div>
                {(threats ?? []).length === 0 ? (
                  <div className="act-empty">No recorded threats in DB.</div>
                ) : (
                  <table>
                    <thead><tr><th>Time</th><th>Kind</th><th>Source</th><th>Detail</th></tr></thead>
                    <tbody>
                      {threats!.map((t, i) => (
                        <tr key={i} style={{ borderLeft: `3px solid ${SEV_COLORS[t.severity] ?? '#71717a'}` }}>
                          <td className="mono" style={{ color: '#71717a' }}>{fmtDbTime(t.ts)}</td>
                          <td>
                            <span className="badge" style={{
                              background: (SEV_COLORS[t.severity] ?? '#71717a') + '26',
                              color: SEV_COLORS[t.severity] ?? '#a1a1aa',
                            }}>{t.kind}</span>
                          </td>
                          <td>{countryFlag(t.src_country)} <span className="mono">{t.src}</span></td>
                          <td style={{ color: '#a1a1aa' }}>{t.descr}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>

            {/* RIGHT: top sources */}
            <div className="glass" style={{ borderRadius: 12, padding: 14, alignSelf: 'start' }}>
              <div style={{ fontSize: 12, fontWeight: 600, color: '#fafafa', marginBottom: 10 }}>
                Top attack sources ({range.label})
              </div>
              {(sources ?? []).length === 0 ? (
                <div className="act-empty">No suspicious sources recorded.</div>
              ) : (
                sources!.map((s, i) => {
                  const max = sources![0].events || 1
                  const pct = Math.round((s.events / max) * 100)
                  return (
                    <div key={i} style={{ marginBottom: 10 }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5, marginBottom: 3 }}>
                        <span style={{ color: '#d4d4d8' }}>
                          {countryFlag(s.src_country)} {countryName(s.src_country)}
                        </span>
                        <span className="mono" style={{ color: '#71717a' }}>{s.events.toLocaleString()} events</span>
                      </div>
                      <div style={{ height: 4, background: 'rgba(255,255,255,0.08)', borderRadius: 2 }}>
                        <div style={{ width: `${pct}%`, height: '100%', background: '#71717a', borderRadius: 2 }} />
                      </div>
                    </div>
                  )
                })
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
