import { useEffect, useState } from 'react'
import { bus } from '../lib/bus'
import { fetchStats } from '../lib/api'
import type { StatsSnapshot } from '../lib/types'

export default function StatsRow() {
  const [stats, setStats] = useState<StatsSnapshot | null>(null)

  useEffect(() => {
    // real stats from the API every 3s; WS events update the live count too
    const load = () => fetchStats().then(s => s && setStats(s))
    load()
    const iv = setInterval(load, 3000)
    const off = bus.on<StatsSnapshot>('stats', s => setStats(s))
    return () => { clearInterval(iv); off() }
  }, [])

  const s: StatsSnapshot = stats ?? { activeFlows: 0, flowTrend: '—', trafficGb: 0, threats: 0, countries: 0 }
  // real sensors only — 'sim' (if it ever appears in bySource) is excluded
  let active = s.activeFlows
  if (stats?.bySource) {
    active = Object.entries(stats.bySource)
      .filter(([k]) => k !== 'sim')
      .reduce((acc, [, v]) => acc + v.activeFlows, 0)
  }

  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 12, pointerEvents: 'auto' }}>
      <div className="glass-strong stat">
        <span className="k">Active Flows (real)</span>
        <span className="v">{active.toLocaleString()}</span>
        <span className="s">{s.flowTrend ?? '—'}</span>
      </div>
      <div className="glass-strong stat">
        <span className="k">Traffic 24h</span>
        <span className="v">{s.trafficGb ?? 0} GB</span>
        <span className="s">{stats?.bySource ? 'database' : '—'}</span>
      </div>
      <div className="glass-strong stat">
        <span className="k">Threats 24h</span>
        <span className="v">{s.threats ?? 0}</span>
        <span className="s">detector + database</span>
      </div>
      <div className="glass-strong stat">
        <span className="k">Countries 24h</span>
        <span className="v">{s.countries ?? 0}</span>
        <span className="s">{stats ? 'database' : '—'}</span>
      </div>
    </div>
  )
}
