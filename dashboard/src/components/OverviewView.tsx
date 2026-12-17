import { useEffect, useState } from 'react'
import { fetchHealth, fetchOverview } from '../lib/api'
import { countryFlag } from '../lib/geo'
import type { OverviewData } from '../lib/api'

interface Props {
  onClose: () => void
  onNavigate: (v: 'traffic' | 'devices' | 'threats' | 'reports' | 'servers' | 'settings') => void
}

export default function OverviewView({ onClose, onNavigate }: Props) {
  const [d, setD] = useState<OverviewData | null>(null)
  const [health, setHealth] = useState<{ mode: string } | null>(null)
  const [baseline, setBaseline] = useState<{ avgMb: number; nowMb: number; ratio: number; flag: boolean } | null>(null)

  useEffect(() => {
    const load = async () => {
      setD(await fetchOverview())
      setHealth(await fetchHealth())
    }
    load()
    const iv = setInterval(load, 3000)
    return () => clearInterval(iv)
  }, [])

  // baseline anomaly context (7-day hourly avg vs last hour) — from /api/stats
  useEffect(() => {
    const load = async () => {
      try {
        const s = await fetch(`${String((import.meta as any).env?.VITE_API_URL ?? 'http://localhost:8000')}/api/stats`).then(r => r.json())
        setBaseline(s?.baseline ?? null)
      } catch { setBaseline(null) }
    }
    load()
    const iv = setInterval(load, 10000)
    return () => clearInterval(iv)
  }, [])

  const rows: { icon: string; label: string; value: string; sub?: string; go?: Parameters<typeof onNavigate>[0] }[] = [
    {
      icon: '🌍', label: 'Map / Traffic',
      value: `${d?.flowsPerMinReal ?? 0}/min`,
      sub: `${d?.inPerMin ?? 0} in · ${d?.outPerMin ?? 0} out (real)`,
      go: 'traffic',
    },
    {
      icon: '🖥️', label: 'Devices',
      value: String(d?.devicesOnline ?? 0),
      sub: 'online (ARP seen)',
      go: 'devices',
    },
    {
      icon: '⚠️', label: 'Threats',
      value: String(d?.threatsToday ?? 0),
      sub: 'detected today' + (d?.beaconsToday ? ` - ${d.beaconsToday} beacons` : ''),
      go: 'threats',
    },
    {
      icon: '📊', label: 'Reports data',
      value: (d?.reportsRows ?? 0).toLocaleString(),
      sub: 'flows stored',
      go: 'reports',
    },
    {
      icon: '🖧', label: 'Servers',
      value: String(d?.servers ?? 0),
      sub: 'monitored',
      go: 'servers',
    },
    {
      icon: '💻', label: 'System',
      value: d?.cpu != null ? `${d.cpu}% CPU · ${d.mem}% MEM` : '—',
      sub: d?.cpu != null ? 'collector live' : 'collector off',
      go: 'settings',
    },
  ]

  return (
    <div className="center-overlay fadein">
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '12px 16px', borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
        <span style={{ fontSize: 15, fontWeight: 700, color: '#fafafa' }}>📋 Overview</span>
        <span style={{ fontSize: 11, color: '#52525b' }}>EVERY SECTION, ONE GLANCE</span>
        <span className="badge b-normal" style={{ marginLeft: 'auto' }}>mode: {health?.mode ?? '—'}</span>
        <button className="abtn" onClick={onClose}>✕ Close</button>
      </div>

      <div style={{ flex: 1, overflowY: 'auto', padding: 16, minHeight: 0 }}>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
          {rows.map(r => (
            <button key={r.label} className="glass stat" style={{ padding: 16, textAlign: 'left', cursor: r.go ? 'pointer' : 'default' }}
                    onClick={() => r.go && onNavigate(r.go)}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                <span>{r.icon}</span>
                <span style={{ fontSize: 12, fontWeight: 600, color: '#fafafa' }}>{r.label}</span>
                {r.go && <span style={{ marginLeft: 'auto', fontSize: 10, color: '#52525b' }}>view →</span>}
              </div>
              <div style={{ fontSize: 20, fontWeight: 700, color: '#fafafa' }}>{r.value}</div>
              <div style={{ fontSize: 10.5, color: '#71717a' }}>{r.sub}</div>
            </button>
          ))}
        </div>

        <div style={{ marginTop: 14, display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          {baseline && (
            <span className="badge" style={{
              background: baseline.flag ? 'rgba(239,68,68,.14)' : 'rgba(212,212,216,.08)',
              color: baseline.flag ? '#f87171' : '#a1a1aa',
              border: `1px solid ${baseline.flag ? 'rgba(239,68,68,.3)' : 'rgba(255,255,255,.08)'}`,
            }}>
              {baseline.flag ? '⚠ ' : '◷ '}
              last hour {baseline.nowMb.toFixed(0)}MB vs 7-day hourly avg {baseline.avgMb.toFixed(0)}MB ({baseline.ratio.toFixed(1)}×)
              {baseline.flag ? ' — unusually high for this hour' : ' — in line with this hour'}
            </span>
          )}
          <span style={{ fontSize: 11, color: '#71717a' }}>
            {countryFlag('PH')} All numbers computed live from the pipeline + database — no simulated values.
          </span>
        </div>
      </div>
    </div>
  )
}
