import { useEffect, useState } from 'react'
import { fetchDevices } from '../lib/api'
import type { DeviceRecord } from '../lib/types'

interface Props {
  onClose: () => void
}

export default function DevicesView({ onClose }: Props) {
  const [devices, setDevices] = useState<DeviceRecord[] | null>(null)

  useEffect(() => {
    const load = () => fetchDevices().then(d => setDevices(d))
    load()
    const iv = setInterval(load, 10_000)
    return () => clearInterval(iv)
  }, [])

  const real = devices ?? []
  const online = real.filter(d => d.online)

  return (
    <div className="glass-strong center-overlay fadein">
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '12px 16px', borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
        <span style={{ fontSize: 15, fontWeight: 700, color: '#fafafa' }}>Devices</span>
        <span style={{ fontSize: 11, color: '#52525b' }}>{online.length} ONLINE / {real.length} SEEN</span>
        <div style={{ flex: 1 }} />
        <button className="abtn" onClick={onClose}>✕ Close</button>
      </div>

      <div style={{ flex: 1, overflowY: 'auto', padding: 16, minHeight: 0 }}>
        {devices === null ? (
          <div className="act-empty" style={{ padding: 30 }}>
            Devices need the <b>Windows collector</b> running as Administrator
            (it discovers the LAN via ICMP sweep + ARP).<br />
            <span style={{ fontSize: 11 }}>Start it: <code style={{ color: '#a1a1aa' }}>cd agent-windows && .\netscope-collector.exe</code></span>
          </div>
        ) : real.length === 0 ? (
          <div className="act-empty" style={{ padding: 30 }}>
            No LAN devices discovered yet — the collector sweeps your subnet every 60s.
          </div>
        ) : (
          <table>
            <thead>
              <tr><th>Status</th><th>IP Address</th><th>MAC</th><th>Vendor</th><th>Last Seen</th></tr>
            </thead>
            <tbody>
              {real.map(d => (
                <tr key={d.ip + d.mac} className="fadein">
                  <td>
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                      <span style={{ width: 8, height: 8, borderRadius: '50%', background: d.online ? '#10b981' : '#52525b' }} />
                      <span style={{ fontSize: 11, color: d.online ? '#34d399' : '#71717a' }}>{d.online ? 'online' : 'away'}</span>
                    </span>
                  </td>
                  <td className="mono">{d.ip}</td>
                  <td className="mono" style={{ color: '#a1a1aa' }}>{d.mac || '—'}</td>
                  <td style={{ color: '#d4d4d8' }}>{d.vendor || 'Unknown'}{d.new ? <span className="badge b-susp" style={{ marginLeft: 6 }}>NEW</span> : null}</td>
                  <td className="mono" style={{ color: '#71717a' }}>{new Date(d.lastSeen * 1000).toLocaleTimeString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
