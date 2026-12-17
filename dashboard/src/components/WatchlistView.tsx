import { useEffect, useState } from 'react'
import { fetchWatchlistStats, type WatchlistRow } from '../lib/api'
import { getWatchlist, removeFromWatchlist } from '../lib/watchlist'
import { bus } from '../lib/bus'
import { countryFlag } from '../lib/geo'
import { fmtDbTime } from '../lib/time'

interface Props {
  onClose: () => void
}

/** R11: pinned IP watchlist with live 24h stats from the database. */
export default function WatchlistView({ onClose }: Props) {
  const [ips, setIps] = useState<string[]>(getWatchlist())
  const [rows, setRows] = useState<WatchlistRow[]>([])

  useEffect(() => {
    const off = bus.on<{ ips: string[] }>('watchlist', ({ ips: i }) => setIps(i))
    return off
  }, [])

  useEffect(() => {
    const load = async () => {
      if (!ips.length) { setRows([]); return }
      setRows((await fetchWatchlistStats(ips)) ?? [])
    }
    load()
    const iv = setInterval(load, 5000)
    return () => clearInterval(iv)
  }, [ips])

  return (
    <div className="center-overlay fadein">
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '12px 16px', borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
        <span style={{ fontSize: 15, fontWeight: 700, color: '#fafafa' }}>⭐ Watchlist</span>
        <span style={{ fontSize: 11, color: '#52525b' }}>{ips.length} PINNED</span>
        <div style={{ flex: 1 }} />
        <button className="abtn" onClick={onClose}>Close</button>
      </div>

      <div style={{ flex: 1, overflowY: 'auto', padding: 16, minHeight: 0 }}>
        {ips.length === 0 ? (
          <div className="act-empty" style={{ padding: 30 }}>
            Nothing pinned yet. Click an arc endpoint on the map to open an IP's
            drawer, then press <b>Pin</b> — pinned IPs get a live 24h stats panel here.
          </div>
        ) : (
          <table>
            <thead>
              <tr><th>IP</th><th>Reputation</th><th>Flows 24h</th><th>Volume 24h</th><th>Last seen</th><th></th></tr>
            </thead>
            <tbody>
              {rows.map(r => (
                <tr key={r.ip} className="fadein">
                  <td className="mono" style={{ color: '#fafafa' }}>{r.ip}</td>
                  <td>
                    {r.knownBad
                      ? <span className="badge b-attack">known-bad</span>
                      : <span className="badge b-normal">clean</span>}
                  </td>
                  <td className="mono" style={{ color: '#a1a1aa' }}>{r.flows.toLocaleString()}</td>
                  <td className="mono" style={{ color: '#a1a1aa' }}>{(r.bytes / 1024 / 1024).toFixed(1)} MB</td>
                  <td className="mono" style={{ color: '#71717a' }}>
                    {fmtDbTime(r.lastSeen)}
                  </td>
                  <td style={{ display: 'flex', gap: 4 }}>
                    <button className="abtn" title="open IP drawer (intel + show on map)"
                            onClick={() => bus.emit('openDrawer', { ip: r.ip })}>pin</button>
                    <button className="abtn danger" onClick={() => removeFromWatchlist(r.ip)}>unpin</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
