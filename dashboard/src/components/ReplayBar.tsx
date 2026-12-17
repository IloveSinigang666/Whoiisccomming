import { useEffect, useRef, useState } from 'react'
import { bus } from '../lib/bus'
import { fetchReplay, type ReplayFlow } from '../lib/api'

interface Props {
  onClose: () => void
}

const WINDOWS = [
  { label: '1H', minutes: 60 },
  { label: '6H', minutes: 360 },
  { label: '24H', minutes: 1440 },
]
const SPEEDS = [60, 300, 1200]

export default function ReplayBar({ onClose }: Props) {
  const [winIdx, setWinIdx] = useState(0)
  const [speedIdx, setSpeedIdx] = useState(1)
  const [playing, setPlaying] = useState(false)
  const [loaded, setLoaded] = useState(0)
  const [replayTs, setReplayTs] = useState<number | null>(null)
  const [progress, setProgress] = useState(0)

  const stopRef = useRef(false)
  const pauseRef = useRef(false)
  const flowsRef = useRef<ReplayFlow[]>([])
  const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

  const load = async () => {
    stopRef.current = true
    const flows = await fetchReplay(WINDOWS[winIdx].minutes)
    flowsRef.current = (flows ?? []).sort((a, b) => a.ts - b.ts)
    setLoaded(flowsRef.current.length)
    setReplayTs(flowsRef.current.length ? flowsRef.current[0].ts : null)
    setProgress(0)
  }

  useEffect(() => {
    load()
    return () => { stopRef.current = true }
  }, [winIdx])

  const play = async () => {
    if (playing) return
    setPlaying(true)
    stopRef.current = false
    pauseRef.current = false
    const flows = flowsRef.current
    if (flows.length < 2) { setPlaying(false); return }
    const speed = SPEEDS[speedIdx]

    for (let i = 1; i < flows.length; i++) {
      while (pauseRef.current && !stopRef.current) await sleep(120)
      if (stopRef.current) break
      const gapMs = Math.min(((flows[i].ts - flows[i - 1].ts) * 1000) / speed, 400)
      if (gapMs > 0) await sleep(gapMs)
      if (stopRef.current) break
      // canvas engine consumes 'flows' batches — one replayed flow per tick
      // (ts normalized to ms like the live WS path so tables render correctly)
      bus.emit('flows', [{ ...flows[i], id: 'replay-' + i, ts: flows[i].ts * 1000 }])
      setReplayTs(flows[i].ts)
      setProgress(Math.round((i / flows.length) * 100))
    }
    setPlaying(false)
  }

  const pause = () => { pauseRef.current = true; setPlaying(false) }
  const stop = () => { stopRef.current = true; setPlaying(false); setProgress(0); setReplayTs(null) }

  return (
    <div id="replay-bar" className="glass-strong fadein">
      <span style={{ fontSize: 12, fontWeight: 700, color: '#fafafa' }}>Time-travel</span>

      <div className="seg" style={{ flex: '0 0 auto' }}>
        {WINDOWS.map((w, i) => (
          <button key={w.label} className={winIdx === i ? 'on' : ''} onClick={() => setWinIdx(i)}>{w.label}</button>
        ))}
      </div>

      <div className="seg" style={{ flex: '0 0 auto' }} title="replay speed vs real time">
        {SPEEDS.map((s, i) => (
          <button key={s} className={speedIdx === i ? 'on' : ''} onClick={() => setSpeedIdx(i)}>x{s}</button>
        ))}
      </div>

      {!playing ? (
        <button className="abtn ok" onClick={play}>Play {loaded.toLocaleString()} flows</button>
      ) : (
        <button className="abtn" onClick={pause}>Pause</button>
      )}
      <button className="abtn danger" onClick={stop}>Stop</button>

      <div style={{ flex: 1, minWidth: 80 }}>
        <div style={{ height: 4, background: 'rgba(255,255,255,0.08)', borderRadius: 2 }}>
          <div style={{ width: progress + '%', height: '100%', background: '#94a3b8', borderRadius: 2, transition: 'width .2s' }} />
        </div>
      </div>
      <span className="mono" style={{ fontSize: 11, color: '#a1a1aa', minWidth: 90, textAlign: 'center' }}>
        {replayTs ? new Date(replayTs * 1000).toLocaleTimeString() : '--:--:--'}
      </span>
      <span style={{ fontSize: 10, color: '#52525b' }}>REPLAY {progress}%</span>

      <button className="abtn" onClick={() => { stop(); onClose() }}>Close</button>
    </div>
  )
}
