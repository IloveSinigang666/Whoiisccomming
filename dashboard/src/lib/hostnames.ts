/**
 * Batched PTR hostname resolution.
 *
 * Components call hostnames() for display; unknown IPs are queued and resolved
 * in ONE batched GET /api/resolve call every 800ms (never per-IP spam). The
 * result is fanned out on the bus so every table re-renders once per batch.
 * Cache holds 5000 entries; negatives cached 60s so dead PTRs don't refetch.
 */
import { useEffect, useState } from 'react'
import { bus } from './bus'
import { fetchResolve } from './api'

const cache = new Map<string, { name: string; until: number }>()
const pending = new Set<string>()
let timer: ReturnType<typeof setTimeout> | null = null

function flush() {
  timer = null
  if (!pending.size) return
  const wanted = [...pending].slice(0, 200)
  pending.clear()
  fetchResolve(wanted).then(res => {
    if (!res) return // API down — negatives already cached short-term
    for (const [ip, name] of Object.entries(res)) {
      cache.set(ip, { name, until: Date.now() + (name ? 3600 : 60) * 1000 })
    }
    bus.emit('hostnames', { ips: Object.keys(res) })
  }).catch(() => {})
}

/** Resolve-and-forget: queues IPs not cached; returns any known name now. */
export function hostnames(ips: string[]): Record<string, string> {
  const now = Date.now()
  const out: Record<string, string> = {}
  let missing = false
  for (const ip of ips) {
    if (!ip) continue
    const hit = cache.get(ip)
    if (hit && hit.until > now) {
      if (hit.name) out[ip] = hit.name
    } else {
      missing = true
      if (!pending.has(ip)) {
        if (cache.size > 5000) cache.clear()
        pending.add(ip)
      }
    }
  }
  if (missing && !timer) timer = setTimeout(flush, 800)
  return out
}

/**
 * React helper: useHostnames(ips) re-renders when a resolve batch lands.
 * Call it during render with the IPs currently visible.
 */
export function useHostnames(ips: string[]): Record<string, string> {
  const [, tick] = useState(0)
  useEffect(() => {
    const off = bus.on<{ ips: string[] }>('hostnames', () => tick(n => n + 1))
    return off
  }, [])
  return hostnames(ips)
}
