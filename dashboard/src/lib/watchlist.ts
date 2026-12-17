// R11: pinned IP watchlist (localStorage-persisted, bus-notified)
import { bus } from './bus'

const KEY = 'wic-watchlist'

export function getWatchlist(): string[] {
  try {
    return JSON.parse(localStorage.getItem(KEY) ?? '[]') as string[]
  } catch {
    return []
  }
}

export function inWatchlist(ip: string): boolean {
  return getWatchlist().includes(ip)
}

export function addToWatchlist(ip: string) {
  if (!ip) return
  const list = getWatchlist()
  if (!list.includes(ip)) {
    list.push(ip)
    try { localStorage.setItem(KEY, JSON.stringify(list.slice(0, 100))) } catch { /* private mode */ }
    bus.emit('watchlist', { ips: getWatchlist() })
  }
}

export function removeFromWatchlist(ip: string) {
  try { localStorage.setItem(KEY, JSON.stringify(getWatchlist().filter(x => x !== ip))) } catch { /* */ }
  bus.emit('watchlist', { ips: getWatchlist() })
}
