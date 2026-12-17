const KEY = 'wic-lastview'

export function saveLastView(view: string) {
  try { localStorage.setItem(KEY, view) } catch { /* */ }
}

export function loadLastView(): string | null {
  try { return localStorage.getItem(KEY) } catch { return null }
}
