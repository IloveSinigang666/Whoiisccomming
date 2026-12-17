// Visible crash overlay: any uncaught error shows as red text on screen.
// (The dashboard is dark — a silent crash otherwise looks like a black screen.)

declare global {
  interface Window {
    __lastError?: string
  }
}

function showError(msg: string) {
  if (window.__lastError === msg) return
  window.__lastError = msg
  let el = document.getElementById('crash-overlay')
  if (!el) {
    el = document.createElement('div')
    el.id = 'crash-overlay'
    el.style.cssText =
      'position:fixed;top:0;left:0;right:0;z-index:99999;background:#7f1d1d;color:#fecaca;' +
      'font:12px/1.5 ui-monospace,Consolas,monospace;padding:10px 14px;white-space:pre-wrap;'
    document.body.appendChild(el)
  }
  el.textContent = '⚠ Runtime error — paste this line for support:\n' + msg
}

export function installErrorOverlay() {
  window.addEventListener('error', e => showError(e.message))
  window.addEventListener('unhandledrejection', e => showError(String((e as PromiseRejectionEvent).reason)))
}
