// Precise mid-burst capture: Manila override + in-page 80MB fetch; two
// screenshots taken during the transfer (red arcs/stubs expected toward the
// VPN exit while it funnels the download).
const puppeteer = require('puppeteer-core')

;(async () => {
  const browser = await puppeteer.launch({
    executablePath: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    headless: 'new',
    args: ['--window-size=1600,900', '--disable-gpu'],
    defaultViewport: { width: 1600, height: 900 },
  })
  const page = await browser.newPage()
  await page.evaluateOnNewDocument(() => {
    localStorage.setItem('wic-home-override', JSON.stringify([14.55, 121.02]))
  })
  await page.goto('http://localhost:3000', { waitUntil: 'domcontentloaded' })
  await new Promise(r => setTimeout(r, 8000)) // WS connect + first flows

  // fire the 80MB download inside the page; body streams while pending
  await page.evaluate(() => {
    window.__dlDone = false
    window.__dl = fetch('https://speed.cloudflare.com/__down?bytes=80000000', { cache: 'no-store' })
      .then(r => r.arrayBuffer())
      .then(b => { window.__dlDone = true; return b.byteLength })
      .catch(() => { window.__dlDone = true })
  })

  // shot #1 ~5s into the transfer
  await new Promise(r => setTimeout(r, 5000))
  const mid = await page.evaluate(() => ({ done: window.__dlDone }))
  console.log('mid-download, done =', mid.done)
  await page.screenshot({ path: 'C:/Users/Tristan/AppData/Local/Temp/opencode/burst_t5.png' })

  // shot #2 ~12s in
  await new Promise(r => setTimeout(r, 7000))
  const late = await page.evaluate(() => ({ done: window.__dlDone }))
  console.log('late-download, done =', late.done)
  await page.screenshot({ path: 'C:/Users/Tristan/AppData/Local/Temp/opencode/burst_t12.png' })
  console.log('saved burst_t5.png / burst_t12.png')
  await browser.close()
})().catch(e => { console.error(e); process.exit(1) })
