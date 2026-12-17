// Burst diagnostics: Manila override, in-page 80MB fetch, sequential frames
// every 1.5s + captured page console errors. If drawFlow throws, the console
// shows it and no arcs render.
const puppeteer = require('puppeteer-core')

;(async () => {
  const browser = await puppeteer.launch({
    executablePath: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    headless: 'new',
    args: ['--window-size=1600,900', '--disable-gpu'],
    defaultViewport: { width: 1600, height: 900 },
  })
  const page = await browser.newPage()
  const errors = []
  page.on('console', m => { if (m.type() === 'error' || m.type() === 'warning') errors.push(`[${m.type()}] ${m.text()}`) })
  page.on('pageerror', e => errors.push('[pageerror] ' + e.message))

  await page.evaluateOnNewDocument(() => {
    localStorage.setItem('wic-home-override', JSON.stringify([14.55, 121.02]))
  })
  await page.goto('http://localhost:3000', { waitUntil: 'domcontentloaded' })
  await new Promise(r => setTimeout(r, 8000))

  await page.evaluate(() => {
    window.__dlDone = false
    window.__dl = fetch('https://speed.cloudflare.com/__down?bytes=80000000', { cache: 'no-store' })
      .then(r => r.arrayBuffer())
      .then(b => { window.__dlDone = true; return b.byteLength })
      .catch(() => { window.__dlDone = true })
  })

  for (let i = 0; i < 8; i++) {
    await new Promise(r => setTimeout(r, 1500))
    const st = await page.evaluate(() => ({ done: window.__dlDone }))
    await page.screenshot({ path: `C:/Users/Tristan/AppData/Local/Temp/opencode/burst_f${i}.png` })
    console.log(`frame ${i} done=${st.done}`)
  }
  console.log('--- console errors ---')
  console.log(errors.slice(0, 20).join('\n') || '(none)')
  await browser.close()
})().catch(e => { console.error(e); process.exit(1) })
