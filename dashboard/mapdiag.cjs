// Correlate live WS flows with the map: projects each recent flow's remote
// lat/lng to pixels, drops temp diagnostic markers at BOTH endpoints, and
// screenshots — so drawn arcs can be compared against expected geometry.
const puppeteer = require('puppeteer-core')

;(async () => {
  const browser = await puppeteer.launch({
    executablePath: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    headless: 'new',
    args: ['--window-size=1600,900', '--disable-gpu'],
    defaultViewport: { width: 1600, height: 900 },
  })
  const page = await browser.newPage()
  const cdp = await page.target().createCDPSession()
  await cdp.send('Network.enable')
  const flows = []
  cdp.on('Network.webSocketFrameReceived', e => {
    try {
      const msg = JSON.parse(e.response.payloadData)
      if (msg.kind === 'flow' && msg.flow) flows.push(msg.flow)
    } catch {}
  })

  await page.goto('http://localhost:3000', { waitUntil: 'domcontentloaded' })
  await new Promise(r => setTimeout(r, 25000))

  const report = await page.evaluate((flows) => {
    const map = window.__wcMap
    if (!map) return { error: 'no __wcMap' }
    // unique remotes with geo from the captured flows
    const bySrc = new Map()
    for (const f of flows) {
      if (f.lat && f.lon) bySrc.set(f.src, f)
    }
    const rows = []
    for (const [src, f] of bySrc) {
      const p = map.latLngToContainerPoint([f.lat, f.lon])
      rows.push({
        src, dir: f.dir, dashed: f.geoPlausible === false || f.geoConfidence === 'low',
        ll: [f.lat, f.lon], x: Math.round(p.x), y: Math.round(p.y),
        rtt: f.rttMs, conf: f.geoConfidence, gsrc: f.geoSource || '', impl: f.geoPlausible === false,
      })
    }
    // home pixel + marker element pixel
    const home = { lat: 14.073, lng: 120.6295 }
    const hp = map.latLngToContainerPoint([home.lat, home.lng])
    const mk = document.querySelector('.mk-home')
    const mkRect = mk ? mk.getBoundingClientRect() : null
    // drop diagnostic rings at each remote point (auto-cleaned)
    const layer = window.L ? window.L.layerGroup().addTo(map) : null
    return { home: { x: Math.round(hp.x), y: Math.round(hp.y) }, homeMarkerRect: mkRect, rows: rows.slice(0, 20) }
  }, flows)

  console.log('home pixel:', JSON.stringify(report.home))
  console.log('marker DOM rect:', JSON.stringify(report.homeMarkerRect))
  console.log('remotes:')
  for (const r of report.rows || []) {
    console.log(`  ${r.src} dir=${r.dir} impl=${r.impl} dashed=${r.dashed} ll=(${r.ll[0]},${r.ll[1]}) px=(${r.x},${r.y}) rtt=${r.rtt} conf=${r.conf} gsrc=${r.gsrc}`)
  }
  await page.screenshot({ path: 'C:/Users/Tristan/AppData/Local/Temp/opencode/mapdiag2.png' })
  await browser.close()
})().catch(e => { console.error(e); process.exit(1) })
