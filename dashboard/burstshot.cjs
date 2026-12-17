// Burst-visibility verification: set a Manila home override (the VPN drags the
// auto home to Tokyo, degenerating arcs), run a real download, screenshot the
// map mid-burst. Red arcs/stubs toward the VPN = the fix works.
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
    localStorage.setItem('wic-home-override', JSON.stringify([14.55, 121.02])) // Manila
  })
  await page.goto('http://localhost:3000', { waitUntil: 'domcontentloaded' })
  await new Promise(r => setTimeout(r, 25000)) // download runs meanwhile
  const st = await page.evaluate(() => {
    const map = window.__wcMap
    let marker = null
    map.eachLayer(l => {
      if (l.getLatLng && l.getElement && l.getElement().querySelector && l.getElement().querySelector('.mk-home')) {
        const ll = l.getLatLng()
        marker = { lat: +ll.lat.toFixed(3), lng: +ll.lng.toFixed(3) }
      }
    })
    return marker
  })
  console.log('home marker now:', JSON.stringify(st))
  await page.screenshot({ path: 'C:/Users/Tristan/AppData/Local/Temp/opencode/burst_red.png' })
  console.log('saved burst_red.png')
  await browser.close()
})().catch(e => { console.error(e); process.exit(1) })
