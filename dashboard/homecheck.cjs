// Read the live home marker latlng + the override pref.
const puppeteer = require('puppeteer-core')

;(async () => {
  const browser = await puppeteer.launch({
    executablePath: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    headless: 'new',
    args: ['--window-size=1600,900', '--disable-gpu'],
    defaultViewport: { width: 1600, height: 900 },
  })
  const page = await browser.newPage()
  await page.goto('http://localhost:3000', { waitUntil: 'domcontentloaded' })
  await new Promise(r => setTimeout(r, 6000))
  const out = await page.evaluate(() => {
    const map = window.__wcMap
    let marker = null
    map.eachLayer(l => {
      if (l.getLatLng && l.getElement && l.getElement() && l.getElement().querySelector && l.getElement().querySelector('.mk-home')) {
        const ll = l.getLatLng()
        const p = map.latLngToContainerPoint(ll)
        marker = { lat: ll.lat, lng: ll.lng, x: Math.round(p.x), y: Math.round(p.y) }
      }
    })
    let override = null
    try { for (const k of Object.keys(localStorage)) { if (k.toLowerCase().includes('home')) override = { key: k, val: localStorage.getItem(k) } } } catch {}
    return { marker, override, center: map.getCenter(), zoom: map.getZoom() }
  })
  console.log(JSON.stringify(out, null, 1))
  await browser.close()
})().catch(e => { console.error(e); process.exit(1) })
