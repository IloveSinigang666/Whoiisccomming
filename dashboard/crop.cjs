// Crop screenshots around the home marker over time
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
  await new Promise(r => setTimeout(r, 10000))
  for (let i = 1; i <= 5; i++) {
    await page.screenshot({
      path: `C:/Users/Tristan/AppData/Local/Temp/opencode/crop${i}.png`,
      clip: { x: 620, y: 300, width: 640, height: 460 },
    })
    await new Promise(r => setTimeout(r, 1800))
  }
  await browser.close()
  console.log('done')
})().catch(e => { console.error(e.message); process.exit(1) })
