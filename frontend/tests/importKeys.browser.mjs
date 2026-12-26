// Actual import dialog with an in-memory API: the password step waits for confirmed SSH keys.
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { createServer } from 'vite'
import { chromium } from 'playwright'

const root = fileURLToPath(new URL('..', import.meta.url)).replaceAll('\\', '/').replace(/\/$/, '')
const fixtureId = root + '/src/__import_keys_workflow.tsx'
const fixture = `import {createRoot} from 'react-dom/client';
import {I18nProvider} from '/src/i18n';import {ImportModal} from '/src/ImportModal';
import '/src/index.css';import '/src/App.css';
createRoot(document.getElementById('root')!).render(<I18nProvider><ImportModal onClose={()=>{}} onDone={()=>{}} onUnauthorized={()=>{}}/></I18nProvider>);`
const vite = await createServer({ root, server: { host: '127.0.0.1', port: 0 }, plugins: [{
  name: 'import-keys-workflow',
  enforce: 'pre',
  resolveId(id) { if (id === '/__import_keys_workflow.tsx') return fixtureId },
  load(id) { if (id === fixtureId) return fixture },
  configureServer(server) {
    server.middlewares.use(async (req, res, next) => {
      if (req.url?.split('?')[0] !== '/__import_keys_workflow.html') return next()
      res.setHeader('Content-Type', 'text/html')
      res.end(await server.transformIndexHtml(req.url, '<html lang="ru"><div id="root"></div><script type="module" src="/__import_keys_workflow.tsx"></script></html>'))
    })
  },
}] })
await vite.listen()
const executablePath = process.env.CHROME_PATH || ['C:/Program Files/Google/Chrome/Application/chrome.exe', '/usr/bin/chromium', '/usr/bin/google-chrome'].find(existsSync)
const browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) })
const url = vite.resolvedUrls.local[0] + '__import_keys_workflow.html'
const key = (n, extra = {}) => ({ host: `192.0.2.${n}`, port: 22, known: false, fingerprint: `SHA256:${String(n).repeat(43)}`.slice(0, 50), key_type: 'ssh-ed25519', error: '', ...extra })

async function open(keys, viewport = { width: 1000, height: 800 }) {
  const page = await browser.newPage({ viewport })
  const imports = []
  await page.route('**/api/**', route => {
    const path = new URL(route.request().url()).pathname
    const body = route.request().postDataJSON()
    if (path === '/api/import/host-keys') return route.fulfill({ json: keys })
    assert.equal(path, '/api/import/bulk')
    imports.push(body)
    return route.fulfill({ json: { results: [{ name: 'a', host: '192.0.2.1', ok: true, server_id: 1, bootstrapped: true, message: 'добавлен и настроен' }] } })
  })
  await page.goto(url)
  await page.getByRole('button', { name: 'Списком' }).click()
  await page.locator('textarea').fill('192.0.2.1 root fixture-password')
  await page.getByRole('button', { name: 'Импортировать' }).click()
  return { page, imports }
}

try {
  const keys = [key(1), key(2), key(3, { known: true }), key(4, { fingerprint: '', key_type: '', error: 'сервер не показал ключ SSH' })]
  const { page, imports } = await open(keys)
  const submit = page.getByRole('button', { name: 'Импортировать с отмеченными ключами' })
  await submit.waitFor()
  assert.equal(imports.length, 0, 'nothing is imported before the keys are shown')
  const boxes = page.locator('.import-key input')
  assert.deepEqual(await boxes.evaluateAll(all => all.map(b => [b.checked, b.disabled])),
    [[false, false], [false, false], [false, false], [false, true]])
  const box = await boxes.nth(0).boundingBox()
  const address = await page.getByText('192.0.2.1:22').boundingBox()
  assert.ok(box.width >= 14 && address.x > box.x + box.width && Math.abs(address.y - box.y) < 8, 'the box stands beside its server')
  if (process.env.SHOT) await page.screenshot({ path: process.env.SHOT })
  await boxes.nth(1).check()
  await submit.click()
  await page.getByText('добавлен и настроен').waitFor()
  assert.deepEqual(imports[0].host_keys, [{ host: '192.0.2.2', port: 22, fingerprint: keys[1].fingerprint }])

  const phone = await open(keys, { width: 375, height: 800 })
  await phone.page.getByRole('button', { name: 'Отметить все' }).click()
  assert.equal(await phone.page.evaluate(() => {
    const card = document.querySelector('.modal').getBoundingClientRect()
    return [...document.querySelectorAll('.modal *')].every(el => {
      const r = el.getBoundingClientRect()
      return r.left >= card.left && r.right <= card.right
    })
  }), true, 'everything stays inside the dialog on a phone')
  if (process.env.SHOT) await phone.page.screenshot({ path: process.env.SHOT.replace('.png', '-phone.png') })
  await phone.page.getByRole('button', { name: 'Импортировать с отмеченными ключами' }).click()
  await phone.page.getByText('добавлен и настроен').waitFor()
  assert.deepEqual(phone.imports[0].host_keys.map(k => k.host), ['192.0.2.1', '192.0.2.2', '192.0.2.3'])

  const none = await open([])
  await none.page.getByText('добавлен и настроен').waitFor()
  assert.deepEqual(none.imports[0].host_keys, [], 'without passwords there is no second step')
  console.log('import keys workflow OK')
} finally {
  await browser.close()
  await vite.close()
}
