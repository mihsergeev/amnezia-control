import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { chromium } from 'playwright'
import { createServer } from 'vite'

const vite = await createServer({ server: { host: '127.0.0.1', port: 0, hmr: false } })
await vite.listen()
const origin = new URL(vite.resolvedUrls.local[0]).origin
const executablePath = process.env.CHROME_PATH || [
  'C:/Program Files/Google/Chrome/Application/chrome.exe', '/usr/bin/chromium', '/usr/bin/google-chrome',
].find(existsSync)
const browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) })

const peerKey = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
const client = {
  public_key: peerKey, name: 'Synthetic client', address: '10.0.0.2', latest_handshake: null,
  rx_bytes: 0, tx_bytes: 0, endpoint: '', has_config: true, note: '',
}
const node = {
  id: 1, name: 'Synthetic server', host: '192.0.2.1', country: 'RU', ssh_port: 22, ssh_user: 'service',
  note: '', group_name: '', position: 0, alert_enabled: false, last_check_ok: true,
  last_check_at: new Date().toISOString(), last_check_info: JSON.stringify({ amnezia_containers: ['amnezia-awg2'] }),
}
const calls = [], errors = []
const iso = (ms = Date.now()) => new Date(ms).toISOString()
let attempt = null
let token = ''
let runs = 0
let busy = true
let failPoll = false
let failCancel = false
let allowObserve = false

function capture(context) {
  context.setDefaultTimeout(8000)
  context.on('page', (page) => page.on('pageerror', (error) => errors.push(error.message)))
  return context.route('**/api/**', async (route) => {
    const request = route.request()
    const { pathname, search } = new URL(request.url())
    const method = request.method()
    const headers = await request.allHeaders()
    const body = request.postData() ? request.postDataJSON() : null
    calls.push({ pathname, method, headers, body, search })
    const reply = (json, status = 200, headers = {}) => route.fulfill({ status, json, headers })
    if (pathname === '/api/client-diagnostics' && method === 'POST') {
      assert.equal(headers.authorization, 'Bearer synthetic-admin')
      assert.deepEqual(body, { server_id: 1, protocol: 'awg', client_id: peerKey })
      if (busy) return reply({}, 429, { 'Retry-After': '15' })
      runs += 1
      token = (runs === 1 ? 'x' : 'y').repeat(43)
      attempt = {
        id: String(runs).padStart(32, '0'), protocol: 'awg', status: 'preparing',
        created_at: iso(), expires_at: iso(Date.now() + 70_000), window_started_at: null,
        browser_observed_at: null, final_sampled_at: null, finished_at: null,
        stages: { browser: 'not_observed', handshake: 'unknown', traffic: 'unknown', egress: 'unknown', rx_bytes: null, tx_bytes: null },
      }
      return reply({ ...attempt, token }, 201)
    }
    if (pathname === '/api/client-diagnostics/observe') {
      assert.equal(method, 'POST')
      assert.equal(search, '')
      assert.equal(headers.cookie, undefined)
      assert.equal(headers.authorization, undefined)
      assert.equal(headers.referer, undefined)
      assert.equal(headers['content-type'], 'application/json')
      assert.deepEqual(body, { token })
      if (!allowObserve) return reply({}, 409, { 'Retry-After': '2' })
      if (attempt.status !== 'waiting') return reply({}, 404)
      Object.assign(attempt, {
        status: 'complete', browser_observed_at: iso(), final_sampled_at: iso(), finished_at: iso(),
        stages: { browser: 'observed', handshake: 'unsupported', traffic: 'observed', egress: 'different', rx_bytes: 37, tx_bytes: 18 },
      })
      return route.fulfill({ status: 204 })
    }
    if (pathname.startsWith('/api/client-diagnostics/')) {
      assert.equal(headers.authorization, 'Bearer synthetic-admin')
      assert.equal(pathname.split('/')[3], attempt.id)
      if (pathname.endsWith('/report')) {
        const { id: _id, ...report } = attempt
        return reply(report, 200, { 'Content-Disposition': 'attachment; filename=client-diagnostic.json' })
      }
      if (method === 'DELETE') {
        if (failCancel) return reply({}, 503)
        attempt.status = 'cancelled'
        attempt.finished_at = iso()
        return route.fulfill({ status: 204 })
      }
      if (failPoll) return reply({}, 503)
      if (attempt.status === 'waiting' && Date.parse(attempt.expires_at) <= Date.now()) {
        Object.assign(attempt, {
          status: 'expired', final_sampled_at: iso(), finished_at: iso(),
          stages: { ...attempt.stages, traffic: 'observed', handshake: 'not_observed', rx_bytes: 9, tx_bytes: 0 },
        })
      }
      return reply(attempt)
    }
    if (pathname === '/api/servers') return reply([node])
    if (pathname === '/api/servers/1/awg') {
      return reply({ container: 'amnezia-awg2', interface: 'awg0', listen_port: 51820, endpoint: '192.0.2.1:51820', address: '10.0.0.1/24', clients: [client] })
    }
    if (pathname === '/api/branding') return reply({ version: null })
    if (pathname === '/api/stats/overview') return reply({ per_server: [] })
    return reply([])
  })
}

function arm(ms = 60_000) {
  Object.assign(attempt, { status: 'waiting', window_started_at: iso(), expires_at: iso(Date.now() + ms) })
}

try {
  const adminContext = await browser.newContext({ locale: 'ru-RU', permissions: ['clipboard-read', 'clipboard-write'] })
  const publicContext = await browser.newContext({ locale: 'en-US', viewport: { width: 320, height: 600 }, colorScheme: 'light' })
  await capture(adminContext)
  await capture(publicContext)
  await adminContext.addInitScript((base) => {
    if (location.origin === base) localStorage.setItem('acontrol_token', 'synthetic-admin')
  }, origin)
  await publicContext.addCookies([{ url: origin, name: 'test-cookie', value: 'unrelated-session' }])
  await publicContext.addInitScript((base) => {
    if (location.origin === base) localStorage.setItem('acontrol_token', 'public-page-must-ignore-this')
  }, origin)
  const admin = await adminContext.newPage()
  await admin.goto(origin)
  await admin.locator('.srv-detail-actions').getByRole('button', { name: 'Клиенты', exact: true }).click()
  const dialog = admin.getByRole('dialog', { name: 'Диагностика подключения' })
  async function open() {
    await admin.getByRole('row', { name: /Synthetic client/ }).getByRole('button', { name: 'Ещё' }).click()
    await admin.getByRole('button', { name: 'Диагностика подключения' }).click()
    await dialog.waitFor()
  }
  await open()
  const start = dialog.getByRole('button', { name: 'Начать проверку', exact: true })
  assert.equal(calls.some(({ pathname }) => pathname === '/api/client-diagnostics'), false, 'opening the client action starts nothing')
  await start.click()
  await dialog.getByRole('alert').getByText(/выполняется другая проверка/).waitFor()
  busy = false
  await start.click()
  await dialog.getByText(/Снимаем начальные показатели/).waitFor()
  const linkBox = dialog.getByRole('textbox', { name: 'Одноразовая ссылка для клиента' })
  assert.equal(await linkBox.count(), 0, 'the token cannot be copied while baseline is pending')

  const publicPage = await publicContext.newPage()
  const diagnosticsRequests = []
  publicPage.on('request', (request) => diagnosticsRequests.push(request.url()))
  await publicPage.goto(`${origin}/client-diagnostic#${token}`)
  const confirm = publicPage.getByRole('button', { name: 'Check connection' })
  await confirm.waitFor()
  assert.equal(publicPage.url(), `${origin}/client-diagnostic`)
  await confirm.evaluate((button) => button.click())
  assert.equal(calls.filter(({ pathname }) => pathname.endsWith('/observe')).length, 0, 'a preview or synthetic click has no effect')
  assert.equal(await publicPage.evaluate((fragment) => JSON.stringify({ localStorage, sessionStorage }).includes(fragment), token), false)
  assert.equal(diagnosticsRequests.some((url) => url.includes(token) || !url.startsWith(origin) || url.includes('/api/')), false)
  assert.equal(await publicPage.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
  await confirm.click()
  await publicPage.getByRole('status').getByText(/still getting ready/).waitFor()

  arm()
  await linkBox.waitFor()
  const generated = new URL(await linkBox.inputValue())
  assert.equal(generated.origin + generated.pathname, `${origin}/client-diagnostic`)
  assert.equal(generated.search, '')
  assert.equal(generated.hash, `#${token}`)
  await dialog.getByRole('button', { name: 'Копировать ссылку' }).click()
  assert.equal(await admin.evaluate(() => navigator.clipboard.readText()), generated.href)
  assert.match(await dialog.getByText(/Осталось/).textContent(), /Осталось [1-9]\d? с/)

  async function download() {
    const pending = admin.waitForEvent('download')
    await dialog.getByRole('button', { name: 'Скачать JSON' }).click()
    const file = await pending
    assert.equal(file.suggestedFilename(), 'client-diagnostic.json')
    const raw = await readFile(await file.path(), 'utf8')
    for (const value of [peerKey, token, 'synthetic-admin', attempt.id, client.name, node.host]) {
      assert.equal(raw.includes(value), false)
    }
    return JSON.parse(raw)
  }
  assert.equal((await download()).status, 'waiting')
  await dialog.getByRole('button', { name: 'Закрыть' }).click()
  await dialog.waitFor({ state: 'detached' })
  assert.equal(attempt.status, 'waiting', 'closing after copying leaves the link valid')
  await open()
  await dialog.getByText(/Ранее выданная ссылка действует/).waitFor()
  assert.equal(await linkBox.count(), 0, 'reopening restores the report without recovering the token')
  await admin.keyboard.press('Escape')
  await dialog.waitFor({ state: 'detached' })
  allowObserve = true
  await confirm.click()
  await publicPage.getByRole('status').getByText('Request received. The administrator will see the result.').waitFor()
  await open()
  await dialog.getByText('Отличается от ожидаемого').waitFor()
  await dialog.getByText('Протокол не даёт этих данных').waitFor()
  assert.equal(await dialog.locator('dd[data-stage="observed"] time').count(), 1)
  assert.equal(await linkBox.count(), 0)
  assert.equal((await download()).stages.egress, 'different')
  const replay = await publicContext.newPage()
  await replay.goto(generated.href)
  await replay.getByRole('button', { name: 'Check connection' }).click()
  await replay.getByRole('status').getByText(/invalid, has already been used, or has expired/).waitFor()
  await replay.goto(`${origin}/client-diagnostic?ignored=1#invalid`)
  await replay.getByRole('status').getByText(/invalid, has already been used, or has expired/).waitFor()
  assert.equal(replay.url(), `${origin}/client-diagnostic`)

  await dialog.getByRole('button', { name: 'Новая проверка' }).click()
  await dialog.getByText(/Снимаем начальные показатели/).waitFor()
  const beforeExpiry = calls.filter(({ pathname }) => pathname.endsWith('/observe')).length
  arm(1600)
  await linkBox.waitFor()
  await dialog.getByText('Время ожидания истекло', { exact: true }).waitFor()
  await dialog.getByText('Не получен', { exact: true }).waitFor()
  assert.equal((await download()).stages.traffic, 'observed', 'traffic can be measured even when the client never submits')
  assert.equal(calls.filter(({ pathname }) => pathname.endsWith('/observe')).length, beforeExpiry)

  await dialog.getByRole('button', { name: 'Новая проверка' }).click()
  await dialog.getByText(/Снимаем начальные показатели/).waitFor()
  failPoll = true
  await dialog.getByText(/Не удалось обновить результат/).waitFor()
  failPoll = false
  arm()
  await linkBox.waitFor()
  failCancel = true
  await dialog.getByRole('button', { name: 'Отменить проверку' }).click()
  await dialog.getByRole('alert').getByText(/Не удалось отменить проверку/).waitFor()
  failCancel = false
  await dialog.getByRole('button', { name: 'Отменить проверку' }).click()
  await dialog.getByText('Наблюдение отменено', { exact: true }).waitFor()
  assert.equal(await linkBox.count(), 0)
  await admin.setViewportSize({ width: 375, height: 667 })
  assert.equal(await dialog.evaluate((element) => element.scrollWidth <= element.clientWidth), true)
  await dialog.getByRole('button', { name: 'Новая проверка' }).click()
  await dialog.getByText(/Снимаем начальные показатели/).waitFor()
  arm()
  await linkBox.waitFor()
  await admin.keyboard.press('Escape')
  await dialog.waitFor({ state: 'detached' })
  assert.equal(attempt.status, 'waiting', 'Escape also leaves the link valid')
  await open()
  await dialog.getByText(/Ранее выданная ссылка действует/).waitFor()
  await dialog.getByRole('button', { name: 'Отменить проверку' }).click()
  await dialog.getByText('Наблюдение отменено', { exact: true }).waitFor()
  assert.deepEqual(errors, [])
  console.log('Client diagnostics passed: client action, busy, baseline, safe public POST and replay, wrong egress, live/final JSON, unopened with traffic, polling recovery and cancellation.')
} finally {
  await browser.close()
  await vite.close()
}
