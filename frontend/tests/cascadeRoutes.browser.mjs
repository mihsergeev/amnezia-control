// Exercises the real route editor with a synthetic, in-memory API; no gateway is contacted.
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { mkdir, writeFile } from 'node:fs/promises'
import { createServer } from 'vite'
import { chromium } from 'playwright'
const artifacts = process.env.CASCADE_TEST_ARTIFACTS || 'C:/tmp/acontrol-site-check-08447'
await mkdir(artifacts, { recursive: true })
const server = await createServer({ server: { host: '127.0.0.1', port: 0 } })
await server.listen()
const executablePath = process.env.CHROME_PATH || ['C:/Program Files/Google/Chrome/Application/chrome.exe', '/usr/bin/chromium', '/usr/bin/google-chrome'].find(existsSync)
const browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) })
const errors = []
const checks = []
// The server validator has separate Python tests. These responses model its canonical contract,
// including outputs where Python IDNA2003 differs from browser URL processing.
function canonical(raw) {
  const value = raw.trim().replace(/\.+$/, '').toLowerCase()
  const known = { 'faß.example': 'fass.example', 'bücher.example': 'xn--bcher-kva.example' }
  if (value === 'api.ipify.org') return { valid: false, error: 'reserved_destination' }
  if (known[value]) return { valid: true, destination: known[value] }
  if (value === '192.0.2.0/24') return { valid: true, destination: value }
  if (/^[a-z][a-z0-9.-]*\.[a-z]+$/.test(value)) return { valid: true, destination: value }
  return { valid: false, error: 'invalid_destination' }
}
async function fixture(count = 16, width = 1100, theme = 'dark', language = 'ru') {
  const page = await browser.newPage({ viewport: { width, height: 900 }, colorScheme: theme })
  page.setDefaultTimeout(10000)
  page.on('pageerror', (error) => errors.push(error.message))
  await page.addInitScript(({ theme, language }) => { localStorage.setItem('acontrol_lang', language); localStorage.setItem('acontrol_theme', theme) }, { theme, language })
  const calls = []
  const control = { saveStatus: 200, previewStatus: 200, saveDelay: 0, previewDelay: 0, httpStatus: 200, httpDelay: 0, httpResults: null, httpSource: null }
  await page.route('**/api/cascades/**', async (route) => {
    const request = route.request()
    const body = request.postDataJSON()
    const path = new URL(request.url()).pathname
    calls.push({ path, method: request.method(), body })
    if (path.endsWith('/routes/state') && request.method() === 'GET') {
      return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ state: 'synced', applied_country: 'RU', desired_country: 'RU' }) })
    }
    const preview = path.endsWith('/preview')
    const http = path.endsWith('/http-check')
    const status = http ? control.httpStatus : preview ? control.previewStatus : control.saveStatus
    const delay = http ? control.httpDelay : preview ? control.previewDelay : control.saveDelay
    const data = status === 200 ? http ? {
      source: control.httpSource || { via: body.via, server_id: body.via === 'entry' ? 1 : 2 },
      results: body.destinations.map((destination, index) => ({ destination, scheme: body.scheme, ...(control.httpResults?.[index] || (destination.includes('/') ? { status: 'not_applicable', reason: 'cidr_not_http' } : { status: 'response', http_status: 200 })), timings_ms: { dns: 1.2, tcp: 4.1, tls: 8.3, total: 15.6 } })),
      timeout_seconds: 3, budget_seconds: 12, draft_applied: false,
    } : preview ? { results: body.destinations.map(canonical) } : { id: Number(path.split('/')[3]), entry_server_id: 1, exit_server_id: 2, entry_ip: '192.0.2.10', exit_ip: '198.51.100.20', routes: body.routes } : { detail: 'Synthetic route failure' }
    if (delay) await new Promise((resolve) => setTimeout(resolve, delay))
    if (page.isClosed()) return
    await route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(data) }).catch((error) => { if (!page.isClosed()) throw error })
  })
  await page.goto(`${server.resolvedUrls.local[0]}tests/fixtures/cascade-routes.html?count=${count}`)
  await page.getByRole('dialog').waitFor()
  return { page, calls, control }
}
const rowList = (page) => page.locator('.cascade-route-row')
const save = (page) => page.getByRole('button', { name: 'Применить маршруты', exact: true })
const input = (page) => page.getByRole('textbox', { name: 'По одному адресу на строку', exact: true })
async function validate(page, text) { await input(page).fill(text); await page.getByRole('button', { name: 'Проверить адреса', exact: true }).click(); await page.locator('.cascade-route-preview').waitFor() }
async function agree(page, action) { page.once('dialog', (dialog) => dialog.accept()); await action() }
async function waitAttribute(page, name, value) { await page.waitForFunction(({ name, value }) => document.querySelector('output')?.getAttribute(name) === value, { name, value }) }
try {
  {
    const page = await browser.newPage()
    const body = await server.transformIndexHtml('/cascade-delete-test', '<!doctype html><html><head></head><body></body></html>')
    await page.route('**/cascade-delete-test', (route) => route.fulfill({ contentType: 'text/html', body }))
    await page.goto(`${server.resolvedUrls.local[0]}cascade-delete-test`)
    const present = { status: 200, json: { id: 91 } }
    const missing = { status: 404, json: { detail: 'Каскад не найден' } }
    const gatewayTimeout = { status: 504, contentType: 'text/html', body: '<html>Gateway timeout</html>' }
    async function deletion(deleteReply, getReply) {
      const path = '**/api/cascades/91'
      const methods = []
      const handle = async (route) => {
        const method = route.request().method()
        methods.push(method)
        if (method === 'DELETE' && deleteReply === null) return route.abort('failed')
        return route.fulfill(method === 'DELETE' ? deleteReply : getReply)
      }
      await page.route(path, handle)
      try {
        const result = await page.evaluate(async () => {
          const { deleteCascade } = await import('/src/api.ts')
          try {
            await deleteCascade(91)
            return { ok: true }
          } catch (error) {
            return { status: error.status, message: error.message }
          }
        })
        return { result, methods }
      } finally {
        await page.unroute(path, handle)
      }
    }
    for (const reply of [null, gatewayTimeout]) {
      assert.deepEqual(await deletion(reply, missing), { result: { ok: true }, methods: ['DELETE', 'GET'] })
    }
    for (const reply of [present, { status: 404, json: { error: 'Not found' } }]) {
      const { result, methods } = await deletion(gatewayTimeout, reply)
      assert.equal(result.status, 504)
      assert.deepEqual(methods, ['DELETE', 'GET'])
    }
    for (const status of [409, 502, 504]) {
      const message = `Cascade error ${status}`
      assert.deepEqual(await deletion({ status, json: { detail: message } }, missing), {
        result: { status, message }, methods: ['DELETE'],
      })
    }
    checks.push('cascade delete confirms absence after a lost response and never repeats the deletion')
    await page.close()
  }
  {
    const { page, calls, control } = await fixture()
    assert.equal(await rowList(page).count(), 16)
    assert.equal(await save(page).isDisabled(), true)
    assert.equal(calls.filter(({ method }) => method !== 'GET').length, 0, 'opening a draft only observes rule state, never applies routes')
    assert.equal(await page.locator('.cascade-route-node').count(), 2)
    assert.equal(await page.getByText('Entry server', { exact: false }).count(), 1)
    await page.getByRole('checkbox', { name: 'Выбрать правило 1', exact: true }).check()
    await page.getByRole('checkbox', { name: 'Выбрать правило 2', exact: true }).check()
    await page.getByRole('searchbox', { name: 'Поиск по адресу' }).fill('r16.')
    assert.equal(await rowList(page).count(), 1)
    assert.equal(await rowList(page).first().getAttribute('data-priority'), '16')
    assert.match(await page.locator('.cascade-route-selection').textContent(), /Выбрано: 2, скрыто поиском: 2/)
    await page.getByRole('combobox', { name: 'Направление выбранных', exact: true }).selectOption('exit')
    await page.getByRole('button', { name: 'Применить к 2', exact: true }).click()
    await page.getByRole('button', { name: 'Снять выбор', exact: true }).click()
    await page.getByRole('searchbox', { name: 'Поиск по адресу' }).fill('')
    assert.equal(await page.getByRole('combobox', { name: 'Направление правила 1', exact: true }).inputValue(), 'exit')
    await page.getByRole('button', { name: 'Редактировать правило 2', exact: true }).click()
    await page.getByRole('textbox', { name: 'Домен, IPv4 или подсеть', exact: true }).fill('BÜCHER.example.')
    await page.getByRole('spinbutton', { name: 'Приоритет', exact: true }).fill('1')
    await page.getByRole('button', { name: 'Применить правило', exact: true }).click()
    await page.locator('.cascade-route-editor').waitFor({ state: 'hidden' })
    assert.match(await rowList(page).first().textContent(), /xn--bcher-kva.example/)
    await page.getByRole('button', { name: 'Удалить правило 16', exact: true }).click()
    assert.equal(await rowList(page).count(), 15)
    await validate(page, ' New.Example.com. \nr3.example.com\nbad address\nNEW.EXAMPLE.COM\nchild.r1.example.com\n192.0.2.0/24\n192.0.2.1/24\napi.ipify.org\nfaß.example')
    assert.match(await page.locator('.cascade-route-preview').textContent(), /К добавлению: 4, пропущено: 5/)
    assert.match(await page.locator('.cascade-route-preview').textContent(), /Пересекается с правилом/)
    assert.equal(await page.locator('.cascade-route-preview li').count(), 9)
    await page.getByRole('button', { name: 'Добавить 4', exact: true }).click()
    assert.equal(await rowList(page).count(), 19)
    assert.match(await page.locator('.cascade-route-preview').textContent(), /Пропуск: неверный/)
    assert.equal(await save(page).isEnabled(), true, 'adding valid addresses leaves a direct save path and a read-only skip report')
    assert.equal(await input(page).inputValue(), '')
    await page.getByRole('checkbox', { name: 'Выбрать правило 1', exact: true }).check()
    control.saveStatus = 500
    await agree(page, () => save(page).click())
    await page.getByRole('alert').filter({ hasText: 'Synthetic route failure' }).waitFor()
    assert.equal(await rowList(page).count(), 19)
    assert.equal(await page.getByRole('checkbox', { name: 'Выбрать правило 1', exact: true }).isChecked(), true)
    control.saveStatus = 200
    control.saveDelay = 500
    await agree(page, async () => page.locator('form').evaluate((form) => { form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })); form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })) }))
    await waitAttribute(page, 'data-saved', '1')
    const puts = calls.filter(({ method }) => method === 'PUT')
    assert.equal(puts.length, 2, 'one failed request and one retry despite double submit')
    assert.equal(puts[1].body.routes.length, 19)
    assert.deepEqual(puts[1].body.routes.slice(-4), [
      { destination: 'new.example.com', via: 'exit' }, { destination: 'child.r1.example.com', via: 'exit' },
      { destination: '192.0.2.0/24', via: 'exit' }, { destination: 'fass.example', via: 'exit' },
    ])
    assert.equal(puts[1].body.routes[0].destination, 'xn--bcher-kva.example')
    assert.equal(puts[1].body.routes[1].destination, 'r1.example.com')
    checks.push('16-rule list; global search priorities; hidden selection; bulk direction; normalized edit/reorder/delete; canonical batch statuses/overlap; atomic PUT; failure preservation and double-submit guard')
    await page.close()
  }
  {
    const { page, calls } = await fixture(99)
    await validate(page, 'one.example\ntwo.example')
    assert.equal(await page.getByRole('button', { name: 'Добавить 2', exact: true }).isDisabled(), true)
    assert.match(await page.locator('.cascade-route-preview').textContent(), /Лимит 100 правил. Свободно: 1/)
    assert.equal(await rowList(page).count(), 99)
    await validate(page, 'one.example')
    await page.getByRole('button', { name: 'Добавить 1', exact: true }).click()
    assert.equal(await rowList(page).count(), 100)
    assert.equal(await page.getByRole('button', { name: 'Добавить правило', exact: true }).isDisabled(), true)
    assert.equal(calls.filter(({ method }) => method === 'PUT').length, 0)
    checks.push('100-rule cap refuses whole oversized batch and accepts exactly one available slot')
    await page.close()
  }
  {
    const { page, calls, control } = await fixture()
    control.previewDelay = 500
    await input(page).fill('old.example')
    await page.getByRole('button', { name: 'Проверить адреса', exact: true }).click()
    await input(page).fill('new.example')
    await page.getByRole('button', { name: 'Проверить адреса', exact: true }).waitFor()
    await page.waitForTimeout(600)
    assert.equal(await page.locator('.cascade-route-preview').count(), 0, 'stale preview never validates changed text')
    control.previewStatus = 500
    control.previewDelay = 0
    await page.getByRole('button', { name: 'Проверить адреса', exact: true }).click()
    await page.getByRole('alert').waitFor()
    assert.equal(await input(page).inputValue(), 'new.example')
    control.previewStatus = 401
    await page.getByRole('button', { name: 'Проверить адреса', exact: true }).click()
    await waitAttribute(page, 'data-unauthorized', '1')
    control.previewStatus = 200
    await page.getByRole('button', { name: 'Очистить ввод', exact: true }).click()
    await page.getByRole('combobox', { name: 'Направление правила 1', exact: true }).selectOption('exit')
    control.saveDelay = 500
    await agree(page, () => save(page).click())
    await page.evaluate(() => window.dispatchEvent(new Event('switch-cascade')))
    await waitAttribute(page, 'data-cascade', '2')
    await page.waitForTimeout(650)
    assert.equal(await page.locator('output').getAttribute('data-saved'), '0', 'stale save must not replace a different cascade')
    assert.equal(await page.getByRole('combobox', { name: 'Направление правила 1', exact: true }).inputValue(), 'entry')
    assert.equal(await save(page).isDisabled(), true)
    assert.equal(calls.filter(({ method }) => method === 'PUT').length, 1)
    checks.push('stale preview ignored; validation failure preserves input; preview 401 delegated; cascade identity reset ignores stale save')
    await page.close()
  }
  {
    const { page, control } = await fixture()
    await page.getByRole('combobox', { name: 'Направление правила 1', exact: true }).selectOption('exit')
    page.once('dialog', (dialog) => dialog.dismiss())
    await page.getByRole('button', { name: 'Закрыть', exact: true }).click()
    assert.equal(await page.getByRole('dialog').count(), 1)
    page.once('dialog', (dialog) => dialog.dismiss())
    await page.keyboard.press('Escape')
    assert.equal(await page.getByRole('dialog').count(), 1)
    control.saveStatus = 401
    await agree(page, () => save(page).click())
    await waitAttribute(page, 'data-unauthorized', '1')
    await agree(page, () => page.getByRole('button', { name: 'Отменить изменения', exact: true }).click())
    assert.equal(await save(page).isDisabled(), true)
    assert.equal(await page.getByRole('combobox', { name: 'Направление правила 1', exact: true }).inputValue(), 'entry')
    await page.getByRole('button', { name: 'Закрыть', exact: true }).click()
    assert.equal(await page.getByRole('dialog').count(), 0)
    checks.push('close/Escape unsaved confirmation; save 401 delegated; cancel restores original draft; no-op save disabled')
    await page.close()
  }
  {
    const { page } = await fixture(0, 320, 'light')
    await page.getByRole('button', { name: 'Добавить правило', exact: true }).click()
    await page.getByRole('textbox', { name: 'Домен, IPv4 или подсеть', exact: true }).fill('BÜCHER.example.')
    await page.getByRole('button', { name: 'Применить правило', exact: true }).click()
    await page.locator('.cascade-route-editor').waitFor({ state: 'hidden' })
    assert.equal(await rowList(page).count(), 1)
    assert.match(await rowList(page).first().textContent(), /xn--bcher-kva.example/)
    await page.getByRole('button', { name: 'Редактировать правило 1', exact: true }).click()
    assert.equal(await page.getByRole('combobox', { name: 'Направление правила 1', exact: true }).isDisabled(), true, 'concurrent row edits are blocked')
    await page.getByRole('textbox', { name: 'Домен, IPv4 или подсеть', exact: true }).fill('api.ipify.org')
    await page.getByRole('button', { name: 'Применить правило', exact: true }).click()
    await page.getByRole('alert').filter({ hasText: 'зарезервирован' }).waitFor()
    await page.getByRole('textbox', { name: 'Домен, IPv4 или подсеть', exact: true }).fill('new.example')
    await page.getByRole('spinbutton', { name: 'Приоритет', exact: true }).fill('0')
    await page.getByRole('button', { name: 'Применить правило', exact: true }).click()
    await page.getByRole('alert').filter({ hasText: 'Укажите приоритет' }).waitFor()
    await page.getByRole('button', { name: 'Отмена', exact: true }).click()
    assert.equal(await page.getByRole('combobox', { name: 'Направление правила 1', exact: true }).isEnabled(), true)
    checks.push('320px single add/edit; server canonical IDN; reserved/priority rejection; competing row mutations disabled')
    await page.close()
  }
  {
    const { page, control } = await fixture()
    await page.getByRole('combobox', { name: 'Направление правила 1', exact: true }).selectOption('exit')
    await page.evaluate(() => window.dispatchEvent(new Event('poll-routes')))
    assert.equal(await rowList(page).count(), 16, 'polling route props must not discard a draft')
    control.saveDelay = 500
    await agree(page, () => save(page).click())
    await page.evaluate(() => window.dispatchEvent(new Event('switch-endpoint')))
    await page.waitForTimeout(650)
    assert.equal(await page.locator('output').getAttribute('data-saved'), '0', 'same-ID endpoint/transport change ignores stale save')
    assert.equal(await page.getByRole('combobox', { name: 'Направление правила 1', exact: true }).inputValue(), 'entry')
    checks.push('route polling preserves draft; same-ID gateway address/transport change resets context and ignores stale save')
    await page.close()
  }
  {
    const { page } = await fixture(16, 390, 'light', 'en')
    await page.getByRole('heading', { name: 'Cascade routes', exact: true }).waitFor()
    await page.getByRole('textbox', { name: 'One address per line', exact: true }).fill('new.example\nbad address')
    await page.getByRole('button', { name: 'Validate addresses', exact: true }).click()
    await page.locator('.cascade-route-preview').waitFor()
    assert.doesNotMatch(await page.getByRole('dialog').textContent(), /[а-яА-ЯёЁ]/)
    await page.screenshot({ path: `${artifacts}/routes-390-light-en.png` })
    checks.push('English UI has translated labels, preview statuses and actions')
    await page.close()
  }
  {
    const { page, calls, control } = await fixture(0, 390, 'light')
    control.httpDelay = 350
    control.httpResults = [{ status: 'response', http_status: 200 }, { status: 'response', http_status: 403 }, { status: 'response', http_status: 302 }, { status: 'timeout', reason: 'target_timeout' }, { status: 'node_unreachable', reason: 'node_unreachable' }, { status: 'not_applicable', reason: 'cidr_not_http' }]
    await validate(page, 'ok.example\ndenied.example\nredirect.example\nslow.example\nssh.example\n192.0.2.0/24')
    assert.equal(await page.getByRole('button', { name: 'Добавить 6', exact: true }).isEnabled(), true, 'HTTP pending does not block valid additions')
    assert.equal(await page.locator('[data-http-status="checking"]').count(), 6)
    assert.match(await page.locator('.cascade-route-http-summary').textContent(), /Проверка с сервера: Выход · Exit server/)
    await page.locator('[data-http-status="timeout"]').waitFor()
    assert.equal(await page.locator('.cascade-route-http-success').filter({ hasText: 'HTTP 200' }).count(), 1)
    assert.equal(await page.locator('.cascade-route-http-error').filter({ hasText: 'HTTP 403' }).count(), 1)
    assert.equal(await page.locator('.cascade-route-http-warning').filter({ hasText: 'HTTP 302' }).count(), 1)
    assert.match(await page.locator('[data-http-status="timeout"]').textContent(), /Таймаут ответа сайта/)
    assert.match(await page.locator('[data-http-status="node_unreachable"]').textContent(), /недоступен по SSH/)
    assert.doesNotMatch(await page.locator('[data-http-status="not_applicable"]').textContent(), /200/)
    assert.equal(await page.getByRole('button', { name: 'Добавить 6', exact: true }).isEnabled(), true)
    await page.screenshot({ path: `${artifacts}/batch-http-390-light.png` })
    await page.getByRole('button', { name: 'Добавить 6', exact: true }).click()
    assert.equal(await save(page).isEnabled(), true)
    assert.equal(await input(page).inputValue(), '')
    await agree(page, () => save(page).click())
    await waitAttribute(page, 'data-saved', '1')
    const payload = calls.find(({ method }) => method === 'PUT').body.routes
    assert.equal(payload.length, 6)
    assert.deepEqual(Object.keys(payload[1]).sort(), ['destination', 'via'])
    checks.push('HTTP exact codes/colors; separate site timeout and SSH errors; CIDR has no fake200; errors are informational and atomic Add/Save still work')
    await page.close()
  }
  {
    const { page, calls, control } = await fixture(0)
    control.httpDelay = 750
    control.httpResults = [{ status: 'response', http_status: 201 }]
    await validate(page, 'old.example')
    await page.getByRole('combobox', { name: 'Направление новых правил', exact: true }).selectOption('entry')
    assert.equal(await page.locator('.cascade-route-http').count(), 0)
    control.httpDelay = 20
    control.httpResults = [{ status: 'response', http_status: 403 }]
    await page.getByRole('combobox', { name: 'Протокол HTTP-проверки', exact: true }).selectOption('http')
    await page.getByRole('button', { name: 'Проверить адреса', exact: true }).click()
    await page.locator('[data-http-status="response"]').waitFor()
    assert.match(await page.locator('.cascade-route-http').textContent(), /HTTP 403HTTP/)
    await page.waitForTimeout(800)
    assert.doesNotMatch(await page.locator('.cascade-route-http').textContent(), /201/)
    const request = calls.filter(({ path }) => path.endsWith('/http-check')).at(-1)
    assert.equal(request.body.via, 'entry')
    assert.equal(request.body.scheme, 'http')
    control.httpResults = [{ status: 'timeout', reason: 'target_timeout' }]
    await page.getByRole('button', { name: 'Проверить адреса', exact: true }).click()
    await page.locator('[data-http-status="timeout"]').waitFor()
    control.httpResults = [{ status: 'response', http_status: 204 }]
    await page.getByRole('button', { name: 'Проверить адреса', exact: true }).click()
    await page.locator('.cascade-route-http-success').waitFor()
    assert.match(await page.locator('.cascade-route-http').textContent(), /204/)
    checks.push('HTTP direction/scheme changes invalidate stale replies; explicitHTTP request; timeout can be rerun and replaced')
    await page.close()
  }
  {
    const { page, calls, control } = await fixture(0)
    control.httpResults = [{ status: 'response', http_status: 200 }, { status: 'response', http_status: 403 }, { status: 'not_checked', reason: 'batch_deadline' }, { status: 'not_checked', reason: 'batch_deadline' }]
    await validate(page, 'ok.example\ndenied.example\nqueued.example\nlast.example')
    const retry = page.getByRole('button', { name: 'Повторить непроверенные (2)', exact: true })
    await retry.waitFor()
    control.httpDelay = 100
    control.httpResults = [{ status: 'response', http_status: 204 }, { status: 'timeout', reason: 'target_timeout' }]
    await retry.evaluate((button) => { button.click(); button.click() })
    await page.locator('[data-http-status="timeout"]').waitFor()
    const requests = calls.filter(({ path }) => path.endsWith('/http-check'))
    assert.equal(requests.length, 2, 'double retry sends only one extra request')
    assert.deepEqual(requests[1].body.destinations, ['queued.example', 'last.example'])
    for (const code of [200, 403, 204]) assert.match(await page.locator('.cascade-route-preview').textContent(), new RegExp(`HTTP ${code}`))
    assert.equal(await page.getByRole('button', { name: 'Добавить 4', exact: true }).isEnabled(), true)
    checks.push('partial deadline retries only queued destinations once, preserves prior200/403 and keeps Add available')
    await page.close()
  }
  {
    const { page, control } = await fixture(0)
    control.httpSource = { via: 'exit', server_id: 999 }
    await validate(page, 'source.example')
    await page.locator('.cascade-route-http-summary').getByRole('status').filter({ hasText: 'Контекст HTTP-проверки изменился' }).waitFor()
    assert.doesNotMatch(await page.locator('.cascade-route-preview').textContent(), /HTTP 200/)
    control.httpSource = { via: 'entry', server_id: 2 }
    await page.getByRole('button', { name: 'Проверить адреса', exact: true }).click()
    await page.locator('.cascade-route-http-summary').getByRole('status').filter({ hasText: 'Контекст HTTP-проверки изменился' }).waitFor()
    assert.doesNotMatch(await page.locator('.cascade-route-preview').textContent(), /HTTP 200/)
    checks.push('server-ID and direction source mismatches never display a success under the requested header')
    await page.close()
  }
  {
    const { page, calls, control } = await fixture(0)
    control.httpDelay = 900
    await validate(page, 'pending.example')
    await page.getByRole('button', { name: 'Добавить 1', exact: true }).click()
    assert.equal(await save(page).isEnabled(), true, 'saving remains available while informationalHTTP is in flight')
    await agree(page, () => save(page).click())
    await waitAttribute(page, 'data-saved', '1')
    assert.equal(calls.filter(({ method }) => method === 'PUT').length, 1)
    await page.evaluate(() => window.dispatchEvent(new Event('switch-cascade')))
    await page.waitForTimeout(950)
    assert.equal(await page.locator('.cascade-route-http').count(), 0)
    checks.push('Add/Save whileHTTP pending; context switch discards delayedHTTP results')
    await page.close()
  }
  for (const width of [320, 390, 1100]) for (const theme of ['light', 'dark']) {
    const { page } = await fixture(16, width, theme)
    await page.screenshot({ path: `${artifacts}/routes-${width}-${theme}-initial.png` })
    await validate(page, 'new.example\nbad address\nchild.r1.example.com')
    assert.equal(await page.getByRole('dialog').getByRole('status').filter({ hasText: 'Есть незавершенный ввод' }).textContent(), 'Есть незавершенный ввод')
    const layout = await page.evaluate(() => {
      const modal = document.querySelector('.cascade-routes-modal')
      const footer = document.querySelector('.cascade-route-footer').getBoundingClientRect()
      const body = document.querySelector('.cascade-routes-scroll').getBoundingClientRect()
      const header = document.querySelector('.clients-head').getBoundingClientRect()
      const buttons = [...document.querySelectorAll('.cascade-route-footer button')].map((button) => button.getBoundingClientRect())
      return { viewport: innerWidth, scroll: document.documentElement.scrollWidth, modalScroll: modal.scrollWidth, modalWidth: modal.clientWidth, bodyBottom: body.bottom, headerTop: header.top, footerTop: footer.top, footerBottom: footer.bottom, height: innerHeight, buttons: buttons.map(({ x, right, y, bottom }) => ({ x, right, y, bottom })) }
    })
    assert.ok(layout.scroll <= width && layout.modalScroll <= layout.modalWidth + 1, `no horizontal overflow ${width}/${theme}: ${JSON.stringify(layout)}`)
    assert.ok(layout.bodyBottom <= layout.footerTop + 1 && layout.headerTop >= 0, `scroll body respects header/footer ${width}/${theme}: ${JSON.stringify(layout)}`)
    assert.ok(layout.footerTop >= 0 && layout.footerBottom <= layout.height + 1, `footer visible ${width}/${theme}`)
    for (const button of layout.buttons) assert.ok(button.x >= 0 && button.right <= width && button.y >= 0 && button.bottom <= 900)
    await page.screenshot({ path: `${artifacts}/routes-${width}-${theme}.png` })
    checks.push(`responsive ${width}px ${theme}: no overflow; footer and save/cancel visible`)
    await page.close()
  }
  assert.deepEqual(errors, [])
  await writeFile(`${artifacts}/browser-results.json`, JSON.stringify({ checks, errors }, null, 2))
  console.log(`Cascade routes browser checks passed (${checks.length}). Artifacts: ${artifacts}`)
} finally { await browser.close(); await server.close() }

