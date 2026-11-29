import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { mkdir, readFile } from 'node:fs/promises'
import { createServer } from 'vite'
import { chromium } from 'playwright'

const server = await createServer({ server: { host: '127.0.0.1', port: 0 } })
await server.listen()
const executablePath = process.env.CHROME_PATH || ['C:/Program Files/Google/Chrome/Application/chrome.exe', '/usr/bin/chromium', '/usr/bin/google-chrome'].find(existsSync)
const browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) })
const errors = []
try {
  for (const lang of ['ru', 'en']) for (const width of [390, 1100]) {
    const page = await browser.newPage({ viewport: { width, height: 1000 } })
    page.on('pageerror', error => errors.push(error.message))
    await page.addInitScript(language => localStorage.setItem('acontrol_lang', language), lang)
    const checks = [], probes = [], creates = []
    const addressReplies = [], probeReplies = [], createReplies = []
    const progressReplies = new Map()
    await page.route('**/api/**', async route => {
      const request = route.request(), path = new URL(request.url()).pathname
      if (path.endsWith('/progress')) return route.fulfill({ json: progressReplies.get(path.split('/').at(-2)) ?? {} })
      if (path.endsWith('/check-address-family')) {
        const body = request.postDataJSON()
        checks.push(body)
        return route.fulfill(await addressReplies.shift()?.(body) ?? { json: { status: 'available' } })
      }
      if (path.endsWith('/probe-transport')) {
        const body = request.postDataJSON()
        probes.push(body)
        const reply = await (probeReplies.shift() ?? 'ok')
        const legacy = reply === 'legacy'
        const purpose = legacy ? undefined : body.purpose
        const requestedBytes = !legacy && body.transport === 'awg' && purpose === 'connectivity' ? 32768 : 20971520
        const status = legacy ? 'ok' : reply
        const channel = {
          entry_ip: body.entry_endpoint || '192.0.2.10', exit_ip: body.exit_endpoint || '192.0.2.20',
          entry_port: body.entry_port ?? 51830, exit_port: body.exit_port ?? 51831,
        }
        if (typeof status === 'object') {
          if (status.response) return route.fulfill(status.response)
          if (status.progress) progressReplies.set(body.run_id, { ...status.progress, run_id: body.run_id, transport: body.transport,
            purpose, entry_server_id: body.entry_id, exit_server_id: body.exit_id })
          return route.fulfill({ json: { transport: body.transport, measurement: body.transport, run_id: body.run_id,
            purpose, requested_bytes: requestedBytes, ...channel, ...status.json } })
        }
        const checkedAt = Date.now()
        const ok = status === 'ok' || status === 'expired'
        return route.fulfill({ json: {
          transport: body.transport, measurement: body.transport, run_id: body.run_id, purpose,
          ok, status: ok ? 'ok' : status, bytes: ok ? requestedBytes : 0, requested_bytes: requestedBytes, secs: 1.1,
          receiver_secs: ok ? 1 : null, receiver_reported: ok,
          mbps: purpose === 'connectivity' ? null : 167.77216, error: '',
          ...channel, checked_at: new Date(checkedAt).toISOString(),
          probe_receipt: body.transport === 'awg' && purpose !== 'speed' && ok ? `receipt-${probes.length}` : null,
          probe_receipt_expires_at: new Date(checkedAt + (status === 'expired' ? -1 : 900000)).toISOString(),
        } })
      }
      if (path.endsWith('/cascades') && request.method() === 'POST') {
        creates.push(request.postDataJSON())
        return route.fulfill(createReplies.shift() ?? { status: 409, json: { detail: 'Fixture stopped before installation' } })
      }
      throw new Error(`Unexpected request: ${request.method()} ${path}`)
    })
    await page.goto(`${server.resolvedUrls.local[0]}tests/fixtures/cascade-ipv6.html?nat`)
    await page.getByRole('radio').first().check()
    await page.getByRole('button', { name: lang === 'ru' ? 'Дальше' : 'Next', exact: true }).click()
    await page.getByRole('radio').first().check()
    await page.getByRole('button', { name: lang === 'ru' ? 'Дальше' : 'Next', exact: true }).click()
    const family = page.getByRole('combobox', { name: lang === 'ru' ? 'Адреса между узлами каскада' : 'Addresses between cascade nodes' })
    const country = page.getByRole('textbox', { name: lang === 'ru' ? /^Страна входа/ : /^Entry country/ })
    const nat = page.getByText(lang === 'ru' ? 'Вход за NAT' : 'Entry behind NAT', { exact: true })
    const source = page.getByRole('textbox', { name: lang === 'ru' ? 'Публичный IPv4 источника входа' : 'Public IPv4 source of the entry' })
    const buildButton = page.getByRole('button', { name: lang === 'ru' ? 'Собрать каскад' : 'Build the cascade' })
    const testButton = page.getByRole('button', { name: lang === 'ru'
      ? /^(Проверить связь AWG|Проверить выбранный транспорт)$/ : /^(Test AWG connectivity|Test selected transport)$/ })
    const speedButton = page.getByRole('button', { name: lang === 'ru' ? 'Измерить скорость' : 'Measure speed' })
    const probeSummary = page.locator('[data-probe-purpose="connectivity"] .cas-transport-probe')
    const speedSummary = page.locator('[data-probe-purpose="speed"] .cas-transport-probe')
    const familyStatus = status => page.locator(`[data-family-status="${status}"]`)
    const choose = transport => page.getByRole('radio', { name: new RegExp(`^${transport}`) }).check()
    const checked = () => familyStatus('available').waitFor({ state: 'attached' })
    const assertNoBuild = async () => {
      const previous = creates.length
      assert.equal(await buildButton.isDisabled(), true)
      await buildButton.dispatchEvent('click')
      assert.equal(creates.length, previous)
    }
    const build = async (message = 'Fixture stopped before installation') => {
      await buildButton.click()
      await page.getByRole('alert').filter({ hasText: message }).waitFor()
      return creates.at(-1)
    }
    const probe = async (state = 'done') => {
      await testButton.click()
      await probeSummary.and(page.locator(`[data-probe-state="${state}"]`)).waitFor()
    }
    assert.equal(await family.inputValue(), 'ipv4')
    await checked()
    assert.deepEqual(checks[0], { entry_id: 1, exit_id: 2, address_family: 'ipv4' })
    assert.equal(await speedButton.count(), 0)
    await assertNoBuild()
    await nat.click()
    assert.equal(await country.count(), 0)
    await source.fill('1.1.1')
    assert.equal(await country.count(), 0)
    await source.fill('1.1.1.256')
    assert.equal(await country.count(), 0)
    await source.fill('1.1.1.1')
    await checked()
    assert.equal(checks.at(-1).entry_ipv4_source, '1.1.1.1')
    await probe()
    const auto = await build()
    assert.equal(auto.entry_ipv4_source, '1.1.1.1')
    assert.equal(Object.hasOwn(auto, 'entry_country'), false)
    assert.equal(auto.probe_receipt, 'receipt-1')
    assert.equal(auto.entry_port, null, 'server must receive requested auto ports with the receipt')
    assert.equal(auto.exit_port, null)
    assert.equal(probes.at(-1).purpose, 'connectivity')
    assert.match(await probeSummary.textContent(), /32\.0 KiB/)
    assert.doesNotMatch(await probeSummary.textContent(), /Мбит\/с|Mbps/)
    await speedButton.click()
    await speedSummary.and(page.locator('[data-probe-state="done"]')).waitFor()
    assert.equal(probes.at(-1).purpose, 'speed')
    assert.equal(probes.at(-1).entry_port, 51830)
    assert.equal(probes.at(-1).exit_port, 51831)
    assert.match(await speedSummary.textContent(), /≈ 168 (Мбит\/с|Mbps)/)
    assert.equal((await build()).probe_receipt, auto.probe_receipt)

    const pendingSpeed = Promise.withResolvers()
    probeReplies.push(pendingSpeed.promise)
    await Promise.all([page.waitForRequest('**/api/cascades/probe-transport'), speedButton.click()])
    await speedSummary.and(page.locator('[data-probe-state="running"]')).waitFor()
    assert.match(await probeSummary.textContent(), lang === 'ru' ? /Связь AWG подтверждена/ : /AWG connectivity verified/)
    await page.locator('.cas-sides[data-probe-progress="speed"]').waitFor()
    await choose('VLESS')
    assert.equal(await speedSummary.count(), 0)
    await choose('AWG')
    pendingSpeed.resolve('failed')
    assert.match(await speedSummary.textContent(), /≈ 168 (Мбит\/с|Mbps)/)
    assert.equal((await build()).probe_receipt, auto.probe_receipt, 'a late cancelled speed response must not supersede connectivity')

    const estimateSide = { status: 'done', stage: 'completed', started_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:08Z' }
    probeReplies.push({
      progress: { status: 'done', started_at: estimateSide.started_at, updated_at: estimateSide.updated_at,
        sides: { entry: estimateSide, exit: estimateSide } },
      json: {
        status: 'failed', ok: false, bytes: 4194304, sent_bytes: 6291456, receiver_secs: 8, receiver_reported: true,
        mbps: 4.194304, speed_estimated: true, probe_receipt: 'unexpected-speed-receipt',
        diagnostics: { entry: { stage: 'acknowledgement', outcome: 'timeout' },
          exit: { stage: 'receive', outcome: 'transfer_window_elapsed' } },
      },
    })
    await speedButton.click()
    await speedSummary.and(page.locator('[data-probe-state="done"]')).waitFor()
    assert.match(await speedSummary.textContent(), lang === 'ru' ? /≈ 4,19 Мбит\/с.*Время замера истекло/ : /≈ 4\.19 Mbps.*The test time expired/)
    assert.match(await speedSummary.textContent(), /4\.0 MiB.*20\.0 MiB.*6\.0 MiB/)
    assert.doesNotMatch(await speedSummary.textContent(), /Проверка транспорта не прошла|Transport test failed/)
    assert.equal(await page.locator('.cas-sides .cas-probe-bad').count(), 0)
    const [speedDownload] = await Promise.all([page.waitForEvent('download'),
      page.getByRole('button', { name: lang === 'ru' ? 'Скачать диагностику замера скорости' : 'Download speed test diagnostics' }).click()])
    assert.equal(speedDownload.suggestedFilename(), 'cascade-awg-speed-diagnostics.json')
    const speedContents = await readFile(await speedDownload.path(), 'utf8')
    assert.doesNotMatch(speedContents, /probe_receipt|run_id|unexpected-speed-receipt/)
    const speedDiagnostic = JSON.parse(speedContents)
    assert.equal(speedDiagnostic.purpose, 'speed')
    assert.equal(speedDiagnostic.speed_estimated, true)
    assert.equal(speedDiagnostic.measurement_status, 'estimated')
    assert.equal(speedDiagnostic.throughput_mbps, 4.194304)
    assert.equal((await build()).probe_receipt, auto.probe_receipt)

    probeReplies.push({ json: { status: 'unavailable', ok: null, reason: 'local_image_missing', bytes: 0 } })
    await speedButton.click()
    await speedSummary.and(page.locator('[data-probe-state="unavailable"]')).waitFor()
    assert.match(await speedSummary.textContent(), lang === 'ru' ? /Не удалось измерить скорость/ : /Could not measure speed/)
    assert.equal((await build()).probe_receipt, auto.probe_receipt)

    probeReplies.push({ json: { status: 'ok', ok: true, exit_ip: '192.0.2.21', bytes: 20971520,
      receiver_reported: true, receiver_secs: 2, mbps: 83.88608 } })
    await speedButton.click()
    await speedSummary.and(page.locator('[data-probe-state="error"]')).waitFor()
    assert.match(await speedSummary.textContent(), lang === 'ru' ? /адреса или порты во время замера отличались/i : /different addresses or ports/)
    assert.doesNotMatch(await speedSummary.textContent(), /Мбит\/с|Mbps/)
    assert.equal((await build()).probe_receipt, auto.probe_receipt)
    assert.equal(await country.isVisible(), true, 'manual IPv4 needs an editable country even for a known entry country')
    assert.equal(await country.inputValue(), '')
    await country.fill('ru')
    const overridden = await build()
    assert.equal(overridden.entry_ipv4_source, '1.1.1.1')
    assert.equal(overridden.entry_country, 'RU')
    assert.equal(overridden.probe_receipt, auto.probe_receipt, 'country does not change the channel')
    await family.selectOption('ipv6')
    assert.equal(await speedSummary.count(), 0)
    assert.equal(await country.inputValue(), 'RU')
    await assertNoBuild()
    await page.getByRole('textbox', { name: lang === 'ru' ? 'IPv6 входа' : 'Entry IPv6' }).fill('2001:db8::10')
    await page.getByRole('textbox', { name: lang === 'ru' ? 'IPv6 выхода' : 'Exit IPv6' }).fill('2001:db8::20')
    await probe()
    assert.equal(probes.at(-1).address_family, 'ipv6')
    assert.equal(probes.at(-1).entry_endpoint, '2001:db8::10')
    assert.equal(probes.at(-1).exit_endpoint, '2001:db8::20')
    await page.getByRole('textbox', { name: lang === 'ru' ? 'IPv6 выхода' : 'Exit IPv6' }).fill('2001:db8::21')
    assert.equal(await page.getByText(lang === 'ru' ? 'Связь AWG подтверждена' : 'AWG connectivity verified', { exact: true }).count(), 0)
    await checked()
    await assertNoBuild()
    const pendingProbe = Promise.withResolvers()
    probeReplies.push(pendingProbe.promise)
    await Promise.all([page.waitForRequest('**/api/cascades/probe-transport'), testButton.click()])
    await page.locator('[data-probe-state="running"]').waitFor()
    await assertNoBuild()
    assert.equal(await family.isEnabled(), true)
    assert.equal(await page.getByRole('radio', { name: /^VLESS/ }).isEnabled(), true)
    await choose('VLESS')
    await choose('AWG')
    pendingProbe.resolve('ok')
    await assertNoBuild()
    probeReplies.push('failed')
    await probe()
    await assertNoBuild()
    probeReplies.push('unavailable')
    await probe('unavailable')
    await assertNoBuild()
    probeReplies.push('expired')
    await probe()
    await assertNoBuild()
    await probe()
    const ipv6 = await build()
    assert.equal(ipv6.address_family, 'ipv6')
    assert.equal(ipv6.exit_endpoint, '2001:db8::21')
    assert.equal(ipv6.entry_country, 'RU')
    assert.equal(Object.hasOwn(ipv6, 'entry_ipv4_source'), false)
    const portSummary = page.getByText(lang === 'ru' ? 'UDP-порты межсерверного канала' : 'Inter-server UDP ports', { exact: true })
    await portSummary.click()
    await page.getByRole('textbox', { name: lang === 'ru' ? 'UDP-порт входа' : 'Entry UDP port' }).fill('42123')
    assert.equal(await speedSummary.count(), 0)
    await assertNoBuild()
    await probe()
    createReplies.push({ status: 503, json: { detail: 'Fixture lost create response' } })
    const uncertain = await build('Fixture lost create response')
    assert.equal(uncertain.entry_port, 42123)
    await probe()
    createReplies.push({ status: 409, json: { detail: { code: 'cascade_awg_probe_stale', message: 'Fixture rejected stale receipt' } } })
    const retry = await build('Fixture rejected stale receipt')
    assert.equal(retry.request_id, uncertain.request_id)
    assert.notEqual(retry.probe_receipt, uncertain.probe_receipt)
    await assertNoBuild()
    for (const transport of ['VLESS', 'GRE']) {
      await choose(transport)
      assert.equal(await buildButton.isEnabled(), true)
    }
    await choose('AWG')
    await assertNoBuild()
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${lang}/${width} fits viewport`)
    if (process.env.CASCADE_IPV6_SCREENSHOTS) {
      await mkdir(process.env.CASCADE_IPV6_SCREENSHOTS, { recursive: true })
      await page.screenshot({ path: `${process.env.CASCADE_IPV6_SCREENSHOTS}/${lang}-${width}.png` })
    }
    await page.getByRole('button', { name: lang === 'ru' ? 'Назад' : 'Back', exact: true }).click()
    await page.getByRole('radio').last().check()
    await page.getByRole('button', { name: lang === 'ru' ? 'Дальше' : 'Next', exact: true }).click()
    assert.equal(await page.getByRole('textbox', { name: lang === 'ru' ? 'IPv6 выхода' : 'Exit IPv6' }).inputValue(), '')
    assert.equal(await page.getByRole('textbox', { name: lang === 'ru' ? 'IPv6 входа' : 'Entry IPv6' }).inputValue(), '2001:db8::10')
    assert.equal(await country.inputValue(), 'RU')
    await checked()
    await assertNoBuild()
    await family.selectOption('ipv4')
    await page.getByRole('button', { name: lang === 'ru' ? 'Назад' : 'Back', exact: true }).click()
    await page.getByRole('button', { name: lang === 'ru' ? 'Назад' : 'Back', exact: true }).click()
    await page.locator('.cas-pick label').filter({ hasText: 'Exit' }).first().click()
    await page.getByRole('button', { name: lang === 'ru' ? 'Дальше' : 'Next', exact: true }).click()
    await page.getByRole('button', { name: lang === 'ru' ? 'Дальше' : 'Next', exact: true }).click()
    await nat.click()
    assert.equal(await source.inputValue(), '')
    assert.equal(await country.count(), 0)
    await probe()
    const nextEntry = await build()
    assert.equal(nextEntry.entry_id, 2)
    assert.equal(Object.hasOwn(nextEntry, 'entry_country'), false)
    assert.equal(Object.hasOwn(nextEntry, 'entry_ipv4_source'), false)

    const back = page.getByRole('button', { name: lang === 'ru' ? 'Назад' : 'Back', exact: true })
    const next = page.getByRole('button', { name: lang === 'ru' ? 'Дальше' : 'Next', exact: true })
    const close = page.getByRole('button', { name: lang === 'ru' ? 'Закрыть' : 'Close', exact: true })
    const retryAddresses = page.getByRole('button', { name: lang === 'ru' ? 'Повторить проверку адресов' : 'Retry address check' })
    const mismatch = ipv4Entry => ({ json: { status: 'incompatible', reason: 'no_common_family',
      entry: { ipv4: ipv4Entry ? 'available' : 'absent', ipv6: ipv4Entry ? 'absent' : 'available' },
      exit: { ipv4: ipv4Entry ? 'absent' : 'available', ipv6: ipv4Entry ? 'available' : 'absent' },
    } })
    const waitForMismatch = async () => {
      const banner = familyStatus('incompatible')
      await banner.waitFor()
      assert.match(await banner.textContent(), lang === 'ru' ? /нет общего семейства/ : /no IP address family in common/)
      assert.equal(await testButton.isDisabled(), true)
      await assertNoBuild()
      assert.equal(await family.isEnabled(), true)
      assert.equal(await back.isEnabled(), true)
      assert.equal(await close.isEnabled(), true)
      return banner
    }
    await back.click()
    addressReplies.push(() => mismatch(false))
    await next.click()
    const mixed = await waitForMismatch()
    assert.match(await mixed.textContent(), lang === 'ru' ? /На входе «Exit» отсутствует IPv4/ : /Entry server “Exit” has no IPv4/)
    assert.match(await mixed.textContent(), lang === 'ru' ? /На выходе «.+» отсутствует IPv6/ : /Exit server “.+” has no IPv6/)

    // The opposite direction reports the missing family on the opposite role.
    await back.click()
    await back.click()
    await page.locator('.cas-pick label').filter({ has: page.getByText('Entry', { exact: true }) }).click()
    await next.click()
    await page.locator('.cas-pick label').filter({ has: page.getByText('Exit', { exact: true }) }).click()
    addressReplies.push(() => mismatch(true))
    await next.click()
    const reversed = await waitForMismatch()
    assert.match(await reversed.textContent(), lang === 'ru' ? /На входе «Entry» отсутствует IPv6/ : /Entry server “Entry” has no IPv6/)
    assert.match(await reversed.textContent(), lang === 'ru' ? /На выходе «Exit» отсутствует IPv4/ : /Exit server “Exit” has no IPv4/)

    // A pair that supports the other family lets the user select it in place.
    addressReplies.push(() => ({ json: { status: 'selected_unavailable', reason: 'selected_family_absent', suggested_family: 'ipv6',
      entry: { ipv4: 'absent', ipv6: 'available' }, exit: { ipv4: 'available', ipv6: 'available' } } }))
    await retryAddresses.click()
    const alternative = familyStatus('selected_unavailable')
    await alternative.waitFor()
    assert.match(await alternative.textContent(), lang === 'ru' ? /Для этой пары выберите IPv6/ : /Select IPv6 for this pair/)
    await assertNoBuild()
    addressReplies.push(() => ({ status: 503, json: { detail: 'Fixture address check unavailable' } }))
    await family.selectOption('ipv6')
    await familyStatus('unknown').waitFor()
    assert.equal(await retryAddresses.isEnabled(), true)
    assert.equal(await testButton.isEnabled(), true)
    await assertNoBuild()
    addressReplies.push(() => ({ json: { status: 'unknown', reason: 'ssh_unavailable', ssh_failed_sides: ['exit'] } }))
    await retryAddresses.click()
    await familyStatus('unknown').waitFor()
    assert.match(await familyStatus('unknown').textContent(), lang === 'ru' ? /адреса выхода «Exit»/ : /addresses of exit server “Exit”/)
    await choose('GRE')
    const withoutAwg = await build()
    assert.equal(withoutAwg.transport, 'gre')
    assert.equal(Object.hasOwn(withoutAwg, 'probe_receipt'), false)
    await retryAddresses.click()
    await checked()

    await page.goto(`${server.resolvedUrls.local[0]}tests/fixtures/cascade-ipv6.html?replacement`)
    await page.getByRole('radio').last().check()
    await next.click()
    await checked()
    assert.equal(await family.inputValue(), 'ipv6')
    assert.equal(await country.inputValue(), 'FI')
    await assertNoBuild()
    await probe()
    const replacement = await build()
    assert.deepEqual(replacement.routes, [{ destination: 'example.test', via: 'exit' }])
    assert.equal(replacement.entry_id, 1)
    assert.equal(replacement.exit_id, 3)
    assert.equal(replacement.entry_endpoint, '2001:db8::10')
    assert.notEqual(replacement.probe_receipt, nextEntry.probe_receipt)

    const downloadButton = page.getByRole('button', { name: lang === 'ru' ? 'Скачать диагностику' : 'Download diagnostics' })
    const prepare = page.getByRole('button', { name: lang === 'ru' ? 'Подготовить и проверить' : 'Prepare and test', exact: true })
    const downloadProbe = async transport => {
      const [download] = await Promise.all([page.waitForEvent('download'), downloadButton.click()])
      assert.equal(download.suggestedFilename(), `cascade-${transport}-diagnostics.json`)
      const contents = await readFile(await download.path(), 'utf8')
      assert.doesNotMatch(contents, /probe_receipt|run_id|private-fixture|192\.0\.2\.95|2001:db8::95|\/private\/path|2026-01-01/)
      return JSON.parse(contents)
    }
    const progressError = { status: 'error', stage: 'failed', started_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:55Z' }
    const privateFields = {
      probe_receipt: 'private-fixture-receipt', entry_ip: '192.0.2.95', exit_ip: '2001:db8::95', exit_org: 'private-fixture-host',
      checked_at: '2026-01-01T00:00:55Z', entry_port: 41009, exit_port: 41010, log: 'secret=/private/path',
    }
    probeReplies.push({
      progress: { status: 'error', started_at: progressError.started_at, updated_at: progressError.updated_at,
        sides: { entry: progressError, exit: progressError } },
      json: { ...privateFields, status: 'failed', ok: false, bytes: 17930, sent_bytes: 18035,
        secs: 21.54321, receiver_secs: 21.125, receiver_reported: true, error: 'private-fixture-host /private/path',
        diagnostics: { entry: { stage: 'acknowledgement', outcome: 'timeout', log: 'private-fixture-log' },
          exit: { stage: 'receive', outcome: 'transfer_window_elapsed' } } },
    })
    await probe()
    assert.match(await probeSummary.textContent(), lang === 'ru' ? /получено 17\.5 KiB из 32\.0 KiB/ : /received 17\.5 KiB of 32\.0 KiB/)
    assert.match(await probeSummary.textContent(), lang === 'ru' ? /ожиданием ответа: 21,543 с/ : /acknowledgement: 21\.543 s/)
    assert.match(await page.locator('.cas-sides').textContent(), lang === 'ru' ? /Истекло окно передачи/ : /Transfer window elapsed/)
    assert.doesNotMatch(await page.locator('.cas-sides').textContent(), lang === 'ru' ? /Этап не завершен/ : /Stage did not complete/)
    assert.doesNotMatch(await probeSummary.textContent(), /private-fixture|\/private\/path/)
    await assertNoBuild()
    const partial = await downloadProbe('awg')
    assert.equal(partial.status, 'failed')
    assert.equal(partial.purpose, 'connectivity')
    assert.equal(partial.received_bytes, 17930)
    assert.equal(partial.requested_bytes, 32768)
    assert.equal(partial.transfer_round_trip_seconds, 21.54321)
    assert.equal(partial.receiver_seconds, 21.125)
    assert.deepEqual(partial.sides.exit, { stage: 'receive', outcome: 'transfer_window_elapsed' })
    assert.equal(Object.hasOwn(partial, 'entry_port'), false)
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${lang}/${width} diagnostics fit viewport`)

    await choose('VLESS')
    assert.equal(await downloadButton.count(), 0)
    probeReplies.push({ json: { ...privateFields, status: 'unavailable', ok: null, bytes: 0, receiver_reported: false,
      reason: 'local_image_missing', error: 'На сервере нет нужного локального образа', failed_side: 'exit',
      diagnostics: { entry: { stage: 'setup', outcome: 'not_started' }, exit: { stage: 'checking_image', outcome: 'local_image_missing' } } } })
    await probe('unavailable')
    assert.match(await probeSummary.textContent(), lang === 'ru' ? /нет нужного локального образа/ : /required image is missing/)
    assert.equal(await prepare.isEnabled(), true)
    await assertNoBuild()
    const unavailable = await downloadProbe('vless')
    assert.equal(unavailable.reason, 'local_image_missing')
    assert.equal(Object.hasOwn(unavailable, 'received_bytes'), false)
    assert.deepEqual(unavailable.sides.exit, { stage: 'checking_image', outcome: 'local_image_missing' })
    await choose('AWG')
    assert.deepEqual(await downloadProbe('awg'), partial)
    await choose('VLESS')

    const preparePending = Promise.withResolvers()
    probeReplies.push(preparePending.promise)
    await Promise.all([page.waitForRequest('**/api/cascades/probe-transport'), prepare.click()])
    assert.equal(probes.at(-1).prepare_missing_image, true)
    await choose('GRE')
    await choose('VLESS')
    preparePending.resolve('ok')
    assert.deepEqual(await downloadProbe('vless'), unavailable)
    await assertNoBuild()

    await prepare.click()
    await probeSummary.and(page.locator('[data-probe-state="done"]')).waitFor()
    await page.waitForFunction(() => !document.querySelector('.cas-actions-r button').disabled)
    assert.equal(probes.at(-1).prepare_missing_image, true)
    assert.equal(await prepare.count(), 0)
    assert.equal((await downloadProbe('vless')).status, 'ok')

    probeReplies.push({ response: { status: 409, json: { detail: { code: 'cascade_server_offline', side: 'exit',
      message: '«private-fixture-host» не на связи /private/path' } } } })
    await probe('error')
    assert.match(await probeSummary.textContent(), lang === 'ru' ? /Выходной сервер: Сервер недоступен/ : /Exit server: The server is unavailable/)
    assert.doesNotMatch(await probeSummary.textContent(), /private-fixture|\/private\/path/)
    await assertNoBuild()
    assert.deepEqual((await downloadProbe('vless')).request_failure, { code: 'cascade_server_offline', http_status: 409, side: 'exit' })

    addressReplies.push(() => mismatch(true))
    probeReplies.push({ response: { status: 409, json: { detail: { code: 'cascade_no_common_address_family' } } } })
    await probe('error')
    await waitForMismatch()
    assert.equal((await downloadProbe('vless')).request_failure.code, 'cascade_no_common_address_family')
    await retryAddresses.click()
    await checked()
    await choose('AWG')
    probeReplies.push('legacy')
    await probe()
    assert.equal(await speedButton.count(), 0, 'older APIs must never be asked to measure speed with a connectivity request')
    assert.doesNotMatch(await probeSummary.textContent(), /Мбит\/с|Mbps/)
    assert.equal((await build()).probe_receipt, `receipt-${probes.length}`)

    await page.clock.install()
    await probe()
    const speedDuringExpiry = Promise.withResolvers()
    probeReplies.push(speedDuringExpiry.promise)
    await Promise.all([page.waitForRequest('**/api/cascades/probe-transport'), speedButton.click()])
    await page.clock.fastForward(900001)
    speedDuringExpiry.resolve('ok')
    await speedSummary.and(page.locator('[data-probe-state="done"]')).waitFor()
    await assertNoBuild()
    assert.equal(await speedButton.isDisabled(), true)
    await page.close()
  }
  assert.deepEqual(errors, [])
  console.log('Cascade wizard: address families, AWG connectivity and speed, diagnostic downloads and image preparation passed in RU/EN on desktop/mobile')
} finally {
  await browser.close()
  await server.close()
}
