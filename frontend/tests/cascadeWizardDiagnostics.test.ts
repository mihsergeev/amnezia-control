import assert from 'node:assert/strict'
import test from 'node:test'
import type { CascadeTransportProbe } from '../src/api.ts'
import { probeRequestFailure, transportProbeReport } from '../src/cascadeWizardDiagnostics.ts'

function result(overrides: Partial<CascadeTransportProbe> = {}): CascadeTransportProbe {
  return { transport: 'awg', measurement: 'awg', run_id: 'private-run-id', requested_bytes: 20971520,
    status: 'failed', ok: false, bytes: 17930650, secs: 21.543, receiver_secs: 21.125, mbps: 6.7,
    error: '', checked_at: '2026-01-01T00:01:00Z', entry_ip: '192.0.2.50', exit_ip: '2001:db8::20',
    exit_country: 'US', exit_org: 'private-host.example', entry_nat: true, exit_nat: false,
    entry_port: 40004, probe_receipt: 'private-bearer-receipt', ...overrides }
}

const json = (value: unknown) => JSON.parse(JSON.stringify(value))

test('partial transfer report serializes only typed observations from its attempt', () => {
  const entry = { stage: 'acknowledgement', outcome: 'timeout', secret: 'PRIVATE_KEY' }
  const exit = { stage: 'receive', outcome: 'transfer_window_elapsed', error: '/private/path' }
  assert.deepEqual(json(transportProbeReport('awg', 'ipv6', 47.251, result({
    diagnostics: { entry, exit }, receiver_reported: true, sent_bytes: 18712300,
    failed_side: 'exit', error: 'private-host.example: failed at /private/path',
  }), undefined)), {
    version: 1, check: 'cascade_transport', transport: 'awg', purpose: 'connectivity', address_family: 'ipv6', status: 'failed',
    request_seconds: 47.251, requested_bytes: 20971520, received_bytes: 17930650, receiver_reported: true,
    sent_bytes: 18712300, transfer_round_trip_seconds: 21.543, receiver_seconds: 21.125, probe_error: 'partial_transfer',
    failed_side: 'exit', sides: { entry: { stage: 'acknowledgement', outcome: 'timeout' },
      exit: { stage: 'receive', outcome: 'transfer_window_elapsed' } },
  })
})

test('AWG connectivity never displays throughput, including older responses', () => {
  for (const purpose of [undefined, 'connectivity'] as const) {
    const report = transportProbeReport('awg', 'ipv4', 1, result({
      purpose, status: 'ok', ok: true, bytes: 32768, requested_bytes: 32768, mbps: 1000,
    }), undefined)
    assert.equal(report.status, 'ok')
    assert.equal(report.purpose, 'connectivity')
    assert.equal(report.throughput_mbps, undefined)
  }
})

test('a partial speed estimate requires a confirmed timed measurement from the exit', () => {
  const attempt = (overrides: Partial<CascadeTransportProbe> = {}) =>
    transportProbeReport('awg', 'ipv6', 25, result({
      purpose: 'speed', speed_estimated: true, receiver_reported: true, ...overrides,
    }), undefined, 'speed')
  const partial = attempt()
  assert.equal(partial.status, 'failed')
  assert.equal(partial.purpose, 'speed')
  assert.equal(partial.speed_estimated, true)
  assert.equal(partial.measurement_status, 'estimated')
  assert.equal(partial.throughput_mbps, 6.7)
  const incomplete: Partial<CascadeTransportProbe>[] = [
    { receiver_reported: false }, { receiver_secs: null }, { purpose: undefined },
    { speed_estimated: false }, { cleanup_failed: ['exit'] },
  ]
  for (const overrides of incomplete) {
    const unavailable = attempt(overrides)
    assert.equal(unavailable.throughput_mbps, undefined)
    assert.equal(unavailable.measurement_status, 'unavailable')
  }
  const full = attempt({ status: 'ok', ok: true, bytes: 20971520, speed_estimated: false })
  assert.equal(full.throughput_mbps, 6.7)
  assert.equal(full.measurement_status, 'complete')
  assert.equal(full.speed_estimated, undefined)
})

test('unknown receiver result is distinct from a confirmed zero or a legacy partial result', () => {
  const attempt = (value: CascadeTransportProbe) => transportProbeReport('awg', 'ipv4', 30, value, undefined)
  const unknown = attempt(result({ bytes: 0, receiver_secs: null, sent_bytes: 1024, receiver_reported: false }))
  assert.equal(unknown.received_bytes, undefined)
  assert.equal(unknown.receiver_reported, false)
  assert.equal(attempt(result({ bytes: 0, receiver_secs: null, receiver_reported: true })).received_bytes, 0)
  assert.equal(attempt(result({ bytes: 0, receiver_secs: null })).received_bytes, undefined)
  assert.equal(attempt(result()).received_bytes, 17930650)
})

test('image absence and preliminary TCP do not imply a completed VLESS transfer', () => {
  const report = transportProbeReport('vless', 'ipv4', 5, result({ transport: 'vless',
    status: 'unavailable', ok: null, reason: 'local_image_missing', bytes: 0, secs: null, receiver_secs: null,
    receiver_reported: false, prerequisite_tcp: { ok: true, error: 'private-host.example' },
    diagnostics: { entry: { stage: 'setup', outcome: 'not_started' }, exit: { stage: 'checking_image', outcome: 'local_image_missing' } },
  }), undefined)
  assert.equal(report.status, 'unavailable')
  assert.equal(report.reason, 'local_image_missing')
  assert.equal(report.throughput_mbps, undefined)
  assert.equal(report.preliminary_tcp, true)
  assert.equal(report.received_bytes, undefined)
  assert.equal(report.receiver_reported, undefined)
  assert.equal(JSON.stringify(report).includes('private-host.example'), false)
})

test('probe export rejects unknown strings in result and request error fields', () => {
  const hostile = '__proto__'
  const transport = 'private-transport' as CascadeTransportProbe['transport']
  const family = 'private-family' as NonNullable<CascadeTransportProbe['address_family']>
  assert.deepEqual(json(transportProbeReport(transport, family, Infinity, result({
    diagnostics: { entry: { stage: hostile, outcome: 'ok' }, exit: { stage: 'setup', outcome: '/private/path' } },
    error: 'raw 192.0.2.50', bytes: -1, requested_bytes: NaN, secs: null, receiver_secs: 0,
  }), probeRequestFailure(502, hostile, 'Ошибка SSH: private-host.example /private/path', hostile))), {
    version: 1, check: 'cascade_transport', status: 'request_error', receiver_seconds: 0,
    request_failure: { code: 'ssh_failed', http_status: 502 },
  })
  assert.deepEqual(json(probeRequestFailure(409, 'cascade_server_offline', '«private-host.example» не на связи', 'exit')),
    { code: 'cascade_server_offline', http_status: 409, side: 'exit' })
})

test('cleanup failure is separate from a confirmed transfer', () => {
  const report = transportProbeReport('awg', 'ipv4', 2, result({ status: 'failed', transfer_ok: true,
    bytes: 20971520, cleanup_failed: ['exit', 'exit'], error: 'Не удалось подтвердить очистку временных ресурсов',
  }), undefined)
  assert.equal(report.status, 'failed')
  assert.equal(report.transfer_ok, true)
  assert.deepEqual(report.cleanup_unconfirmed, ['exit'])
})
