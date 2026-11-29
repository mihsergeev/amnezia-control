import assert from 'node:assert/strict'
import test from 'node:test'
import type { CascadeCheck } from '../src/api.ts'
import { cascadeCheckReport } from '../src/cascadeCheckReport.ts'

const healthy: CascadeCheck = {
  ok: true, gateway: true, tproxy: true, rule: true, tunnel: '',
  egress: '198.51.100.11', client: '198.51.100.11', direct: '192.0.2.64', ru: '',
  leak: false, encryption: 'reality', encrypted: true, checked_at: '2026-11-29T12:00:00+03:00',
}

test('installed VLESS report records a server-side result without copying addresses or extra fields', () => {
  const result = { ...healthy, at: 'ignore extra fields', config: 'vless://sensitive', reason: 'SSH raw text' }
  const report = cascadeCheckReport('vless', { result }, 'block')
  assert.equal(report.diagnostic, 'installed_cascade_check')
  assert.equal(report.scope, 'server_side')
  assert.equal(report.external_client_connection_tested, false)
  assert.equal(report.completed_at, '2026-11-29T09:00:00.000Z')
  assert.equal(report.status, 'ok')
  assert.equal(report.reason, null)
  assert.deepEqual(report.stages, {
    entry_gateway_running: true, transparent_proxy_active: true, routing_rule_present: true,
    tunnel_state: 'not_applicable', encryption: 'confirmed', last_handshake_age_seconds: null,
    direct_egress_observed: true, gateway_egress_observed: true, gateway_egress_confirmed: true,
    vpn_container_egress: 'exit', entry_country_test: { expected: 'block', observed: 'no_address_observed' },
  })
  assert.doesNotMatch(JSON.stringify(report), /198\.51\.100|192\.0\.2|sensitive|SSH raw text|extra fields/)
})

test('negative stages and partial observations distinguish the gateway from VPN-container egress', () => {
  const result = {
    ...healthy, ok: false, rule: false, client: '', tunnel: 'DOWN', encryption: 'awg',
    handshake_age: 173, reason: 'канал AWG не подтвержден: проверьте рукопожатие и защиту маршрута',
  } as const
  const report = cascadeCheckReport('awg', { result })
  assert.equal(report.status, 'failed')
  assert.equal(report.reason, 'awg_link_unconfirmed')
  assert.equal(report.stages?.gateway_egress_confirmed, true)
  assert.equal(report.stages?.vpn_container_egress, 'unavailable')
  assert.equal(report.stages?.routing_rule_present, false)
  assert.equal(report.stages?.tunnel_state, 'down')
  assert.equal(report.stages?.last_handshake_age_seconds, 173)

  const warning = cascadeCheckReport('vless', { result: { ...healthy, ru: healthy.egress } }, 'entry')
  assert.equal(warning.status, 'warning')
  assert.deepEqual(warning.stages?.entry_country_test, { expected: 'entry', observed: 'exit' })

  const bypass = cascadeCheckReport('vless', { result: { ...healthy, ok: false, leak: true, client: healthy.direct } })
  assert.equal(bypass.stages?.vpn_container_egress, 'entry')

  const unconfirmed = cascadeCheckReport('vless', { result: { ...healthy, egress_confirmed: false } })
  assert.equal(unconfirmed.status, 'failed')
  assert.equal(unconfirmed.stages?.gateway_egress_confirmed, false)
})

test('request failures have a safe status and no guessed signal or raw error', () => {
  const at = new Date('2026-11-29T09:00:00Z')
  const failure = { at, httpStatus: 502, message: 'SSH: gateway.example, password=private' }
  const report = cascadeCheckReport('vless', { failure })
  assert.equal(report.status, 'check_error')
  assert.equal(report.reason, 'http_error')
  assert.equal(report.http_status, 502)
  assert.equal(report.external_client_connection_tested, false)
  assert.equal('stages' in report, false)
  assert.doesNotMatch(JSON.stringify(report), /gateway\.example|private/)
  assert.equal(cascadeCheckReport('vless', { failure: { at } }).reason, 'request_failed')
  assert.equal(cascadeCheckReport('vless', { failure: { at, httpStatus: 409, cascadeChanged: true } }).reason, 'cascade_changed')
})

test('malformed scalar fields from the API cannot copy raw strings to a report', () => {
  const result = {
    ...healthy, egress_confirmed: 'private text', tunnel: 'private text', rule: 'private text',
    handshake_age: 'private text', checked_at: 'private text',
  } as unknown as CascadeCheck
  const report = cascadeCheckReport('gre', { result })
  assert.equal(report.completed_at, null)
  assert.equal(report.stages?.gateway_egress_confirmed, false)
  assert.equal(report.stages?.routing_rule_present, null)
  assert.equal(report.stages?.tunnel_state, null)
  assert.equal(report.stages?.last_handshake_age_seconds, null)
  assert.doesNotMatch(JSON.stringify(report), /private text/)
})
