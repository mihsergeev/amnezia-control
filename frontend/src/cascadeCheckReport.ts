import type { CascadeCheck, CascadeTransport } from './api'
import { cascadeClientExitConfirmed, cascadeLocalRoute, cascadeSecurityState } from './cascadeUi.ts'

export type CascadeCheckFailure = { at: Date; httpStatus?: number; cascadeChanged?: boolean }
type CheckOutcome = { result: CascadeCheck } | { failure: CascadeCheckFailure }

export const CASCADE_CHECK_REPORT_FILENAME = 'cascade-check-diagnostics.json'

export function cascadeGatewayExitConfirmed(result: CascadeCheck): boolean {
  if (result.egress_confirmed != null) return result.egress_confirmed === true
  return Boolean(result.egress && result.direct && result.egress !== result.direct)
}

// Server reason strings are useful to an operator, but the report must only
// emit fixed codes rather than response text or SSH exceptions.
const REASONS = new Map([
  ['шлюз на входе не запущен', 'gateway_down'],
  ['канал AWG не подтвержден: проверьте рукопожатие и защиту маршрута', 'awg_link_unconfirmed'],
  ['нет свежего рукопожатия защищенного канала AWG', 'awg_handshake_stale'],
  ['нет GRE-туннеля', 'gre_tunnel_missing'],
  ['GRE-туннель выключен', 'gre_tunnel_down'],
  ['клиенты идут мимо шлюза (tproxy выключен)', 'tproxy_inactive'],
  ['пропало правило маршрутизации в шлюз', 'routing_rule_missing'],
  ['шлюз не получил внешний адрес от сервисов проверки', 'gateway_egress_unavailable'],
  ['из сети клиентов не удалось получить внешний адрес', 'container_egress_unavailable'],
  ['не удалось получить внешний адрес при прямом подключении', 'direct_egress_unavailable'],
  ['адрес выхода не удалось отличить от прямого подключения', 'gateway_matches_direct_egress'],
  ['клиенты выходят в интернет мимо выхода', 'container_matches_direct_egress'],
  ['внешние адреса клиентов и шлюза различаются', 'container_and_gateway_egress_differ'],
])

export function cascadeCheckReport(transport: CascadeTransport, outcome: CheckOutcome, expectedLocalRoute?: 'entry' | 'exit' | 'block') {
  const base = {
    schema_version: 1,
    diagnostic: 'installed_cascade_check',
    scope: 'server_side',
    external_client_connection_tested: false,
    transport: transport === 'vless' || transport === 'awg' || transport === 'gre' ? transport : 'unknown',
  }
  if ('failure' in outcome) {
    const { at, httpStatus, cascadeChanged } = outcome.failure
    const apiResponse = typeof httpStatus === 'number' && Number.isInteger(httpStatus) && httpStatus >= 400 && httpStatus <= 599
    return {
      ...base,
      completed_at: at.toJSON(),
      status: 'check_error',
      reason: cascadeChanged === true ? 'cascade_changed' : apiResponse ? 'http_error' : 'request_failed',
      http_status: apiResponse ? httpStatus : null,
    }
  }

  const { result } = outcome
  const gatewayEgressConfirmed = cascadeGatewayExitConfirmed(result)
  const containerEgressConfirmed = cascadeClientExitConfirmed(result)
  const age = result.handshake_age
  const tunnel = result.tunnel
  const localObserved = result.ru ? cascadeLocalRoute(result) : 'no_address_observed'
  const localTest = expectedLocalRoute === 'entry' || expectedLocalRoute === 'exit' || expectedLocalRoute === 'block'
    ? { expected: expectedLocalRoute, observed: localObserved }
    : null
  const localWarning = localTest && localObserved !== (localTest.expected === 'block' ? 'no_address_observed' : localTest.expected)
  return {
    ...base,
    completed_at: typeof result.checked_at === 'string' ? new Date(result.checked_at).toJSON() : null,
    status: result.ok !== true || !gatewayEgressConfirmed ? 'failed' : !containerEgressConfirmed || localWarning ? 'warning' : 'ok',
    reason: REASONS.get(result.reason ?? '') ?? null,
    stages: {
      entry_gateway_running: result.gateway === true,
      transparent_proxy_active: result.tproxy === true,
      routing_rule_present: typeof result.rule === 'boolean' ? result.rule : null,
      tunnel_state: base.transport === 'vless' ? 'not_applicable'
        : tunnel === 'UP' ? 'up' : tunnel === 'DOWN' ? 'down' : tunnel === 'UNKNOWN' ? 'unknown' : null,
      encryption: cascadeSecurityState(result),
      last_handshake_age_seconds: typeof age === 'number' && Number.isSafeInteger(age) && age >= 0 ? age : null,
      direct_egress_observed: Boolean(result.direct),
      gateway_egress_observed: Boolean(result.egress),
      gateway_egress_confirmed: gatewayEgressConfirmed,
      vpn_container_egress: result.leak === true ? 'entry' : containerEgressConfirmed ? 'exit'
        : result.client ? 'unconfirmed' : 'unavailable',
      entry_country_test: localTest,
    },
  }
}
