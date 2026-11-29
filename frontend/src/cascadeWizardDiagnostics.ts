import type { CascadeProbePurpose, CascadeTransport, CascadeTransportProbe } from './api'

export const PROBE_SIDE_ROLES = ['entry', 'exit'] as const
type Side = typeof PROBE_SIDE_ROLES[number]

export const PROBE_STAGE_LABELS = {
  checking_port: 'Выбор тестового порта',
  preparing_image: 'Подготовка образа',
  setup: 'Подготовка проверки',
  checking_image: 'Проверка образа',
  ready: 'Готов к передаче',
  start_transfer: 'Запуск передачи',
  connect: 'Открытие тестового соединения',
  accept: 'Ожидание тестового соединения',
  handshake: 'Обмен параметрами теста',
  send: 'Отправка тестовых данных',
  receive: 'Чтение тестовых данных',
  acknowledgement: 'Подтверждение приема',
  worker_result: 'Получение результата по SSH',
} as const

export const PROBE_OUTCOME_LABELS = {
  ok: 'Завершено',
  not_started: 'Этап не начался',
  local_image_missing: 'На сервере нет нужного локального образа',
  timeout: 'Истекло время ожидания',
  transfer_window_elapsed: 'Истекло окно передачи',
  eof: 'Соединение закрылось до окончания этапа',
  unknown: 'Причина не определена',
  integrity_mismatch: 'Целостность данных не подтверждена',
} as const

type SideDiagnostic = { stage: keyof typeof PROBE_STAGE_LABELS; outcome: keyof typeof PROBE_OUTCOME_LABELS }

// Older probe responses carry fixed messages. Match them exactly and export only their codes.
export const PROBE_ERROR_LABELS = {
  temporary_resource_busy: 'Временный ресурс проверки уже занят',
  temporary_resource_failed: 'Не удалось подготовить временный ресурс проверки',
  temporary_parameters_failed: 'Не удалось передать параметры временной проверки',
  temporary_resource_timeout: 'Превышено время подготовки временного ресурса',
  interface_busy: 'Имя временного интерфейса занято',
  container_busy: 'Имя временного контейнера занято',
  subnet_conflict: 'Временная подсеть пересекается с сетью сервера',
  route_conflict: 'Временная подсеть пересекается с маршрутом сервера',
  no_peer_route: 'На сервере нет маршрута до соседа',
  gre_exists: 'Между серверами уже существует GRE-туннель',
  xray_start_failed: 'Временный XRay не запустился',
  xray_listener_failed: 'Временный XRay не открыл порт',
  stopped: 'Проверка остановлена или передача прервалась',
  docker_missing: 'На сервере нет Docker',
  ip_missing: 'На сервере нет утилиты ip',
  iptables_missing: 'На сервере нет утилиты iptables',
  ip6tables_missing: 'На сервере нет утилиты ip6tables',
  ss_missing: 'На сервере нет утилиты ss',
  port_unavailable: 'Для проверки нет свободного порта',
  worker_no_response: 'Временная проверка не ответила',
  python_missing: 'На сервере нет python3',
  not_started: 'Проверка не запущена',
  exit_not_ready: 'Выход не готов к проверке',
  entry_not_ready: 'Вход не готов к проверке',
  setup_or_result_failed: 'Не удалось подготовить или завершить временную проверку',
  cleanup_unconfirmed: 'Не удалось подтвердить очистку временных ресурсов',
  connect_failed: 'Не удалось открыть тестовое соединение через туннель',
  partial_transfer: 'Через туннель получена только часть тестовых данных',
  integrity_unconfirmed: 'Получены все данные, но проверка целостности не подтверждена',
  no_data: 'Выход не получил тестовые данные через туннель',
  receiver_result_missing: 'Не удалось подтвердить, сколько данных получил выход',
  worker_results_missing: 'Не удалось получить результаты временной проверки',
  local_image_missing: 'На сервере нет нужного локального образа',
  image_preparation_failed: 'Не удалось подготовить образ для проверки',
  image_preparation_timeout: 'Превышено время подготовки образа для проверки',
  image_pull_dns: 'Ошибка DNS при загрузке образа Docker',
  image_pull_timeout: 'Истекло время загрузки образа Docker',
  image_pull_tls: 'Ошибка проверки TLS при загрузке образа Docker',
  image_pull_network: 'Ошибка сетевого подключения при загрузке образа Docker',
  image_pull_failed: 'Не удалось загрузить образ Docker из доступных реестров',
  image_digest_mismatch: 'Digest загруженного образа Docker не совпадает с ожидаемым',
  image_cleanup_unconfirmed: 'Не подтверждена очистка временной подготовки образа',
  image_preparation_busy: 'На сервере уже идет подготовка образа для проверки',
  image_preparation_start_failed: 'Не удалось запустить подготовку образа для проверки',
} as const

type ProbeError = keyof typeof PROBE_ERROR_LABELS
const probeErrors = new Map<string, ProbeError>(Object.entries(PROBE_ERROR_LABELS).map(([code, label]) => [label, code as ProbeError]))

export const PROBE_REQUEST_ERROR_LABELS = {
  cascade_no_common_address_family: 'У входа и выхода нет общего семейства IP-адресов.',
  cascade_selected_address_family_unavailable: 'Выбранное семейство адресов недоступно для канала.',
  cascade_server_offline: 'Сервер недоступен. Проверьте подключение к нему.',
  cascade_role_in_use: 'Сервер уже входит в каскад',
  cascade_duplicate_host: 'Этот узел уже используется под другой записью сервера',
  cascade_ipv4_source_not_nat: 'Ручной IPv4 источника доступен для входа за NAT с публичным IPv4 выхода',
  cascade_ipv4_source_unknown: 'Не удалось определить IPv4 серверов',
  cascade_ipv6_address_unknown: 'Укажите адреса IPv6 для связи между узлами каскада',
  cascade_ipv6_source_mismatch: 'Выбранные IPv6 должны совпадать с адресами исходящего маршрута между узлами',
  cascade_no_inner_subnet: 'Для каскада нет свободной внутренней подсети на входе и выходе',
  same_server: 'Вход и выход указывают на один сервер',
  server_not_found: 'Сервер не найден',
  node_busy: 'Нода занята другой операцией панели, повторите через минуту.',
  ssh_failed: 'Не удалось выполнить проверку по SSH.',
  cancelled: 'Проверка отменена',
  invalid_settings: 'Панель отклонила параметры проверки.',
  rate_limited: 'Слишком много проверок. Повторите позже.',
  http_error: 'Панель не смогла выполнить запрос проверки.',
  network_error: 'Не удалось получить ответ от панели.',
  invalid_response: 'Панель вернула некорректный результат проверки.',
  speed_channel_changed: 'Адреса или порты во время замера отличались от проверенных. Повторите проверку связи AWG.',
} as const

type RequestError = keyof typeof PROBE_REQUEST_ERROR_LABELS
export type ProbeRequestFailure = { code: RequestError; http_status?: number; side?: Side }

function hasKey<T extends object>(object: T, key: unknown): key is keyof T {
  return typeof key === 'string' && Object.hasOwn(object, key)
}

function sideRole(value: unknown): Side | undefined {
  return value === 'entry' || value === 'exit' ? value : undefined
}

function errorStatus(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isInteger(value) && value >= 400 && value <= 599 ? value : undefined
}

export function probeRequestFailure(status: number, code: unknown, message: string, side: unknown): ProbeRequestFailure {
  let reason: RequestError = 'http_error'
  if (hasKey(PROBE_REQUEST_ERROR_LABELS, code) && code.startsWith('cascade_')) reason = code
  else if (status === 400 && (message === 'Вход и выход - один сервер' || message === 'Вход и выход указывают на один сервер')) reason = 'same_server'
  else if (status === 404 && message === 'Сервер не найден') reason = 'server_not_found'
  else if (status === 409 && message === 'Нода занята другой операцией панели, повторите через минуту.') reason = 'node_busy'
  else if (status === 502 && message.startsWith('Ошибка SSH: ')) reason = 'ssh_failed'
  else if (status === 499) reason = 'cancelled'
  else if (status === 400 || status === 422) reason = 'invalid_settings'
  else if (status === 429) reason = 'rate_limited'
  return { code: reason, http_status: errorStatus(status), side: sideRole(side) }
}

export type TransportProbeReport = ReturnType<typeof transportProbeReport>

export function transportProbeReport(transport: CascadeTransport, family: 'ipv4' | 'ipv6', requestSeconds: number,
  result: CascadeTransportProbe | null, failure: ProbeRequestFailure | undefined, purpose: CascadeProbePurpose = 'connectivity') {
  const requested = safeNumber(result?.requested_bytes, true)
  const received = safeNumber(result?.bytes, true)
  const sent = safeNumber(result?.sent_bytes, true)
  const transferSeconds = safeNumber(result?.secs)
  const receiverSeconds = safeNumber(result?.receiver_secs)
  const receiverReported = typeof result?.receiver_reported === 'boolean' ? result.receiver_reported : undefined
  const sides: Partial<Record<Side, SideDiagnostic>> = {}
  for (const side of PROBE_SIDE_ROLES) {
    const observation = result?.diagnostics?.[side]
    if (hasKey(PROBE_STAGE_LABELS, observation?.stage) && hasKey(PROBE_OUTCOME_LABELS, observation?.outcome)) {
      sides[side] = { stage: observation.stage, outcome: observation.outcome }
    }
  }
  const error = probeErrors.get(result?.error ?? '')
  const cleanup = PROBE_SIDE_ROLES.filter(side => Array.isArray(result?.cleanup_failed) && result.cleanup_failed.includes(side))
  const transferKnown = (received ?? 0) > 0 || sent !== undefined || transferSeconds !== undefined || receiverSeconds !== undefined
    || Object.values(sides).some(side => ['connect', 'accept', 'handshake', 'send', 'receive', 'acknowledgement'].includes(side.stage))
  const receivedKnown = receiverReported ?? ((received ?? 0) > 0 || receiverSeconds !== undefined)
  const status = failure || !result ? 'request_error' : result.status === 'unavailable' ? 'unavailable'
    : result.status === 'ok' && result.ok === true && !cleanup.length ? 'ok' : 'failed'
  const mbps = safeNumber(result?.mbps)
  const speed = transport === 'awg' && purpose === 'speed' && result?.purpose === 'speed'
  const measuredSpeed = speed && receiverReported === true && (receiverSeconds ?? 0) > 0
    && received !== undefined && requested !== undefined && received > 0 && (mbps ?? 0) > 0
  const partialSpeed = measuredSpeed && status === 'failed' && result.speed_estimated === true && !cleanup.length && received < requested
  const completeSpeed = measuredSpeed && status === 'ok' && received === requested
  const throughput = (transport !== 'awg' && status === 'ok') || completeSpeed || partialSpeed ? mbps : undefined
  return {
    version: 1,
    check: 'cascade_transport',
    transport: transport === 'awg' || transport === 'vless' || transport === 'gre' ? transport : undefined,
    purpose: transport === 'awg' ? purpose : undefined,
    address_family: family === 'ipv4' || family === 'ipv6' ? family : undefined,
    status,
    request_seconds: safeNumber(requestSeconds),
    requested_bytes: requested,
    received_bytes: receivedKnown ? received : undefined,
    receiver_reported: transferKnown || receivedKnown ? receiverReported : undefined,
    sent_bytes: sent,
    transfer_round_trip_seconds: transferSeconds,
    receiver_seconds: receiverSeconds,
    throughput_mbps: throughput,
    speed_estimated: partialSpeed ? true : undefined,
    measurement_status: purpose === 'speed' ? partialSpeed ? 'estimated' : completeSpeed ? 'complete' : 'unavailable' : undefined,
    transfer_ok: typeof result?.transfer_ok === 'boolean' ? result.transfer_ok : undefined,
    preliminary_tcp: typeof result?.prerequisite_tcp?.ok === 'boolean' ? result.prerequisite_tcp.ok : undefined,
    reason: result?.reason === 'local_image_missing' ? 'local_image_missing' : undefined,
    probe_error: error ?? (receivedKnown && requested !== undefined && received !== undefined && received > 0 && received < requested
      ? 'partial_transfer' : undefined),
    failed_side: sideRole(result?.failed_side),
    sides: sides.entry || sides.exit ? sides : undefined,
    cleanup_unconfirmed: cleanup.length ? cleanup : undefined,
    request_failure: failure && {
      code: hasKey(PROBE_REQUEST_ERROR_LABELS, failure.code) ? failure.code : 'http_error' as const,
      http_status: errorStatus(failure.http_status),
      side: sideRole(failure.side),
    },
  }
}

function safeNumber(value: unknown, integer = false): number | undefined {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || integer && !Number.isSafeInteger(value)) return undefined
  return value
}
