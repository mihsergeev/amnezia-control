import { passwordHeaders } from './passwordHeaders'
import { translate } from './i18n'
import { serverMessage } from './serverErrors'
import { downloadResponse } from './download'
import type { LogoTheme } from './logoAdapt'
import { debugLogsPath, type DebugLogFilters, type DebugLogsResponse } from './debugLogs'
import {
  getSessionGeneration,
  getToken,
  hasRememberedLogin,
  refreshSession,
  SESSION_HEADER,
  setToken,
  waitForSessionRefresh,
  withSessionLock,
} from './authSession'

export { getToken } from './authSession'

export type LogoSize = { desktop: number; mobile: number }
export const DEFAULT_PANEL_TITLE = 'Amnezia Control'
export const MAX_BRANDING_TITLE_LENGTH = 80

export type Branding = {
  version: string | null
  size?: LogoSize
  login_size?: number
  header_title?: string
  hide_header_title?: boolean
  tab_title?: string
  append_tab_brand?: boolean
}

export function panelTabTitle({ tab_title, append_tab_brand }: Pick<Branding, "tab_title" | "append_tab_brand">) {
  const title = tab_title?.trim() || DEFAULT_PANEL_TITLE
  const suffix = ` · ${DEFAULT_PANEL_TITLE}`
  if (!append_tab_brand || title === DEFAULT_PANEL_TITLE || title.endsWith(suffix)) return title
  return title + suffix
}

export function logoUrl(version: string, theme: LogoTheme) {
  return `/api/branding/logo/${theme}?v=${encodeURIComponent(version)}`
}

/** The answer was lost or timed out: the server may have done the work. */
export function maybeDone(err: unknown): boolean {
  return !(err instanceof ApiError) || err.status >= 500
}

export class ApiError extends Error {
  status: number
  code?: string
  hasJsonBody: boolean
  side?: 'entry' | 'exit'
  raw: string // текст сервера до перевода: по нему узнают ошибку

  constructor(message: string, status: number, code?: string, hasJsonBody = true, side?: 'entry' | 'exit') {
    super(serverMessage(message))
    this.raw = message
    this.status = status
    this.code = code
    this.hasJsonBody = hasJsonBody
    this.side = side
  }
}

// --- Код 2FA для степ-апа ---------------------------------------------------
// При включенной 2FA опасные действия просят и код. Окно подтверждения
// (StepUpModal) кладет код сюда на время своего запроса, и он уходит заголовком
// X-Confirm-OTP: так не пришлось менять все вызовы с паролем. Бэкенд просит код
// ответом 403 с заголовком X-Need-OTP.
let stepUpOtp = ''
let stepUpNeedOtp: (() => void) | null = null

export async function withStepUpOtp<T>(
  otp: string,
  onNeedOtp: () => void,
  fn: () => Promise<T>,
): Promise<T> {
  stepUpOtp = otp.trim()
  stepUpNeedOtp = onNeedOtp
  try {
    return await fn()
  } finally {
    stepUpOtp = ''
    stepUpNeedOtp = null
  }
}

function withOtp(init: RequestInit, otp: string): RequestInit {
  if (!otp) return init
  const headers = new Headers(init.headers)
  headers.set('X-Confirm-OTP', otp)
  return { ...init, headers }
}

function refreshUnavailable() {
  return new ApiError(translate('Не удалось обновить вход. Попробуйте ещё раз.'), 503)
}

function signInChanged() {
  return new ApiError(translate('Вход изменился. Повторите действие.'), 409)
}

async function authorizedFetch(path: string, init: RequestInit = {}, allowRefresh = true): Promise<Response> {
  if (path === '/api/branding' && (!init.method || init.method === 'GET')) {
    return fetch(path, init)
  }
  const generation = getSessionGeneration()
  const remembered = hasRememberedLogin()
  const headers = new Headers(init.headers)
  const method = init.method?.toUpperCase() ?? 'GET'
  const safeToReplay = (method === 'GET' || method === 'HEAD') && !headers.has('X-Confirm-OTP')
  const send = (token: string | null) => {
    if (token) headers.set('Authorization', `Bearer ${token}`)
    return fetch(path, { ...init, headers })
  }
  const checkGeneration = (done?: Response) => {
    // A change that already went through is reported as done: an error here
    // would make the admin repeat it (a second client, a second revoke).
    if (done && !safeToReplay && done.ok) return
    if (generation !== getSessionGeneration() && getToken()) throw signInChanged()
  }

  init.signal?.throwIfAborted()
  let token = getToken()
  if (!remembered || !allowRefresh) return send(token)
  // Запросы фоновых виджетов не продлевают срок сохранённого входа.
  if (document.hidden && safeToReplay) {
    if (!token) throw refreshUnavailable()
    const res = await send(token)
    checkGeneration(res)
    if (res.status === 401 && hasRememberedLogin()) throw refreshUnavailable()
    return res
  }
  let refreshFailed = false
  try {
    token = await refreshSession()
  } catch {
    refreshFailed = true
    if (!token) throw refreshUnavailable()
  }
  checkGeneration()
  if (!token) throw new ApiError(translate('Войдите в панель снова'), 401)
  const response = await send(token)
  checkGeneration(response)
  if (response.status !== 401 || !hasRememberedLogin()) return response
  if (refreshFailed) throw refreshUnavailable()

  let fresh = getToken()
  if (!fresh || fresh === token) {
    try {
      fresh = await refreshSession(true)
    } catch {
      throw refreshUnavailable()
    }
  }
  checkGeneration()
  if (!fresh) return response
  if (!safeToReplay) {
    throw new ApiError(translate('Вход обновлён. Повторите действие.'), 409)
  }
  const retried = await send(fresh)
  checkGeneration(retried)
  return retried
}

// fetch с поддержкой кода 2FA: вне окна подтверждения (свои формы с паролем)
// код спрашиваем prompt-ом и повторяем запрос один раз
async function stepUpFetch(path: string, init: RequestInit = {}, allowRefresh = true): Promise<Response> {
  const res = await authorizedFetch(path, withOtp(init, stepUpOtp), allowRefresh)
  if (res.status !== 403 || res.headers.get('X-Need-OTP') !== '1') return res
  if (stepUpNeedOtp) {
    stepUpNeedOtp()
    return res
  }
  const code = window.prompt(translate('Введите код 2FA из приложения'))?.trim()
  if (!code) return res
  return authorizedFetch(path, withOtp(init, code), allowRefresh)
}

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  return jsonRequest<T>(path, options)
}

async function jsonRequest<T>(path: string, options: RequestInit, allowRefresh = true): Promise<T> {
  const headers = new Headers(options.headers)
  if (!headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  return responseData<T>(await stepUpFetch(path, { ...options, headers }, allowRefresh))
}

async function responseData<T>(res: Response): Promise<T> {
  if (res.status === 204) return undefined as T

  const body = await res.json().catch(() => null)
  if (!res.ok) {
    const code = body?.detail?.code
    const side = body?.detail?.side
    throw new ApiError(errorDetail(body, res.status), res.status, typeof code === 'string' ? code : undefined, body !== null,
      side === 'entry' || side === 'exit' ? side : undefined)
  }
  return body as T
}

export type PanelUpdateInfo = {
  current_version: string
  latest_version: string | null
  release_url: string | null
  status: 'up_to_date' | 'available' | 'ahead' | 'unavailable' | 'disabled' | 'unknown'
  checked_at: string | null
  stale: boolean
}

export function getPanelUpdateInfo(signal: AbortSignal): Promise<PanelUpdateInfo> {
  return api<PanelUpdateInfo>('/api/updates', { signal, cache: 'no-store' })
}

export function checkPanelUpdate(signal: AbortSignal): Promise<PanelUpdateInfo> {
  return api<PanelUpdateInfo>('/api/updates/check', { method: 'POST', signal })
}

const panelInstallationPhases = [
  'idle', 'queued', 'verifying', 'backing_up', 'installing', 'checking',
  'succeeded', 'rolling_back', 'rolled_back', 'failed', 'recovery_required',
] as const

export type PanelInstallation = {
  enabled: boolean
  phase: typeof panelInstallationPhases[number]
  version: string | null
  error: string | null
}

async function panelInstallationRequest(options: RequestInit): Promise<PanelInstallation> {
  // The installer takes a fresh OTP in its JSON body. Do not use the shared OTP
  // header or its interactive challenge, which can replay a rejected request.
  const response = await authorizedFetch('/api/updates/installation', options)
  const result = await responseData<PanelInstallation>(response)
  if (!result || typeof result.enabled !== 'boolean' || !panelInstallationPhases.includes(result.phase)
    || (result.version !== null && typeof result.version !== 'string')
    || (result.error !== null && typeof result.error !== 'string')) {
    throw new ApiError(translate('Некорректный ответ установщика.'), 502)
  }
  return result
}

export function getPanelInstallation(signal: AbortSignal): Promise<PanelInstallation> {
  return panelInstallationRequest({ signal, cache: 'no-store' })
}

export function startPanelInstallation(version: string, password: string, otp: string, signal: AbortSignal): Promise<PanelInstallation> {
  return panelInstallationRequest({
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...SESSION_HEADER },
    body: JSON.stringify({ version, password, otp }),
    signal,
    redirect: 'error',
  })
}

export function getDebugLogs(filters: DebugLogFilters, signal?: AbortSignal): Promise<DebugLogsResponse> {
  return api<DebugLogsResponse>(debugLogsPath(filters), { signal })
}

export async function downloadDebugLogs(filters: DebugLogFilters, signal?: AbortSignal): Promise<void> {
  const res = await stepUpFetch(debugLogsPath(filters, true), { signal })
  if (!res.ok) {
    const body = await res.json().catch(() => null)
    throw new ApiError(errorDetail(body, res.status), res.status)
  }
  await downloadResponse(res, 'support-debug-logs.zip')
}

// Текст ошибки из ответа. У 422 FastAPI detail - массив ошибок валидации, и
// раньше вместо него показывалось "Ошибка HTTP 422".
export function errorDetail(body: unknown, status: number): string {
  const detail = (body as { detail?: unknown } | null)?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail) && detail.length) {
    return detail
      .map((d: { loc?: unknown[]; msg?: string }) => {
        const field = (d.loc ?? []).filter((x) => x !== 'body').join('.')
        // свой текст ошибки схемы pydantic отдает с приставкой "Value error, "
        const own = /^Value error, (.+)$/s.exec(d.msg ?? '')?.[1]
        if (own) return serverMessage(own)
        const text = serverMessage(d.msg ?? '')
        return field ? `${field}: ${text}` : text
      })
      .join('; ')
  }
  if (detail && typeof detail === 'object' && 'message' in detail && typeof detail.message === 'string') {
    return detail.message
  }
  return translate('Ошибка HTTP {status}', { status })
}

let logoutInFlight: Promise<void> | null = null

// Тем же замком защищаем запросы, которые отзывают старые токены и cookie.
// JWT при необходимости обновляется до взятия замка.
async function changeSession<T>(request: () => Promise<T>, apply: (value: T) => void): Promise<T> {
  const version = getSessionGeneration()
  if (hasRememberedLogin()) {
    let token: string | null
    try {
      token = await refreshSession()
    } catch {
      throw refreshUnavailable()
    }
    if (!token) throw new ApiError(translate('Войдите в панель снова'), 401)
  }
  return withSessionLock(async () => {
    if (version !== getSessionGeneration()) throw signInChanged()
    const result = await request()
    if (version !== getSessionGeneration()) throw signInChanged()
    apply(result)
    return result
  })
}

export async function loginPanel(
  username: string, password: string, otp: string | null, remember: boolean, trustDevice = false,
) {
  await logoutInFlight
  await withSessionLock(async () => {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...SESSION_HEADER },
      credentials: 'same-origin',
      body: JSON.stringify({ username, password, otp, remember, ...(otp && trustDevice ? { trust_device: true } : {}) }),
      signal: AbortSignal.timeout(15_000),
    })
    const { access_token } = await responseData<{ access_token: string }>(res)
    setToken(access_token)
  })
}

export function logoutServer(): Promise<void> {
  if (logoutInFlight) return logoutInFlight
  const token = getToken()
  const refreshing = waitForSessionRefresh()
  setToken(null)
  logoutInFlight = (async () => {
    await refreshing?.catch(() => null)
    await withSessionLock(async () => {
      // A newer login in another tab may already own the browser cookie.
      if (getToken() || hasRememberedLogin()) return
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: { ...SESSION_HEADER, ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        credentials: 'same-origin',
        keepalive: true,
        signal: AbortSignal.timeout(10_000),
      })
    })
  })().catch(() => {
    // The local session is already closed.
  }).finally(() => { logoutInFlight = null })
  return logoutInFlight
}

export type BrowserAccessEntry = {
  id: string
  user_agent: string
  created_at: string
  last_used_at: string
  expires_at: string
  current: boolean
}

export function listRememberedSessions(signal?: AbortSignal): Promise<BrowserAccessEntry[]> {
  return api<BrowserAccessEntry[]>('/api/auth/sessions', { signal })
}

export async function revokeRememberedSession({ id, current }: BrowserAccessEntry): Promise<void> {
  const path = `/api/auth/sessions/${encodeURIComponent(id)}`
  const options = { method: 'DELETE' }
  if (current) {
    await changeSession(() => jsonRequest<void>(path, options, false), () => setToken(null))
  } else {
    await api<void>(path, options)
  }
}

export function listTrustedDevices(signal?: AbortSignal): Promise<BrowserAccessEntry[]> {
  return api<BrowserAccessEntry[]>('/api/auth/trusted-devices', { headers: SESSION_HEADER, signal })
}

export function revokeTrustedDevice({ id }: BrowserAccessEntry): Promise<void> {
  return api<void>(`/api/auth/trusted-devices/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: SESSION_HEADER,
  })
}

// Скачивание файла с POST-запроса: fetch с токеном -> blob -> загрузка.
async function downloadPost(
  path: string,
  body: unknown,
  fallback: string,
  headers: Record<string, string> = {},
): Promise<Headers> {
  const res = await stepUpFetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  })
  if (!res.ok) {
    const err = await res.json().catch(() => null)
    throw new ApiError(errorDetail(err, res.status), res.status)
  }
  await downloadResponse(res, fallback)
  return res.headers
}

// Смена пароля: возвращает новый токен (старые инвалидируются на бэкенде).
export async function changePassword(
  current_password: string,
  new_password: string,
): Promise<void> {
  await changeSession(
    () => jsonRequest<{ access_token: string }>('/api/auth/password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password }),
    }, false),
    (r) => setToken(r.access_token),
  )
}

// Скачивание бэкапа. В нем SSH-ключ ко всем нодам, поэтому нужен пароль.
export async function downloadBackup(password: string): Promise<void> {
  await downloadPost('/api/backup/download', { password }, 'acontrol-backup.tar.gz')
}

// Восстановление: архив в теле POST (без multipart), пароль заголовком.
export async function restoreBackup(
  file: File | Blob,
  password: string,
): Promise<{ restored: Record<string, number>; ssh_requires_check?: number[]; expired_held?: { clients: number; days: number } }> {
  return changeSession(
    async () => responseData<{
      restored: Record<string, number>
      ssh_requires_check?: number[]
      expired_held?: { clients: number; days: number }
      access_token?: string
    }>(await stepUpFetch('/api/backup/restore', {
      method: 'POST',
      headers: passwordHeaders(password),
      body: file,
    }, false)),
    (r) => { if (r?.access_token) setToken(r.access_token) },
  )
}

export type BackupItem = { filename: string; size: number; created: string }

export async function downloadSavedBackup(filename: string, password: string): Promise<void> {
  await downloadPost(
    `/api/backup/file/${encodeURIComponent(filename)}`, { password }, filename,
  )
}

// Перенос одного сервера между панелями (в отличие от бэкапа, который
// переносит панель целиком и затирает принимающую).
export type ServerImportResult = {
  server_id: number
  name: string
  host: string
  imported: Record<string, number>
  skipped_tables: string[]
  warnings?: string[]
}

// В файле приватные ключи клиентов: пароль заголовком, как у восстановления.
export async function exportServer(
  id: number,
  history: boolean,
  password: string,
): Promise<void> {
  const res = await stepUpFetch(`/api/servers/${id}/export?history=${history}`, {
    headers: passwordHeaders(password),
  })
  if (!res.ok) {
    const err = await res.json().catch(() => null)
    throw new ApiError(errorDetail(err, res.status), res.status)
  }
  await downloadResponse(res, 'server.acontrol-server.json')
}

export async function importServerFile(file: File | Blob): Promise<ServerImportResult> {
  const res = await authorizedFetch('/api/servers/import-file', {
    method: 'POST',
    body: file,
  })
  const body = await res.json().catch(() => null)
  if (!res.ok) throw new ApiError(errorDetail(body, res.status), res.status)
  return body
}

export type Server = {
  ssh_access_pending?: boolean
  ssh_jump_server_id?: number | null
  ssh_source_mode?: 'panel' | 'custom' | 'any'
  ssh_source_ips?: string[]
  ssh_firewall_mode?: 'add' | 'preserve'
  id: number
  name: string
  host: string
  client_endpoint?: string
  ssh_port: number
  ssh_user: string
  note: string
  group_name: string
  position: number
  country: string
  country_override?: string
  // адрес выхода клиентов в интернет, если он не совпадает с host (вход каскада)
  egress_ip: string
  egress_country: string
  egress_org: string
  egress_at: string | null
  last_check_ok: boolean | null
  last_check_at: string | null
  last_check_info: string
  // блокировка торрентов в контейнерах AWG/OpenVPN и пауза тех, кто качает
  torrent_block: boolean
  torrent_autopause: boolean
  alerts_enabled: boolean
  created_at: string
  updated_at: string
}

// ключ SSH сервера до входа: отпечаток подтверждают перед отправкой пароля
export type HostKey = {
  known: boolean
  fingerprint: string
  key_type: string
}

export type CheckInfo = {
  ssh_access_warning?: string
  error?: string
  hostname?: string
  // root | yes | no | '' - может ли пользователь SSH выполнять sudo без пароля
  sudo?: string
  // на сервере стоит ключ полного доступа (приложение AmneziaVPN)
  fullaccess_key?: boolean
  docker?: boolean
  containers?: string[]
  amnezia_containers?: string[]
  // реальный протокол каждого контейнера, определённый по его КОНФИГУ:
  // awg1 | awg2 | awg3 | openvpn | xray. Имя контейнера версию не отражает —
  // на боевой ноде встречается amnezia-awg2, внутри которого конфиг 1.0.
  protocols?: Record<string, string>
  // поднятые GRE-туннели ноды (каскад через GRE)
  tunnels?: { kind: string; name: string; remote: string }[]
  // Optional runtime proof from the latest SSH check, never inferred from a DB label.
  cascade_link?: { transport: 'awg'; encrypted: boolean; healthy?: boolean; tunnel: string; public_remote: string; handshake_age: number | null }
  manual_cascade?: { transport: 'vless'; security?: string; network?: string; exit_host: string; exit_port?: number; exit_name?: string; exit_country?: string }
  // AWG containers whose interface is not up (amneziawg-go died)
  awg_down?: string[]
  // repairs by the node's healer, per instance (awg2 = amnezia-awg2, awg3 = amnezia-awg3)
  awg_heal?: Record<string, { count: number; failed: number; at: number; ok: boolean }>
}

// protocol tab key (see protocolsFromContainers) of an AWG container
function awgKeyOf(container: string, containers: string[]): string | null {
  if (/^amnezia-awg3/.test(container)) return 'awg3'
  if (container === 'amnezia-awg' && containers.some((c) => /^amnezia-awg2/.test(c))) return 'awglegacy'
  if (/^amnezia-awg/.test(container)) return 'awg'
  return null
}

// protocol keys whose AWG interface is down at the latest check
export function awgDownKeys(info: CheckInfo | null): Set<string> {
  const containers = info?.amnezia_containers ?? []
  const keys = new Set<string>()
  for (const c of info?.awg_down ?? []) {
    const key = awgKeyOf(c, containers)
    if (key) keys.add(key)
  }
  return keys
}

// healer statistics for a protocol tab key
export function awgHealOf(info: CheckInfo | null, key: string) {
  const inst = key === 'awg3' ? 'awg3' : key === 'awg' ? 'awg2' : ''
  return inst ? info?.awg_heal?.[inst] : undefined
}

export function parseCheckInfo(server: Server): CheckInfo | null {
  if (!server.last_check_info) return null
  try {
    return JSON.parse(server.last_check_info) as CheckInfo
  } catch {
    return null
  }
}

// Сохранить ручной порядок карточек (drag-and-drop): плоский список в порядке
// отображения, каждый с (возможно новой) группой.
export function reorderServers(
  order: { id: number; group_name: string }[],
): Promise<void> {
  return api<void>('/api/servers/order', {
    method: 'POST',
    body: JSON.stringify({ order }),
  })
}

export type ServerForm = {
  ssh_jump_server_id?: number | null
  ssh_source_mode?: 'panel' | 'custom' | 'any'
  ssh_source_ips?: string[]
  ssh_firewall_mode?: 'add' | 'preserve'
  country_override?: string
  name: string
  host: string
  client_endpoint: string
  ssh_port: number
  ssh_user: string
  note: string
  group_name: string
  // только при изменении сервера
  torrent_block?: boolean
  torrent_autopause?: boolean
  alerts_enabled?: boolean
  manual_exit_name?: string | null
}

export type TorrentClient = {
  protocol: string
  client_id: string
  name: string
  hits: number
  first_seen: string
  last_seen: string
}

export type TorrentInfo = {
  // правила на ноде: null - еще не проверяли
  active: boolean | null
  checked_at: string | null
  error: string
  clients: TorrentClient[]
}

export async function getTorrent(serverId: number): Promise<TorrentInfo> {
  return api<TorrentInfo>(`/api/servers/${serverId}/torrent`)
}

export type PanelConfig = {
  default_ssh_user: string
  panel_ip: string
}

export type AwgClient = {
  group_name?: string
  device_name?: string
  name: string
  public_key: string
  address: string
  latest_handshake: number | null
  rx_bytes: number
  tx_bytes: number
  endpoint: string
  has_config: boolean
  note: string
  expires_at?: string | null
  paused?: boolean
}

export type AwgState = {
  container: string
  // для вкладки 3.x: несёт ли конфиг ноды ключи 3.1. false = там ещё 3.0 и
  // ноду надо пересобрать, иначе выданные конфиги будут трёхнулевыми
  params_v31?: boolean
  interface: string
  listen_port: number
  server_public_key: string
  endpoint: string
  address: string
  clients: AwgClient[]
  legacy_container?: string | null
  version?: string
  transport?: 'udp' | 'tcp'
  capabilities?: ClientCapabilities
}

export type CreatedClient = {
  client: AwgClient
  config: string
  config_amnezia: string
}

export type NativeClientConfig = {
  config: string
  name: string
  filename: string
  format: 'wireguard' | 'openvpn'
}

export type NativeCreatedClient<T> = Omit<NativeClientConfig, 'name'> & { client: T }

export type ClientCapabilities = Partial<Record<'native_config' | 'pause' | 'reissue' | 'notes' | 'limits' | 'history' | 'rename' | 'bulk' | 'update' | 'config_backups' | 'config_restore' | 'remove' | 'amnezia_export', boolean>>

export type ClientProtocol = 'awg' | 'awg3' | 'awglegacy' | 'openvpn' | 'xray' | 'wireguard' | 'openvpn-native'
export type DeployProtocol = 'awg' | 'awg3' | 'xray' | 'openvpn' | 'wireguard' | 'openvpn-native'

export type DiagnosticStage = 'observed' | 'not_observed' | 'unknown' | 'unsupported'
export type ClientDiagnostic = {
  schema_version: 1
  id: string
  protocol: ClientProtocol
  status: 'preparing' | 'waiting' | 'checking' | 'complete' | 'expired' | 'cancelled' | 'unavailable'
  created_at: string
  expires_at: string
  window_started_at: string | null
  browser_observed_at: string | null
  final_sampled_at: string | null
  finished_at: string | null
  stages: {
    browser: 'observed' | 'not_observed'
    handshake: DiagnosticStage
    traffic: DiagnosticStage
    egress: 'matches' | 'different' | 'unknown'
    rx_bytes: number | null
    tx_bytes: number | null
  }
}

const diagnosticPath = '/api/client-diagnostics'

export function startClientDiagnostic(serverId: number, protocol: ClientProtocol, clientId: string) {
  return api<ClientDiagnostic & { token: string }>(diagnosticPath, {
    method: 'POST',
    body: JSON.stringify({ server_id: serverId, protocol, client_id: clientId }),
    cache: 'no-store',
    signal: AbortSignal.timeout(10000),
  })
}

export function getClientDiagnostic(id: string, signal: AbortSignal) {
  return api<ClientDiagnostic>(`${diagnosticPath}/${encodeURIComponent(id)}`, { signal, cache: 'no-store' })
}

export function cancelClientDiagnostic(id: string) {
  return api<void>(`${diagnosticPath}/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    cache: 'no-store',
    keepalive: true,
    signal: AbortSignal.timeout(8000),
  })
}

export async function downloadClientDiagnostic(id: string): Promise<void> {
  const response = await authorizedFetch(`${diagnosticPath}/${encodeURIComponent(id)}/report`, {
    cache: 'no-store',
    signal: AbortSignal.timeout(8000),
  })
  if (!response.ok || !response.headers.get('Content-Type')?.startsWith('application/json')) {
    throw new ApiError(translate('Не удалось скачать отчёт проверки.'), response.status)
  }
  await downloadResponse(response, 'client-diagnostic.json')
}

export type ImportPreview = {
  name: string
  host: string
  ssh_port: number
  ssh_user: string
  protocols: string[]
  has_password: boolean
}

export type ImportResult = {
  name: string
  host: string
  ok: boolean
  server_id: number | null
  bootstrapped: boolean
  message: string
}

export type DeployStatus = {
  state: 'running' | 'done' | 'error' | 'unknown'
  log: string
}

export type VersionInfo = {
  deployed: boolean
  current_version: string | null
  current_awg_go: string | null
  latest_version: string | null
  latest_updated: string
  update_available: boolean
  foreign_container?: string | null
  adoptable?: boolean
}

// снимки конфига на ноде (для отката пересборки), для любого протокола
export type SnapProto = DeployProtocol
export type Snapshot = { id: string; clients: number }

export function listConfigBackups(
  serverId: number,
  proto: SnapProto,
): Promise<Snapshot[]> {
  return api<Snapshot[]>(`/api/servers/${serverId}/${proto}/config-backups`)
}

export async function restoreConfig(
  serverId: number,
  proto: SnapProto,
  id: string,
): Promise<void> {
  await api(`/api/servers/${serverId}/${proto}/config-restore`, {
    method: 'POST',
    body: JSON.stringify({ id }),
  })
}

export type ServerStat = {
  id: number
  name: string
  online: boolean
  clients_total: number
  clients_online: number
  rx_total: number
  tx_total: number
}

export type TopClient = {
  server_id: number
  server_name: string
  // awg / awg3 / awglegacy / openvpn / xray - версию сам ключ не несет
  protocol: string
  // протокол с версией, как на карточке сервера: "AmneziaWG 2.0", "Legacy"...
  protocol_label?: string
  client_id: string
  name: string
  rx: number
  tx: number
  total: number
}

export type NodeMetric = {
  server_id: number
  cpu_count: number
  load1: number
  // загрузка CPU между двумя снимками сборщика, %; null - еще не с чем сравнить
  cpu_pct: number | null
  // PSI cpu some avg60: доля времени, когда задачам не хватало процессора, %
  psi_cpu: number | null
  mem_total: number
  mem_used: number
  disk_total: number
  disk_used: number
  uptime_seconds: number
  ts: string
}

export type Overview = {
  servers_total: number
  servers_online: number
  clients_total: number
  clients_online: number
  rx_total: number
  tx_total: number
  per_server: ServerStat[]
}

export type HistoryPoint = {
  ts: string
  clients_online: number
  throughput: number
  rx_total: number
  tx_total: number
  // скорость по направлениям, байт в секунду (сумма посерверных скоростей)
  rx_rate: number
  tx_rate: number
}

export type HistoryServer = {
  server_id: number
  name: string
  // по тем же точкам, что points; null - снимка сервера в этой точке нет
  clients_online: (number | null)[]
}

export type History = {
  interval_seconds: number
  points: HistoryPoint[]
  servers: HistoryServer[]
}

export type NodeHistory = {
  interval_seconds: number
  servers: {
    server_id: number
    name: string
    points: { ts: string; cpu_pct: number | null; mem_pct: number | null; load1: number }[]
  }[]
}

export type OvpnClient = {
  group_name?: string
  device_name?: string
  client_id: string
  name: string
  creation_date: string
  has_config: boolean
  expires_at?: string | null
  note?: string
  rx_bytes?: number
  tx_bytes?: number
  connected?: boolean
  since?: string
  paused?: boolean
}

export type OvpnState = {
  container: string
  clients: OvpnClient[]
  port?: number
  transport?: 'udp' | 'tcp'
  version?: string
  capabilities?: ClientCapabilities
}

export type OvpnCreated = {
  client: OvpnClient
  config_amnezia: string
}

export type OvpnConfig = {
  config_amnezia: string
  name: string
}

export type OvpnClientProfile = {
  dns1: string
  dns2: string
  cipher: string
  full_tunnel: boolean
  routes: string[]
  extra: string
  local_port: number
}

export type OvpnCloakSettings = {
  subnet: string
  ovpn_port: number
  port: number
  ciphers: string[]
  auth: string
  proxybook_port: number | null
  ss_port: number | null
  redir: string
  profile: OvpnClientProfile
  dns_default: string[]
}

export type OvpnServerSettings = { subnet?: string; ovpn_port?: number; port?: number }

export type OvpnCheck = { id: string; ok: boolean | null; detail: string; optional?: boolean }

export type OvpnDiagnostics = { ok: boolean; checks: OvpnCheck[] }

// Separate client files for a router: <name>.ovpn + ck-client.json + README in one zip.
export async function downloadOvpnRouterFiles(serverId: number, clientId: string): Promise<void> {
  await downloadPost(`/api/servers/${serverId}/openvpn/router-files`, { client_id: clientId }, 'openvpn-cloak.zip')
}

export type XrayClient = {
  group_name?: string
  device_name?: string
  client_id: string
  name: string
  creation_date: string
  expires_at?: string | null
  note?: string
  rx_bytes?: number
  tx_bytes?: number
  paused?: boolean
}

// Пауза/возобновление клиента (протокол-независимо).
export async function pauseClient(
  serverId: number,
  protocol: Exclude<ClientProtocol, 'awglegacy'> | 'awg-legacy',
  clientId: string,
  resume: boolean,
): Promise<void> {
  const idKey = protocol.startsWith('awg') || protocol === 'wireguard' ? 'public_key' : 'client_id'
  await api<void>(
    `/api/servers/${serverId}/${protocol}/${resume ? 'resume' : 'pause'}`,
    { method: 'POST', body: JSON.stringify({ [idKey]: clientId }) },
  )
}

// Установить/снять срок действия клиента (протокол-независимо).
export async function setClientLimit(
  serverId: number,
  protocol: ClientProtocol,
  clientId: string,
  name: string,
  expiresAt: string | null,
): Promise<void> {
  await api<void>(`/api/servers/${serverId}/limit`, {
    method: 'POST',
    body: JSON.stringify({
      protocol,
      client_id: clientId,
      name,
      expires_at: expiresAt,
    }),
  })
}

export type XrayState = {
  container: string
  clients: XrayClient[]
}

// Вариант подключения: vision (TCP) всегда, xhttp - если он есть на сервере.
export type XrayVariant = {
  key: string
  label: string
  amnezia: string // vpn:// для AmneziaVPN
  uri: string // vless:// для Happ, v2rayN, INCY и др.
}

export type XrayCreated = {
  client: XrayClient
  config_amnezia: string
  configs?: XrayVariant[]
}

export type XrayConfig = {
  config_amnezia: string
  name: string
  configs?: XrayVariant[]
}

export type XrayVersion = {
  deployed: boolean
  current_version: string | null
  latest_version: string | null
  latest_updated: string
  update_available: boolean
}

export type AlertConfig = {
  telegram_token_set: boolean
  telegram_chat: string
  // group topic (message_thread_id); empty - the main chat
  telegram_topic: string
  telegram_api: string
  webhook_set: boolean
  // язык алертов; пусто - не выбирали (панель шлет по-русски)
  lang: '' | 'ru' | 'en'
  enabled: boolean
}

export function getAlerts(): Promise<AlertConfig> {
  return api<AlertConfig>('/api/alerts')
}

// сохранение каналов - с паролем (степ-ап)
export function putAlerts(cfg: {
  telegram_token?: string
  telegram_chat: string
  telegram_topic: string
  telegram_api: string
  webhook?: string
  lang: 'ru' | 'en'
  password: string
}): Promise<AlertConfig> {
  return api<AlertConfig>('/api/alerts', {
    method: 'PUT',
    body: JSON.stringify(cfg),
  })
}

export function testAlerts(): Promise<{ sent: boolean; errors: string[] }> {
  return api<{ sent: boolean; errors: string[] }>('/api/alerts/test', {
    method: 'POST',
  })
}

export type ClientHistoryPoint = {
  ts: string
  rx_total: number
  tx_total: number
  throughput: number
}

export type ClientHistory = {
  interval_seconds: number
  current_rx: number
  current_tx: number
  points: ClientHistoryPoint[]
}

export function clientHistory(
  serverId: number,
  protocol: string,
  clientId: string,
  hours = 24,
): Promise<ClientHistory> {
  const q = new URLSearchParams({
    server_id: String(serverId),
    protocol,
    client_id: clientId,
    hours: String(hours),
  })
  return api<ClientHistory>(`/api/stats/client?${q.toString()}`)
}

export type TwoFAStatus = { enabled: boolean }
export type TwoFASetup = { secret: string; otpauth_uri: string }

export function get2FA(): Promise<TwoFAStatus> {
  return api<TwoFAStatus>('/api/auth/2fa')
}

// включение и выключение 2FA требуют пароль: иначе укравший токен включил бы
// 2FA со своим секретом и запер настоящего админа
export function setup2FA(password: string): Promise<TwoFASetup> {
  return api<TwoFASetup>('/api/auth/2fa/setup', {
    method: 'POST',
    body: JSON.stringify({ password }),
  })
}

// включение 2FA отзывает прежние сессии: сохраняем выданный новый токен
export async function enable2FA(otp: string, password: string): Promise<TwoFAStatus> {
  return change2FA('/api/auth/2fa/enable', otp, password)
}

export async function disable2FA(otp: string, password: string): Promise<TwoFAStatus> {
  return change2FA('/api/auth/2fa/disable', otp, password)
}

async function change2FA(path: string, otp: string, password: string): Promise<TwoFAStatus> {
  const r = await changeSession(
    () => jsonRequest<TwoFAStatus & { access_token?: string }>(path, {
      method: 'POST',
      body: JSON.stringify({ otp, password }),
    }, false),
    ({ access_token }) => { if (access_token) setToken(access_token) },
  )
  return { enabled: r.enabled }
}

export type Protocol = {
  key: ClientProtocol
  label: string
}

// какие протоколы есть на сервере (по именам контейнеров amnezia-*)
// Метка реальной версии AmneziaWG по данным проверки ноды. Имя контейнера
// версию не отражает: Amnezia называет контейнер amnezia-awg2 и для старого 1.0.
const AWG_KIND_LABEL: Record<string, string> = {
  awg1: 'AmneziaWG 1.0',
  awg2: 'AmneziaWG 2.0',
  awg3: 'AmneziaWG 3.0',
  awg31: 'AmneziaWG 3.1',
}

export function protocolsFromContainers(
  containers: string[],
  kinds: Record<string, string> = {},
): Protocol[] {
  const found: Protocol[] = []
  const has = (re: RegExp) => containers.some((c) => re.test(c))
  // AmneziaWG 3.0 — отдельный контейнер amnezia-awg3. Его нужно исключать из
  // проверки на 2.0: иначе сервер, где стоит ТОЛЬКО 3.0, показывался бы как 2.0
  // (шаблон /^amnezia-awg/ совпадает и с awg3).
  const hasAwg3 = has(/^amnezia-awg3/)
  const hasAwgOther = containers.some(
    (c) => /^amnezia-awg/.test(c) && !/^amnezia-awg3/.test(c),
  )
  // Порядок вкладок — от НОВОГО к старому: 3.0, затем 2.0, затем legacy. Первая
  // вкладка открывается по умолчанию, а нужен обычно самый свежий протокол: если
  // на ноде уже есть 3.0, открывать её на 2.0 бессмысленно.
  if (hasAwg3) {
    // подпись по реальной версии из конфига: панель ставит 3.1, но на ноде
    // может стоять и раньше развёрнутая 3.0
    const c3 = containers.find((x) => /^amnezia-awg3/.test(x) && kinds[x])
    found.push({
      key: 'awg3',
      label: (c3 && AWG_KIND_LABEL[kinds[c3]]) || 'AmneziaWG 3.1',
    })
  }
  if (hasAwgOther) {
    // версию берём из конфига контейнера; пока проверка старая (без protocols)
    // — остаётся прежняя нейтральная подпись
    const c = containers.find(
      (x) => /^amnezia-awg2/.test(x) && kinds[x],
    ) ?? containers.find((x) => /^amnezia-awg/.test(x) && !/^amnezia-awg3/.test(x) && kinds[x])
    found.push({ key: 'awg', label: (c && AWG_KIND_LABEL[kinds[c]]) || 'AmneziaWG' })
  }
  // старый AmneziaWG (wg0) рядом с новым: у Amnezia legacy=amnezia-awg, new=
  // amnezia-awg2 — если есть ОБА контейнера, второй протокол это legacy
  if (containers.includes('amnezia-awg') && has(/^amnezia-awg2/)) {
    found.push({ key: 'awglegacy', label: 'AmneziaWG Legacy' })
  }
  if (has(/^amnezia-openvpn/))
    found.push({ key: 'openvpn', label: 'OpenVPN + Cloak' })
  if (Object.values(kinds).includes('wireguard')) found.push({ key: 'wireguard', label: 'WireGuard' })
  if (Object.values(kinds).includes('openvpn-native')) found.push({ key: 'openvpn-native', label: 'OpenVPN' })
  if (has(/^amnezia-xray/)) found.push({ key: 'xray', label: 'XRay/REALITY' })
  return found
}

// --- Ключи интеграционного API (/api/v1) ------------------------------------

export type ApiKey = {
  id: number
  name: string
  prefix: string
  scope?: 'clients' | 'stats'
  created_at: string
  last_used_at: string | null
  revoked: boolean
  expires_at: string | null
  server_ids: number[]
  all_servers: boolean
}

// Полный ключ приходит ТОЛЬКО в ответе на создание — показать и не терять.
export type ApiKeyCreated = ApiKey & { key: string }

export async function listApiKeys(): Promise<ApiKey[]> {
  return api<ApiKey[]>('/api/apikeys')
}

// выпуск и изменение ключа - с паролем (степ-ап)
export async function createApiKey(
  name: string, password: string, scope: NonNullable<ApiKey['scope']> = 'clients',
): Promise<ApiKeyCreated> {
  return api<ApiKeyCreated>('/api/apikeys', {
    method: 'POST',
    body: JSON.stringify({ name, password, scope }),
  })
}

// срок (null = бессрочно) и серверы задаются целиком; все серверы - только
// явным all_servers, пустой список без него бэкенд не примет
export async function updateApiKey(
  id: number,
  expires_at: string | null,
  server_ids: number[],
  all_servers: boolean,
  password: string,
): Promise<ApiKey> {
  return api<ApiKey>(`/api/apikeys/${id}`, {
    method: 'PUT',
    body: JSON.stringify({
      expires_at,
      server_ids: all_servers ? [] : server_ids,
      all_servers,
      password,
    }),
  })
}

export async function revokeApiKey(id: number): Promise<void> {
  return api<void>(`/api/apikeys/${id}`, { method: 'DELETE' })
}

// --- Глобальный поиск клиентов по всему парку -------------------------------

export type ClientHit = {
  server_id: number
  server_name: string
  protocol: string
  // подпись с версией («AmneziaWG 2.0/3.0», «AmneziaWG Legacy», …) — считается
  // на бэкенде: ключ протокола версию не несёт, её знает проверка ноды
  protocol_label?: string
  client_id: string
  name: string
  note: string
  has_config: boolean
  // на паузе: снят с ноды, возобновляется из панели
  paused?: boolean
  paused_at?: string | null
}

export type RevokeBulkResultItem = {
  server_id: number
  server_name: string
  protocol: string
  client_id: string
  ok: boolean
  error: string
}

export type RevokeBulkResult = {
  revoked: number
  failed: number
  items: RevokeBulkResultItem[]
}

export type BulkIssueRequest = {
  request_id: string
  prefix: string
  count: number
}

export type BulkIssueItem = { client_id: string; name: string }
export type BulkPendingIssue = BulkIssueRequest & { client_ids: string[] }
export type BulkIssueResult = { items: BulkIssueItem[]; cancelled: number }

function clientBatchPath(serverId: number, protocol: ClientProtocol, action: string) {
  return `/api/servers/${serverId}/bulk-clients/${protocol}/${action}`
}

export function issueClientBatch(serverId: number, protocol: ClientProtocol, request: BulkIssueRequest) {
  return api<BulkIssueResult>(clientBatchPath(serverId, protocol, 'issue'), {
    method: 'POST',
    body: JSON.stringify({ ...request, confirmed: true }),
  })
}

export function pendingClientBatch(serverId: number, protocol: ClientProtocol, signal?: AbortSignal) {
  return api<BulkPendingIssue | null>(clientBatchPath(serverId, protocol, 'issue/pending'), { signal })
}

// В архиве приватные ключи клиентов: пароль заголовком, как у выгрузки сервера.
export async function downloadClientBatch(
  serverId: number,
  protocol: ClientProtocol,
  clientIds: string[],
  password: string,
) {
  const headers = await downloadPost(
    clientBatchPath(serverId, protocol, 'export'),
    { client_ids: clientIds },
    'vpn-clients.zip',
    passwordHeaders(password),
  )
  return {
    exported: Number(headers.get('X-Bulk-Exported') ?? clientIds.length),
    missing: Number(headers.get('X-Bulk-Missing') ?? 0),
  }
}

export function revokeClientBatch(serverId: number, protocol: ClientProtocol, clientIds: string[]) {
  return api<RevokeBulkResult>(clientBatchPath(serverId, protocol, 'revoke'), {
    method: 'POST',
    body: JSON.stringify({ client_ids: clientIds, confirmed: true }),
  })
}

// paused - все клиенты на паузе по парку (q тогда необязателен и сужает список)
export function searchClients(q: string, paused = false): Promise<ClientHit[]> {
  const qs = `q=${encodeURIComponent(q)}${paused ? '&paused=true' : ''}`
  return api<ClientHit[]>(`/api/clients/search?${qs}`)
}

const REVOKE_CHUNK = 500 // столько клиентов бэкенд берет одним запросом

export async function revokeClientsBulk(
  items: { server_id: number; protocol: string; client_id: string }[],
  query: string,
): Promise<RevokeBulkResult> {
  const total: RevokeBulkResult = { revoked: 0, failed: 0, items: [] }
  for (let from = 0; from < items.length; from += REVOKE_CHUNK) {
    const part = await api<RevokeBulkResult>('/api/clients/revoke-bulk', {
      method: 'POST',
      body: JSON.stringify({ items: items.slice(from, from + REVOKE_CHUNK), query: query.slice(0, 128) }),
    })
    total.revoked += part.revoked
    total.failed += part.failed
    total.items.push(...part.items)
  }
  return total
}

export type ProtocolRemoved = {
  container: string
  snapshot: string
  moved: string[]
  image: string
  closed_ports: string[]
}

// удаляет протокол с ноды вместе со всеми клиентами (нужен пароль)
export function removeProtocol(
  serverId: number,
  protocol: Protocol['key'],
  password: string,
): Promise<ProtocolRemoved> {
  return api<ProtocolRemoved>(`/api/servers/${serverId}/protocols/${protocol}/remove`, {
    method: 'POST',
    body: JSON.stringify({ password }),
  })
}

// новое имя клиента: в clientsTable на ноде и в панели
export function renameClient(
  serverId: number,
  protocol: Protocol['key'],
  clientId: string,
  name: string,
): Promise<void> {
  return api<void>(`/api/servers/${serverId}/protocols/${protocol}/rename`, {
    method: 'POST',
    body: JSON.stringify({ client_id: clientId, name }),
  })
}

// человекочитаемое имя протокола для списков поиска
export const PROTOCOL_LABEL: Record<string, string> = {
  awg: 'AmneziaWG',
  awg2: 'AmneziaWG 2.0',
  awg3: 'AmneziaWG 3.1',
  awglegacy: 'AmneziaWG Legacy',
  openvpn: 'OpenVPN + Cloak',
  wireguard: 'WireGuard',
  'openvpn-native': 'OpenVPN',
  xray: 'XRay/REALITY',
}

// --- одноразовые ссылки на конфиг через сервисы секретов ---
// insecure: сервис без HTTPS (добавлен с явным разрешением http)
export type ShareService = { id: string; name: string; url: string; engine: string; insecure?: boolean }

export function getShareServices(): Promise<ShareService[]> {
  return api<ShareService[]>('/api/share/services')
}

export function addShareService(
  name: string, url: string, password: string, allowHttp = false,
): Promise<ShareService[]> {
  return api<ShareService[]>('/api/share/services', {
    method: 'POST',
    body: JSON.stringify({ name, url, password, allow_http: allowHttp }),
  })
}

export function deleteShareService(id: string): Promise<ShareService[]> {
  return api<ShareService[]>(`/api/share/services/${id}`, { method: 'DELETE' })
}

export function createShareLink(
  serviceId: string,
  text: string,
  target: string,
): Promise<{ url: string; ttl_days: number }> {
  return api('/api/share', {
    method: 'POST',
    body: JSON.stringify({ service_id: serviceId, text, target }),
  })
}

// --- каскады: вход и выход ---------------------------------------------------

export type CascadeTransport = 'awg' | 'vless' | 'gre'
export type CascadeImageTransport = Exclude<CascadeTransport, 'gre'>
export type CascadeEncryption = 'awg' | 'reality' | 'none' | 'unknown'

export type ProbeSide = { ok: boolean; bytes: number; secs: number; mbps: number; error: string }

export type CascadeProbe = {
  entry_ip: string
  exit_ip: string
  exit_country: string
  exit_org: string
  tcp: ProbeSide
  gre: ProbeSide
  recommend: CascadeTransport | ''
  entry_nat: boolean
  exit_nat: boolean
}

export type CascadeProbePurpose = 'connectivity' | 'speed'

export type CascadeTransportProbe = {
  address_family?: 'ipv4' | 'ipv6'
  transport: CascadeTransport
  measurement: CascadeTransport
  purpose?: CascadeProbePurpose
  run_id: string
  requested_bytes: number
  status: 'ok' | 'failed' | 'unavailable'
  reason?: 'local_image_missing' | null
  ok: boolean | null
  bytes: number
  secs: number | null
  sent_bytes?: number | null
  receiver_secs?: number | null
  receiver_reported?: boolean | null
  diagnostics?: Partial<Record<'entry' | 'exit', { stage: string; outcome: string }>> | null
  mbps: number | null
  speed_estimated?: boolean
  error: string
  checked_at: string
  entry_ip: string
  exit_ip: string
  exit_country: string
  exit_org: string
  entry_nat: boolean
  exit_nat: boolean
  entry_port?: number | null
  exit_port?: number | null
  prerequisite_tcp?: { ok: boolean; error: string }
  transfer_ok?: boolean | null
  cleanup_failed?: ('entry' | 'exit')[]
  failed_side?: 'entry' | 'exit' | null
  probe_receipt?: string | null
  probe_receipt_expires_at?: string | null
}

export type CascadeSideProgress = {
  status: 'pending' | 'running' | 'done' | 'error'
  stage: string
  started_at: string | null
  updated_at: string | null
}

export type CascadeProbeProgress = {
  run_id: string
  entry_server_id: number
  exit_server_id: number
  transport: CascadeTransport
  purpose?: CascadeProbePurpose
  status: 'running' | 'done' | 'error' | 'cancelled'
  started_at: string
  updated_at: string
  sides: { entry: CascadeSideProgress; exit: CascadeSideProgress }
}

export type CascadeRoute = { destination: string; via: 'entry' | 'exit' | 'block' }
// HTTP checks run from a server, so a blocked route has nothing to check from
export type RouteCheckVia = 'entry' | 'exit'
export type CascadeHealth = { ok: boolean; reason?: string; since?: string; checked_at?: string }

export type Cascade = {
  address_family?: 'ipv4' | 'ipv6'
  routes?: CascadeRoute[]
  id: number
  entry_server_id: number
  exit_server_id: number
  transport: CascadeTransport
  entry_port?: number | null
  exit_port?: number | null
  encryption?: CascadeEncryption
  encrypted?: boolean | null
  status: 'installing' | 'ready' | 'error'
  error: string
  phase: '' | 'exit' | 'entry'
  progress?: { entry: CascadeSideProgress; exit: CascadeSideProgress }
  log: string
  entry_ip: string
  entry_country?: string
  entry_country_override?: string
  desired_entry_country?: string
  exit_ip: string
  probe: Partial<Omit<CascadeProbe, 'gre'>> & {
    checked_at?: string
    gre?: ProbeSide | CascadeTransportProbe
    awg?: CascadeTransportProbe
    vless?: CascadeTransportProbe
  }
  result: {
    error_code?: string
    egress?: string
    ru?: string
    direct?: string
    checked_at?: string
    // фоновая проверка панели раз в пару минут
    health?: CascadeHealth
    manual_check?: CascadeHealth
  }
  created_at: string
}

export type CascadeCheck = {
  ok: boolean
  gateway: boolean
  tproxy: boolean
  rule: boolean
  tunnel: string
  encryption?: CascadeEncryption
  encrypted?: boolean | null
  handshake_age?: number | null
  egress_confirmed?: boolean | null
  reason?: string
  egress: string
  ru: string
  client: string
  direct: string
  leak: boolean
  checked_at: string
}

/** Сервер уже в каскаде: собранном панелью или настроенном руками (GRE, другой выход). */
export function inCascade(s: Server, cascades: Cascade[]): boolean {
  if (cascades.some((c) => c.entry_server_id === s.id || c.exit_server_id === s.id)) return true
  const gre = (parseCheckInfo(s)?.tunnels ?? []).some((x) => x.kind === 'gre')
  // каскад, собранный руками: клиенты выходят в другой стране. Просто другой
  // адрес выхода (NAT, несколько адресов у сервера) каскадом не считаем
  const abroad =
    s.egress_ip !== '' &&
    s.egress_country !== '' &&
    s.country !== '' &&
    s.egress_country !== s.country
  return gre || abroad
}

export function listCascades(): Promise<Cascade[]> {
  return api<Cascade[]>('/api/cascades')
}

/** Выходы каскадов, которые в списках прячутся внутри своего входа. Выход со
 * своими протоколами - еще и обычный сервер со своими клиентами (они выходят в
 * интернет с него напрямую), такой показываем. */
export function hiddenExits(servers: Server[], cascades: Cascade[]): Set<number> {
  const own = new Set(
    servers
      .filter((s) => protocolsFromContainers(parseCheckInfo(s)?.amnezia_containers ?? [], parseCheckInfo(s)?.protocols ?? {}).length > 0)
      .map((s) => s.id),
  )
  const uses = new Map<number, number>()
  for (const c of cascades) uses.set(c.exit_server_id, (uses.get(c.exit_server_id) ?? 0) + 1)
  return new Set(cascades.map((c) => c.exit_server_id).filter((id) => !own.has(id) && uses.get(id) === 1))
}

// серверы без спрятанных выходов каскадов (см. hiddenExits)
export async function listVpnServers(): Promise<Server[]> {
  const [servers, cascades] = await Promise.all([
    api<Server[]>('/api/servers'),
    listCascades().catch(() => [] as Cascade[]),
  ])
  const exits = hiddenExits(servers, cascades)
  return servers.filter((s) => !exits.has(s.id))
}

export function getCascade(id: number): Promise<Cascade> {
  return api<Cascade>(`/api/cascades/${id}`)
}

export function probeCascade(entryId: number, exitId: number): Promise<CascadeProbe> {
  return api<CascadeProbe>('/api/cascades/probe', {
    method: 'POST',
    body: JSON.stringify({ entry_id: entryId, exit_id: exitId }),
  })
}

export function probeCascadeTransport(
  entryId: number, exitId: number, transport: CascadeTransport,
  ports?: { entry_port: number | null; exit_port: number | null },
  signal?: AbortSignal,
  prepareMissingImage = false,
  runId?: string,
  addresses: CascadeAddressOptions = {},
  purpose: CascadeProbePurpose = 'connectivity',
): Promise<CascadeTransportProbe> {
  return api('/api/cascades/probe-transport', {
    method: 'POST', signal,
    body: JSON.stringify({
      entry_id: entryId, exit_id: exitId, transport, ...addresses,
      ...(transport === 'awg' ? { ...ports, purpose } : {}),
      ...(runId ? { run_id: runId } : {}),
      ...(prepareMissingImage && transport !== 'gre' ? { prepare_missing_image: true } : {}),
    }),
  })
}

export function getCascadeProbeProgress(runId: string, signal?: AbortSignal): Promise<CascadeProbeProgress> {
  const timeout = AbortSignal.timeout(5000)
  return api(`/api/cascades/probe-transport/${encodeURIComponent(runId)}/progress`, { signal: signal ? AbortSignal.any([signal, timeout]) : timeout })
}

export type CascadeAddressOptions = {
  address_family?: 'ipv4' | 'ipv6'
  entry_endpoint?: string
  exit_endpoint?: string
  entry_ipv4_source?: string
}

type CascadeFamilyAvailability = Record<'ipv4' | 'ipv6', 'available' | 'absent' | 'unknown'>

export type CascadeAddressCheck = {
  status: 'available' | 'incompatible' | 'selected_unavailable' | 'unknown'
  reason: 'common_family' | 'no_common_family' | 'selected_family_absent' | 'inventory_unavailable'
    | 'ssh_unavailable' | 'ambiguous' | 'manual_endpoint' | 'nat_possible'
  suggested_family: 'ipv4' | 'ipv6' | null
  entry: CascadeFamilyAvailability
  exit: CascadeFamilyAvailability
  ssh_failed_sides?: ('entry' | 'exit')[]
}

export function checkCascadeAddressFamily(entryId: number, exitId: number, addresses: CascadeAddressOptions, signal: AbortSignal): Promise<CascadeAddressCheck> {
  return api('/api/cascades/check-address-family', {
    method: 'POST',
    signal: AbortSignal.any([signal, AbortSignal.timeout(15000)]),
    body: JSON.stringify({ entry_id: entryId, exit_id: exitId, ...addresses }),
  })
}

export type CascadeCreateRequest = CascadeAddressOptions & {
  entry_id: number
  exit_id: number
  transport: CascadeTransport
  entry_port?: number | null
  exit_port?: number | null
  entry_country?: string
  routes?: CascadeRoute[]
  request_id: string
  probe_receipt?: string
}

export type CascadeEntryRecovery = {
  token: string
  transport: CascadeTransport
}

export function previewCascadeEntryRecovery(entryId: number, cascadeId?: number): Promise<CascadeEntryRecovery> {
  const query = cascadeId === undefined ? '' : `?cascade_id=${cascadeId}`
  return api<CascadeEntryRecovery>(`/api/cascades/entry-recovery/${entryId}${query}`)
}

export function recoverCascadeEntry(entryId: number, token: string, cascadeId?: number): Promise<CascadeEntryRecovery> {
  return api<CascadeEntryRecovery>(`/api/cascades/entry-recovery/${entryId}`, {
    method: 'POST',
    body: JSON.stringify({ cascade_id: cascadeId, token }),
  })
}

export function createCascade(request: CascadeCreateRequest): Promise<Cascade> {
  return api<Cascade>('/api/cascades', {
    method: 'POST',
    body: JSON.stringify(request),
  })
}

export type CascadeRouteDestinationResult = { valid: true; destination: string } | { valid: false; error: 'invalid_destination' | 'reserved_destination' }
export function previewCascadeRoutes(destinations: string[]): Promise<{ results: CascadeRouteDestinationResult[] }> {
  return api('/api/cascades/routes/preview', {
    method: 'POST',
    body: JSON.stringify({ destinations }),
  })
}

export type CascadeRouteHttpResult = {
  destination?: string | null
  status: 'response' | 'timeout' | 'error' | 'not_applicable' | 'blocked' | 'invalid' | 'not_checked' | 'node_unreachable' | 'unavailable'
  http_status?: number | null
  scheme?: 'https' | 'http' | null
  reason?: string | null
  timings_ms?: { dns?: number | null; tcp?: number | null; tls?: number | null; total: number }
}
export type SiteCheckScheme = 'https' | 'http'
export type SiteHttpCheck = {
  source: { via?: RouteCheckVia | null; server_id: number }
  results: CascadeRouteHttpResult[]
  timeout_seconds: number
  budget_seconds: number
}
export type CascadeRouteHttpCheck = SiteHttpCheck & { source: { via: RouteCheckVia; server_id: number }; draft_applied: false }
export function checkCascadeRoutesHttp(id: number, via: RouteCheckVia, destinations: string[], scheme: SiteCheckScheme = 'https', signal?: AbortSignal): Promise<CascadeRouteHttpCheck> {
  return api(`/api/cascades/${id}/routes/http-check`, {
    method: 'POST',
    body: JSON.stringify({ via, destinations, scheme }),
    signal,
  })
}

export function checkServerSites(id: number, destinations: string[], scheme?: SiteCheckScheme, signal?: AbortSignal): Promise<SiteHttpCheck> {
  return api(`/api/servers/${id}/site-check`, {
    method: 'POST',
    body: JSON.stringify({ destinations, scheme }),
    signal,
  })
}

export type CascadeRoutingState = { state: 'synced' | 'pending' | 'unknown'; applied_country: string | null; desired_country: string }
export function getCascadeRoutingState(id: number): Promise<CascadeRoutingState> {
  return api(`/api/cascades/${id}/routes/state`)
}

export function updateCascadeRoutes(id: number, routes: CascadeRoute[], entryCountry?: string): Promise<Cascade> {
  return api<Cascade>(`/api/cascades/${id}/routes`, {
    method: 'PUT',
    body: JSON.stringify({ routes, ...(entryCountry !== undefined ? { entry_country: entryCountry } : {}) }),
  })
}

export function reinstallCascade(id: number, entryCountry?: string): Promise<Cascade> {
  return api<Cascade>(`/api/cascades/${id}/install`, {
    method: 'POST',
    ...(entryCountry ? { body: JSON.stringify({ entry_country: entryCountry }) } : {}),
  })
}

export type EgressCheck = {
  error: string
  container: string
  egress: string
  egress_country: string
  egress_org: string
  local: string
  sites: { name: string; ok: boolean; code: number; ms: number }[]
  checked_at: string
}

/** Откуда выходят клиенты и открываются ли сайты - путем трафика клиентов. */
export function checkEgress(serverId: number): Promise<EgressCheck> {
  return api<EgressCheck>(`/api/servers/${serverId}/egress-check`, { method: 'POST' })
}

export function checkCascade(id: number): Promise<CascadeCheck> {
  return api<CascadeCheck>(`/api/cascades/${id}/check`, { method: 'POST' })
}

export async function deleteCascade(id: number, force = false): Promise<void> {
  const path = `/api/cascades/${id}`
  try {
    await api<void>(`${path}${force ? '?force=true' : ''}`, { method: 'DELETE' })
  } catch (error) {
    const replyLost = error instanceof TypeError ||
      error instanceof ApiError && !error.hasJsonBody && [502, 503, 504].includes(error.status)
    if (!replyLost) throw error
    // The server can finish after a broken connection. Confirm absence with a
    // read; never repeat the destructive request or suppress a server error.
    try {
      await api<Cascade>(path, { cache: 'no-store', signal: AbortSignal.timeout(8000) })
    } catch (checkError) {
      if (checkError instanceof ApiError && checkError.status === 404 && checkError.raw === 'Каскад не найден') return
    }
    throw error
  }
}
