import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  api,
  ApiError,
  checkCascadeAddressFamily,
  createCascade,
  getCascade,
  getCascadeProbeProgress,
  listCascades,
  parseCheckInfo,
  previewCascadeEntryRecovery,
  protocolsFromContainers,
  probeCascadeTransport,
  recoverCascadeEntry,
  reinstallCascade,
  type Cascade,
  type CascadeAddressCheck,
  type CascadeAddressOptions,
  type CascadeCreateRequest,
  type CascadeEntryRecovery,
  type CascadeImageTransport,
  type CascadeProbeProgress,
  type CascadeProbePurpose,
  type CascadeSideProgress,
  type CascadeTransport,
  type HostKey,
  type Server,
} from './api'
import { copyText } from './clipboard'
import { downloadResponse } from './download'
import { parseIpv4 } from './cascadeRouteDraft'
import { countryFlag, formatBytes } from './format'
import {
  cascadeEntryCountry, cascadeEntryOwnershipError, cascadeLocalExpected, cascadeLocalRoute, cascadeMeasurement, cascadePort, cascadeRequestId,
  cascadeTransportLabel, DEFAULT_CASCADE_TRANSPORT, formatProbeMetric,
  idleProbeRows, matchingProbeProgress, newerProbeProgress, progressElapsed, probeRowTone, PROBE_TRANSPORTS, runTransportProbes,
  type TransportProbeRow, type TransportProbeRows,
} from './cascadeUi'
import {
  PROBE_ERROR_LABELS, PROBE_OUTCOME_LABELS, PROBE_REQUEST_ERROR_LABELS, PROBE_STAGE_LABELS,
  probeRequestFailure, transportProbeReport, type ProbeRequestFailure, type TransportProbeReport,
} from './cascadeWizardDiagnostics'
import { CascadeSecurity } from './CascadeSecurity'
import { cascadeEntryHasExistingRoute, cascadeServerEligible } from './serverList'
import { useI18n } from './i18n'
import { useModalDismiss } from './useModalDismiss'
import { HostKeyPrompt } from './HostKeyPrompt'
import { SshAccessEditor } from './SshAccessEditor'
import { accessPolicyPayload, DEFAULT_ACCESS, type AccessPolicy } from './sshAccess'

type Step = 'entry' | 'exit' | 'link' | 'install' | 'done'

type EntryRecovery =
  | { state: 'checking' | 'removing' | 'removed' }
  | { state: 'confirm'; preview: CascadeEntryRecovery }

type Props = {
  servers: Server[]
  cascades: Cascade[]
  defaultUser: string
  // открыть сразу на установке уже созданного каскада (ход или ошибка)
  resume?: Cascade
  replacement?: Cascade
  onClose: () => void
  onRemove: (cascade: Cascade) => void
  onChanged: () => void
  onUnauthorized: () => void
}

const STEPS: { key: Step; label: string }[] = [
  { key: 'entry', label: '1. Вход' },
  { key: 'exit', label: '2. Выход' },
  { key: 'link', label: '3. Связь' },
  { key: 'install', label: '4. Установка' },
]

const EMPTY_SERVER_FORM = { name: '', host: '', port: 22, user: 'root', password: '' }

type AddressFamily = 'ipv4' | 'ipv6'
type AddressCheck = { key: string; result: CascadeAddressCheck | null }
type ActiveProbe = { controller: AbortController; transport: CascadeTransport; purpose: CascadeProbePurpose; previousRow: TransportProbeRow; timer?: number }
const IDLE_SPEED_PROBE: TransportProbeRow = { state: 'idle', result: null, error: '' }
const familyLabels = { ipv4: 'IPv4', ipv6: 'IPv6' } as const

function FamilyCheckStatus({ result, pending, retryDisabled, entryName, exitName, family, onRetry }: {
  result?: CascadeAddressCheck | null
  pending: boolean
  retryDisabled: boolean
  entryName: string
  exitName: string
  family: AddressFamily
  onRetry: () => void
}) {
  const { t } = useI18n()
  const status = pending ? 'pending' : result?.status ?? 'unknown'
  if (status === 'available') return <div data-family-status={status} hidden />
  const blocked = status === 'incompatible' || status === 'selected_unavailable'
  const families = status === 'incompatible' ? (['ipv4', 'ipv6'] as const) : [family]
  const missing = (side: 'entry' | 'exit') => families.filter(kind => result?.[side]?.[kind] === 'absent')
    .map(kind => familyLabels[kind]).join(', ')
  const entryMissing = missing('entry')
  const exitMissing = missing('exit')
  const sshFailures = result?.ssh_failed_sides ?? []
  function unknownMessage() {
    switch (result?.reason) {
      case 'nat_possible':
        return t('У одного из серверов обнаружен непубличный IPv4. Проверьте связь выбранным транспортом.')
      case 'manual_endpoint':
        return t('Связь по ручным адресам проверяется выбранным транспортом.')
      case 'ssh_unavailable':
        if (sshFailures.length === 1) {
          return sshFailures[0] === 'entry'
            ? t('Не удалось получить адреса входа «{server}». Проверьте SSH-доступ к этому серверу.', { server: entryName })
            : t('Не удалось получить адреса выхода «{server}». Проверьте SSH-доступ к этому серверу.', { server: exitName })
        }
        return t('Не удалось получить адреса по SSH. Проверьте SSH-доступ к серверам.')
      default:
        return t('Не удалось подтвердить семейства адресов. Повторите проверку адресов или проверьте выбранный транспорт.')
    }
  }
  return <div className="cas-probe-summary cas-family-check small" data-family-status={status}>
    <div role="status" className={blocked ? undefined : 'muted'}>
      {status === 'pending' && t('Проверяем адреса входа и выхода…')}
      {status === 'unknown' && unknownMessage()}
      {blocked && <>
        <strong className="err-text">{status === 'incompatible'
          ? t('У входа и выхода нет общего семейства IP-адресов.')
          : t('Выбранное семейство {family} недоступно для канала.', { family: familyLabels[family] })}</strong>
        {entryMissing && <div>{t('На входе «{server}» отсутствует {family}.', { server: entryName, family: entryMissing })}</div>}
        {exitMissing && <div>{t('На выходе «{server}» отсутствует {family}.', { server: exitName, family: exitMissing })}</div>}
        <div>{result?.suggested_family
          ? t('Для этой пары выберите {family}.', { family: familyLabels[result.suggested_family] })
          : t('Добавьте одинаковое семейство адресов на оба сервера или выберите другой вход или выход.')}</div>
      </>}
    </div>
    {!pending && <button className="ghost" disabled={retryDisabled} onClick={onRetry}>{t('Повторить проверку адресов')}</button>}
  </div>
}

function addressCheckRejected(err: unknown): boolean {
  return err instanceof ApiError && (err.code === 'cascade_no_common_address_family' || err.code === 'cascade_selected_address_family_unavailable')
}

function TransportProbeStatus({ row, purpose }: { row: TransportProbeRow; purpose?: CascadeProbePurpose }) {
  const { t, lang } = useI18n()
  const report = row.report
  const speed = purpose === 'speed'
  const partialSpeed = speed && report?.speed_estimated === true
  const tone = partialSpeed ? 'muted'
    : speed && row.state === 'done' && report?.throughput_mbps === undefined ? 'bad' : probeRowTone(row)
  const cleanupFailed = report?.cleanup_unconfirmed ?? []
  const cleanupText = cleanupFailed.length === 2 ? t('Очистка временных ресурсов не подтверждена на входе и выходе')
    : cleanupFailed.includes('entry') ? t('Очистка временных ресурсов не подтверждена на входе')
    : t('Очистка временных ресурсов не подтверждена на выходе')
  const requestFailure = report?.request_failure
  const failedSide = requestFailure?.side ?? report?.failed_side
  const reason = report?.probe_error
  const missingImage = report?.reason === 'local_image_missing'
  const passed = report?.status === 'ok' && (!speed || report.throughput_mbps !== undefined)
  const speedText = speed && report?.throughput_mbps !== undefined
    ? t('≈ {mbps} Мбит/с', { mbps: formatProbeMetric(report.throughput_mbps, lang, 'mbps') }) : undefined
  const text = row.state === 'idle' ? t(speed ? 'Скорость еще не измерена' : 'Еще не проверен') : row.state === 'queued' ? t('В очереди')
    : row.state === 'preparing' ? t('Подготовка образа и проверка…')
    : row.state === 'running' ? t(speed ? 'Измеряем скорость…' : 'Проверяется…')
    : speed ? speedText ?? t('Не удалось измерить скорость')
    : passed ? t(purpose === 'connectivity' ? 'Связь AWG подтверждена' : 'Данные прошли')
    : !report && row.state === 'unavailable' ? t(row.error || 'Проверка недоступна')
    : missingImage || report?.status === 'unavailable' ? t('Проверка недоступна')
    : t('Проверка транспорта не прошла')
  const reasonText = partialSpeed ? '' : requestFailure ? t(PROBE_REQUEST_ERROR_LABELS[requestFailure.code])
    : reason && reason !== 'cleanup_unconfirmed' ? t(PROBE_ERROR_LABELS[reason])
    : missingImage ? t('На сервере нет нужного локального образа') : ''
  const seconds = (value: number) => formatProbeMetric(value, lang, 'secs')
  return (
    <div className={`cas-transport-probe cas-probe-${tone}`} data-probe-state={row.state} aria-live="polite" aria-busy={tone === 'run'}>
      <div className="cas-transport-status">
        <span aria-hidden="true">{passed ? '✓' : tone === 'bad' ? '✕' : tone === 'run' ? '●' : '○'}</span>
        <span>{text}</span>
      </div>
      {partialSpeed && <div className="small">{t('Время замера истекло. Скорость рассчитана по полученным данным.')}</div>}
      {reasonText && <div className="small">{failedSide
        ? t('{role}: {reason}', { role: failedSide === 'entry' ? t('Вход') : t('Выходной сервер'), reason: reasonText })
        : reasonText}{requestFailure?.http_status !== undefined ? ` (HTTP ${requestFailure.http_status})` : ''}</div>}
      {report && <>
        {report.received_bytes !== undefined && <div className="muted small">
          {report.requested_bytes !== undefined
            ? t('На выходе получено {received} из {requested}', { received: formatBytes(report.received_bytes), requested: formatBytes(report.requested_bytes) })
            : t('На выходе получено {received}', { received: formatBytes(report.received_bytes) })}
        </div>}
        {report.receiver_reported === false && reason !== 'receiver_result_missing' && <div className="muted small">{t('Выход не подтвердил объем принятых данных.')}</div>}
        {report.sent_bytes !== undefined && (speed || !passed) && <div className="muted small">
          {t('Сокет на входе принял {size} на отправку', { size: formatBytes(report.sent_bytes) })}
        </div>}
        {!speed && report.transfer_round_trip_seconds !== undefined && <div className="muted small">
          {t('Замер на входе с ожиданием ответа: {seconds} с', { seconds: seconds(report.transfer_round_trip_seconds) })}
          {report.throughput_mbps !== undefined && ` · ${t('~{mbps} Мбит/с', { mbps: formatProbeMetric(report.throughput_mbps, lang, 'mbps') })}`}
        </div>}
        {report.receiver_seconds !== undefined && (speed || !passed) && <div className="muted small">
          {t('Чтение на выходе: {seconds} с', { seconds: seconds(report.receiver_seconds) })}
        </div>}
        {report.request_seconds !== undefined && !passed && <div className="muted small">
          {t('Запрос проверки занял {seconds} с', { seconds: seconds(report.request_seconds) })}
        </div>}
        {report.transfer_ok === true && !passed && <div className="small">{t('Передача данных подтверждена.')}</div>}
        {cleanupFailed.length > 0 && <div className="small err-text">{cleanupText}</div>}
        {report.preliminary_tcp !== undefined && !passed && <div className="muted small">
          {report.preliminary_tcp ? t('Предварительное TCP-соединение доступно; это не замер VLESS.') : t('Предварительное TCP-соединение недоступно.')}
        </div>}
      </>}
      {tone === 'run' && <div className="cas-probe-indeterminate" aria-hidden="true" />}
    </div>
  )
}

type ProbeSideObservation = NonNullable<TransportProbeReport['sides']>['entry']

function SideProgress({ side, observation, now, waiting, timedEstimate = false }: {
  side?: CascadeSideProgress; observation?: ProbeSideObservation; now: number; waiting: string; timedEstimate?: boolean
}) {
  const { t } = useI18n()
  const elapsed = progressElapsed(side, now)
  const stage = (() => {
    switch (side?.stage) {
      case 'queued': return t('В очереди')
      case 'connecting': return t('Подключение по SSH')
      case 'checking_image': return t('Проверка образа')
      case 'building_image': return t('Сборка образа')
      case 'pulling_image': return t('Загрузка образа')
      case 'preparing': return t('Подготовка проверки')
      case 'ready': return t('Готов к передаче')
      case 'transferring': return t('Передача тестовых данных')
      case 'cleanup': return t('Очистка временных ресурсов')
      case 'completed': return t('Завершено')
      case 'failed': return t('Этап не завершен')
      case 'cancelled': return t('Проверка отменена')
      case 'installing': return t('Установка служб')
      default: return side?.status === 'error' ? t('Этап не завершен') : waiting
    }
  })()
  const tone = side?.status === 'error' || !timedEstimate && observation && observation.outcome !== 'ok' && observation.outcome !== 'not_started'
    ? 'bad' : side?.status === 'done' ? 'ok' : side?.status === 'running' ? 'run' : 'muted'
  return <div className={`cas-side-progress cas-probe-${tone}`} aria-live="polite" aria-busy={side?.status === 'running'}>
    <div className="cas-transport-status"><span aria-hidden="true">{tone === 'ok' ? '✓' : tone === 'bad' ? '✕' : tone === 'run' ? '●' : '○'}</span>
      <span>{observation ? t(PROBE_STAGE_LABELS[observation.stage]) : stage}</span></div>
    {observation && <span className="small">{t(PROBE_OUTCOME_LABELS[observation.outcome])}</span>}
    {elapsed !== null && <span className="small muted">{t('Прошло: {seconds} с', { seconds: elapsed })}</span>}
    {tone === 'run' && <div className="cas-probe-indeterminate" aria-hidden="true" />}
  </div>
}

export function CascadeWizard({
  servers,
  cascades,
  defaultUser,
  resume,
  replacement,
  onClose,
  onRemove,
  onChanged,
  onUnauthorized,
}: Props) {
  const { t, lang } = useI18n()
  const [step, setStep] = useState<Step>(
    resume ? (resume.status === 'ready' ? 'done' : 'install') : replacement ? 'exit' : 'entry',
  )
  const [entryId, setEntryId] = useState<number | null>((resume ?? replacement)?.entry_server_id ?? null)
  const [entryCountry, setEntryCountry] = useState(replacement?.entry_country ?? '')
  const [exitId, setExitId] = useState<number | null>(resume?.exit_server_id ?? null)
  const [tab, setTab] = useState<'panel' | 'new'>('panel')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  // новый сервер: по паролю (панель сама ставит ключ) или скриптом
  const [nf, setNf] = useState(EMPTY_SERVER_FORM)
  const [nfAccess, setNfAccess] = useState<AccessPolicy>(DEFAULT_ACCESS)
  const [nfMode, setNfMode] = useState<'password' | 'script'>('password')
  const [script, setScript] = useState<{ server: Server; text: string } | null>(null)
  const [copied, setCopied] = useState(false)
  // пароль уходит только серверу, чей ключ подтвержден: мастер ждет ответа
  const [hostKey, setHostKey] = useState<{ fingerprint: string; key_type: string; answer: (ok: boolean) => void } | null>(null)
  const [probeRows, setProbeRows] = useState<TransportProbeRows>(idleProbeRows)
  const [speedProbe, setSpeedProbe] = useState<TransportProbeRow>(IDLE_SPEED_PROBE)
  const activeProbe = useRef<ActiveProbe | null>(null)
  const [probeRunning, setProbeRunning] = useState(false)
  const [awgProof, setAwgProof] = useState<{ key: string; receipt: string; expiresAt: number } | null>(null)
  const [probeProgress, setProbeProgress] = useState<CascadeProbeProgress | null>(null)
  const [clockNow, setClockNow] = useState(() => Date.now())
  const [entryRecovery, setEntryRecovery] = useState<EntryRecovery | null>(null)
  const [createNeedsRecovery, setCreateNeedsRecovery] = useState(false)
  const recoveryBusy = entryRecovery?.state === 'checking' || entryRecovery?.state === 'removing'
  const recoveryConfirm = entryRecovery?.state === 'confirm'
  const onboardingBusy = busy && (step === 'entry' || step === 'exit')
  function close() {
    if (!recoveryBusy && !onboardingBusy) {
      stopProbe()
      onClose()
    }
  }
  const dismiss = useModalDismiss(close)
  const initialTransport = replacement?.transport ?? DEFAULT_CASCADE_TRANSPORT
  const [transport, setTransport] = useState<CascadeTransport>(PROBE_TRANSPORTS.includes(initialTransport) ? initialTransport : DEFAULT_CASCADE_TRANSPORT)
  const [entryPort, setEntryPort] = useState('')
  const [exitPort, setExitPort] = useState('')
  const [addressFamily, setAddressFamily] = useState<AddressFamily>((resume ?? replacement)?.address_family === 'ipv6' ? 'ipv6' : 'ipv4')
  const [entryEndpoint, setEntryEndpoint] = useState(replacement?.address_family === 'ipv6' ? replacement.entry_ip : '')
  const [exitEndpoint, setExitEndpoint] = useState('')
  const [entryIpv4Source, setEntryIpv4Source] = useState('')
  const ipv4Source = entryIpv4Source.trim()
  const hasManualIpv4 = addressFamily === 'ipv4' && parseIpv4(ipv4Source) !== null
  const selectedEntryEndpoint = addressFamily === 'ipv6' ? entryEndpoint.trim() : ''
  const selectedExitEndpoint = addressFamily === 'ipv6' ? exitEndpoint.trim() : ''
  const selectedIpv4Source = addressFamily === 'ipv4' ? ipv4Source : ''
  const addressOptions = useMemo<CascadeAddressOptions>(() => addressFamily === 'ipv6'
    ? { address_family: addressFamily, entry_endpoint: selectedEntryEndpoint, exit_endpoint: selectedExitEndpoint }
    : { address_family: addressFamily, ...(selectedIpv4Source ? { entry_ipv4_source: selectedIpv4Source } : {}) },
  [addressFamily, selectedEntryEndpoint, selectedExitEndpoint, selectedIpv4Source])
  const addressKey = JSON.stringify([entryId, exitId, addressOptions])
  const [addressCheck, setAddressCheck] = useState<AddressCheck | null>(null)
  const [addressAttempt, setAddressAttempt] = useState(0)
  const addressResult = addressCheck?.key === addressKey ? addressCheck.result : undefined
  const addressesPending = addressResult === undefined
  const addressesBlocked = addressResult?.status === 'incompatible' || addressResult?.status === 'selected_unavailable'
  const ports = { entry_port: cascadePort(entryPort), exit_port: cascadePort(exitPort) }
  const awgKey = JSON.stringify([addressKey, ports])
  const awgReady = awgProof?.key === awgKey && awgProof.expiresAt > performance.now()
  const selectedProbe = probeRows[transport]
  const probeReport = selectedProbe.report
  const speedReport = speedProbe.report
  const probeFailed = probeReport !== undefined && probeReport.status !== 'ok'
  const prepareImage = transport !== 'gre' && probeReport?.reason === 'local_image_missing'
  const speedSupported = transport === 'awg' && selectedProbe.result?.purpose === 'connectivity' && probeReport?.status === 'ok'
  const probeDisabled = busy || recoveryConfirm || probeRunning || addressesPending || addressesBlocked
  const [cascade, setCascade] = useState<Cascade | null>(resume ?? null)
  const createRequests = useRef(new Map<string, string>())
  const [extra, setExtra] = useState<Server[]>([])
  const timer = useRef<number | undefined>(undefined)
  const [pollTick, setPollTick] = useState(0)

  const all = [...servers, ...extra.filter((x) => !servers.some((s) => s.id === x.id))]
  const byId = (id: number | null) => all.find((s) => s.id === id) ?? null
  const entry = byId(entryId)
  const exit = byId(exitId)
  const countryError = cascade?.status === 'error' && cascade.result.error_code === 'cascade_entry_country_unknown'
  const entryOwnershipError = cascade !== null && cascadeEntryOwnershipError(cascade)
  const recoveryTarget = step === 'install' && cascade && entryOwnershipError
    ? { entryId: cascade.entry_server_id, cascadeId: cascade.id }
    : step === 'link' && createNeedsRecovery && entryId !== null ? { entryId } : null
  const validCountry = /^[A-Z]{2}$/.test(entryCountry)
  const invalidCountry = entryCountry !== '' && !validCountry
  const retryNeedsCountry = countryError && !validCountry
  const localRoute = cascade ? cascadeLocalRoute(cascade.result) : 'unknown'
  const localExpected = cascadeLocalExpected(cascade?.routes)

  const handleError = useCallback(
    (err: unknown) => {
      if (err instanceof ApiError && err.status === 401) onUnauthorized()
      else setError(err instanceof Error ? t(err.message) : t('Ошибка'))
    },
    [onUnauthorized, t],
  )

  // опрос хода установки
  useEffect(() => {
    if (!cascade || cascade.status !== 'installing') return
    let cancelled = false
    timer.current = window.setTimeout(async () => {
      try {
        const c = await getCascade(cascade.id)
        if (cancelled) return
        setError(null)
        setCascade(c)
        if (c.status === 'ready') {
          setStep('done')
          onChanged()
        } else if (c.status === 'error') {
          onChanged()
        }
      } catch (err) {
        if (cancelled) return
        handleError(err)
        // панель перезапускают или моргнула сеть - спрашиваем дальше, а не замолкаем
        setPollTick((n) => n + 1)
      }
    }, 3000)
    return () => { cancelled = true; window.clearTimeout(timer.current) }
  }, [cascade, pollTick, handleError, onChanged])

  const candidates = (exclude: number | null, role: 'entry' | 'exit') =>
    all.filter((s) => s.id !== exclude && s.last_check_ok === true && cascadeServerEligible(s, cascades, role))

  function eligibleServer(server: Server, currentCascades: Cascade[]): boolean {
    const role = step === 'entry' ? 'entry' : 'exit'
    if (server.id !== (role === 'entry' ? exitId : entryId) && cascadeServerEligible(server, currentCascades, role)) return true
    setError(t('Сервер недоступен для выбранной роли в каскаде.'))
    return false
  }

  function checkedServer(s: Server): Server | null {
    if (s.last_check_ok === true) return s
    const reason = parseCheckInfo(s)?.error
    const target = `${s.ssh_user}@${s.host.includes(':') ? `[${s.host}]` : s.host}:${s.ssh_port}`
    const message = t('Не удалось подключиться по SSH к {target}.', { target })
    setError(reason ? `${message} ${t(reason)}` : message)
    return null
  }

  async function addServer(groupName: string): Promise<Server | null> {
    setBusy(true)
    setError(null)
    const target = { host: nf.host.trim(), ssh_port: nf.port, ssh_user: nfMode === 'password' ? nf.user.trim() : defaultUser }
    let server: Server | null = null
    try {
      const name = nf.name.trim()
      server = await api<Server>(`/api/servers?reuse_ssh_endpoint=true${name ? '' : '&name_from_hostname=true'}`, {
        method: 'POST',
        body: JSON.stringify({ ...target, ...accessPolicyPayload(nfAccess), name: name || target.host, note: '', group_name: groupName }),
      })
      const currentCascades = await listCascades()
      if (!eligibleServer(server, currentCascades)) return null
      const checked = await api<Server>(`/api/servers/${server.id}/check`, { method: 'POST' })
      if (checked.last_check_ok === true) return eligibleServer(checked, currentCascades) ? checked : null
      if (nfMode === 'script') {
        const { script: text } = await api<{ script: string }>(
          `/api/servers/${server.id}/setup-script`,
        )
        setScript({ server, text })
        setCopied(false)
        return null
      }
      setNf(current => ({ ...current, password: '' }))
      const key = await api<HostKey>(`/api/servers/${server.id}/host-key`, { method: 'POST' })
      const confirmed = await new Promise<boolean>(answer => setHostKey({ ...key, answer }))
      setHostKey(null)
      if (!confirmed) return null
      const ready = await api<Server>(`/api/servers/${server.id}/bootstrap`, {
        method: 'POST',
        body: JSON.stringify({ password: nf.password, become_password: null, host_key_fingerprint: key.fingerprint }),
      })
      return eligibleServer(ready, currentCascades) ? checkedServer(ready) : null
    } catch (err) {
      handleError(err)
      return null
    } finally {
      if (server) onChanged()
      setBusy(false)
    }
  }

  async function prepareScriptJump() {
    if (!script || busy) return
    setBusy(true)
    setError(null)
    try {
      await api(`/api/servers/${script.server.id}/ssh-access/prepare`, { method: 'POST' })
      onChanged()
    } catch (err) {
      handleError(err)
    } finally {
      setBusy(false)
    }
  }

  // после ручного запуска скрипта: проверяем связь и берем сервер
  async function scriptDone(): Promise<Server | null> {
    if (!script) return null
    setBusy(true)
    setError(null)
    try {
      const s = await api<Server>(`/api/servers/${script.server.id}/check`, { method: 'POST' })
      onChanged()
      return eligibleServer(s, await listCascades()) ? checkedServer(s) : null
    } catch (err) {
      handleError(err)
      return null
    } finally {
      setBusy(false)
    }
  }

  useEffect(() => {
    return () => {
      activeProbe.current?.controller.abort()
      window.clearTimeout(activeProbe.current?.timer)
      activeProbe.current = null
    }
  }, [])

  useEffect(() => {
    if (step !== 'link' || entryId === null || exitId === null) return
    const controller = new AbortController()
    const check = window.setTimeout(async () => {
      try {
        const result = await checkCascadeAddressFamily(entryId, exitId, addressOptions, controller.signal)
        if (controller.signal.aborted) return
        setAddressCheck({ key: addressKey, result })
        if (result.status === 'incompatible' || result.status === 'selected_unavailable') {
          setAwgProof(null)
        }
      } catch (err) {
        if (controller.signal.aborted) return
        if (err instanceof ApiError && err.status === 401) onUnauthorized()
        setAddressCheck({ key: addressKey, result: null })
      }
    }, 200)
    return () => { controller.abort(); window.clearTimeout(check) }
  }, [step, entryId, exitId, addressAttempt, addressKey, addressOptions, onUnauthorized])

  useEffect(() => {
    if (!awgProof) return
    const expiry = window.setTimeout(() => setAwgProof(current => current === awgProof ? null : current),
      Math.max(0, awgProof.expiresAt - performance.now()))
    return () => window.clearTimeout(expiry)
  }, [awgProof])

  useEffect(() => {
    if (!probeRunning && !busy && cascade?.status !== 'installing') return
    const interval = window.setInterval(() => setClockNow(Date.now()), 1000)
    return () => window.clearInterval(interval)
  }, [busy, probeRunning, cascade?.status])

  function retryAddressCheck() {
    setAddressCheck(null)
    setAddressAttempt(attempt => attempt + 1)
  }

  function stopProbe() {
    const run = activeProbe.current
    if (!run) return
    run.controller.abort()
    window.clearTimeout(run.timer)
    activeProbe.current = null
    setProbeRunning(false)
    setProbeProgress(null)
    if (run.purpose === 'speed') {
      setSpeedProbe(current => current.state === 'running' ? run.previousRow : current)
    } else setProbeRows(current => ['running', 'preparing'].includes(current[run.transport].state)
      ? { ...current, [run.transport]: run.previousRow } : current)
  }

  async function runProbe(purpose: CascadeProbePurpose = 'connectivity', prepareTransport?: CascadeImageTransport) {
    const eId = entryId
    const xId = exitId
    if (eId == null || xId == null || busy || addressesPending || addressesBlocked || activeProbe.current) return
    if (purpose === 'speed' && (!speedSupported || !awgReady)) return
    const selectedTransport = prepareTransport ?? transport
    if (selectedTransport === 'awg' && (ports.entry_port === undefined || ports.exit_port === undefined)) {
      setError(t('UDP-порт должен быть целым числом от 1 до 65535 или пустым для автовыбора.'))
      return
    }
    const probePorts = {
      entry_port: (purpose === 'speed' ? selectedProbe.result?.entry_port : undefined) ?? ports.entry_port ?? null,
      exit_port: (purpose === 'speed' ? selectedProbe.result?.exit_port : undefined) ?? ports.exit_port ?? null,
    }
    const controller = new AbortController()
    const previousRow = probeRows[selectedTransport]
    const run: ActiveProbe = { controller, transport: selectedTransport, purpose,
      previousRow: purpose === 'speed' ? speedProbe : previousRow.report && previousRow.report.status !== 'ok'
        ? previousRow : idleProbeRows()[selectedTransport] }
    activeProbe.current = run
    const runId = cascadeRequestId()
    const startedAt = performance.now()
    const pending: CascadeSideProgress = { status: 'pending', stage: 'queued', started_at: null, updated_at: null }
    setProbeProgress({ run_id: runId, entry_server_id: eId, exit_server_id: xId, transport: selectedTransport, purpose,
      status: 'running', started_at: '', updated_at: '', sides: { entry: { ...pending }, exit: { ...pending } } })
    setProbeRunning(true)
    if (purpose === 'connectivity') {
      if (selectedTransport === 'awg') {
        setAwgProof(null)
        setSpeedProbe(IDLE_SPEED_PROBE)
      }
      setError(null)
    }
    let finished = false
    let requestFailure: ProbeRequestFailure | undefined
    const poll = async () => {
      if (finished || activeProbe.current !== run || controller.signal.aborted) return
      try {
        const progress = await getCascadeProbeProgress(runId, controller.signal)
        if (!finished && activeProbe.current === run && !controller.signal.aborted
          && matchingProbeProgress(progress, runId, selectedTransport, eId, xId, purpose)) setProbeProgress(current => newerProbeProgress(current, progress))
      } catch (err) {
        // Registration may not yet be visible; transient errors do not end the POST.
        if (!controller.signal.aborted && err instanceof ApiError && err.status === 401) {
          controller.abort()
          onUnauthorized()
        }
      } finally {
        if (!finished && activeProbe.current === run && !controller.signal.aborted) run.timer = window.setTimeout(poll, 1000)
      }
    }
    void poll()
    try {
      await runTransportProbes(async (kind, signal) => {
        try {
          return await probeCascadeTransport(eId, xId, kind, probePorts, signal, kind === prepareTransport, runId, addressOptions, purpose)
        } catch (err) {
          if (err instanceof ApiError && err.status === 401) {
            controller.abort()
            onUnauthorized()
          }
          if (purpose === 'connectivity' && !controller.signal.aborted && addressCheckRejected(err)) retryAddressCheck()
          throw err
        }
      }, (kind, row) => {
        if (activeProbe.current !== run || controller.signal.aborted) return
        const result = row.result
        const confirmed = selectedProbe.result
        if (purpose === 'speed' && confirmed && result && (result.status === 'ok' || result.speed_estimated === true)
          && (result.entry_ip !== confirmed.entry_ip || result.exit_ip !== confirmed.exit_ip
            || result.entry_port !== probePorts.entry_port || result.exit_port !== probePorts.exit_port)) {
          const failure: ProbeRequestFailure = { code: 'speed_channel_changed' }
          setSpeedProbe({ state: 'error', result: null, error: PROBE_REQUEST_ERROR_LABELS[failure.code],
            report: transportProbeReport(kind, addressFamily, (performance.now() - startedAt) / 1000, null, failure, purpose) })
          return
        }
        const report = result || requestFailure ? transportProbeReport(kind, addressFamily,
          Math.round(performance.now() - startedAt) / 1000, result, requestFailure, purpose) : undefined
        if (purpose === 'speed') {
          setSpeedProbe({ ...row, report })
          return
        }
        setProbeRows(current => ({ ...current, [kind]: { ...row, report } }))
        if (kind === 'awg' && report?.status === 'ok' && result?.probe_receipt) {
          const lifetime = Date.parse(result.probe_receipt_expires_at ?? '') - Date.parse(result.checked_at)
          // Base expiry on the server's TTL and a monotonic clock, including the request round trip.
          const expiresAt = startedAt + lifetime
          if (expiresAt > performance.now()) setAwgProof({ key: awgKey, receipt: result.probe_receipt, expiresAt })
        }
      }, controller.signal, err => {
        requestFailure = err instanceof ApiError ? probeRequestFailure(err.status, err.code, err.raw, err.side)
          : { code: err instanceof TypeError ? 'network_error' : 'invalid_response' }
        return PROBE_REQUEST_ERROR_LABELS[requestFailure.code]
      }, prepareTransport, selectedTransport, runId, purpose)
      // Fetch the final stage once before stopping the progress loop.
      try {
        const progress = await getCascadeProbeProgress(runId, controller.signal)
        if (activeProbe.current === run && !controller.signal.aborted
          && matchingProbeProgress(progress, runId, selectedTransport, eId, xId, purpose)) setProbeProgress(current => newerProbeProgress(current, progress))
      } catch { /* The POST result remains authoritative if progress expired. */ }
    } finally {
      finished = true
      window.clearTimeout(run.timer)
      if (!controller.signal.aborted && activeProbe.current === run) setProbeProgress(current => current?.run_id === runId && current.status === 'running'
        ? { ...current, status: 'error', sides: Object.fromEntries(Object.entries(current.sides).map(([side, value]) => [side,
          value.status === 'running' || value.status === 'pending' ? { ...value, status: 'pending', stage: '' } : value])) as CascadeProbeProgress['sides'] } : current)
      if (activeProbe.current === run) {
        activeProbe.current = null
        if (!controller.signal.aborted) setProbeRunning(false)
      }
    }
  }

  function changeProbePort(set: (value: string) => void, value: string) {
    set(value)
    if (activeProbe.current?.transport === 'awg') stopProbe()
    setAwgProof(null)
    setSpeedProbe(IDLE_SPEED_PROBE)
    setProbeProgress(current => current?.transport === 'awg' ? null : current)
    // A missing image is independent of the UDP ports.
    setProbeRows(current => current.awg.result?.reason === 'local_image_missing' ? current : { ...current, awg: {
      state: 'unavailable', result: null, error: t('UDP-порты изменены. Повторите проверку AWG.'),
    } })
  }

  function changeAddress(change: () => void) {
    change()
    stopProbe()
    setAwgProof(null)
    setSpeedProbe(IDLE_SPEED_PROBE)
    retryAddressCheck()
    setProbeRows(idleProbeRows())
    setProbeProgress(null)
    setError(null)
  }

  function resetNewServer() {
    setNf(EMPTY_SERVER_FORM)
    setNfAccess(DEFAULT_ACCESS)
    setNfMode('password')
    setScript(null)
    setCopied(false)
    setTab('panel')
  }

  async function next() {
    setError(null)
    if (step === 'entry' || step === 'exit') {
      let picked = step === 'entry' ? entry : exit
      if (tab === 'new') {
        const added = script ? await scriptDone() : await addServer(step === 'exit' ? entry?.group_name ?? '' : '')
        if (!added) return
        setExtra((current) => [...current.filter((server) => server.id !== added.id), added])
        if (step === 'entry') pickEntry(added.id)
        else pickExit(added.id)
        picked = added
      }
      if (!picked) return
      resetNewServer()
      if (step === 'entry') {
        setStep('exit')
      } else {
        setStep('link')
      }
    }
  }

  async function build() {
    if (entryId == null || exitId == null || busy || activeProbe.current || invalidCountry || addressesPending || addressesBlocked || probeFailed) return
    if (transport === 'awg' && (!awgReady || !awgProof || awgProof.expiresAt <= performance.now())) return
    const requestedPorts = { entry_port: ports.entry_port ?? null, exit_port: ports.exit_port ?? null }
    const form: Omit<CascadeCreateRequest, 'request_id'> = {
      entry_id: entryId,
      exit_id: exitId,
      transport,
      ...addressOptions,
      ...(transport === 'awg' ? requestedPorts : {}),
      ...(entryCountry ? { entry_country: entryCountry } : {}),
      ...(replacement?.routes?.length ? { routes: replacement.routes } : {}),
    }
    const signature = JSON.stringify(form)
    setBusy(true)
    setError(null)
    try {
      // An ambiguous response can be retried with the same request ID and a renewed receipt.
      const requestId = createRequests.current.get(signature) ?? cascadeRequestId()
      createRequests.current.set(signature, requestId)
      const c = await createCascade({
        ...form,
        ...(transport === 'awg' && awgProof ? { probe_receipt: awgProof.receipt } : {}),
        request_id: requestId,
      })
      setCreateNeedsRecovery(false)
      setEntryRecovery(null)
      setCascade(c)
      setStep(c.status === 'ready' ? 'done' : 'install')
      onChanged()
    } catch (err) {
      if (err instanceof ApiError && err.code === 'cascade_entry_recovery_required') {
        setCreateNeedsRecovery(true)
        setEntryRecovery(null)
      } else if (err instanceof TypeError || err instanceof ApiError && (err.status === 408 || err.status >= 500)) {
        const message = t('Ответ на создание каскада не получен. Нажмите «Собрать каскад» еще раз, чтобы продолжить.')
        setError(`${err.message}. ${message}`)
        onChanged()
      } else {
        createRequests.current.delete(signature)
        if (err instanceof ApiError && (err.code === 'cascade_awg_probe_failed' || err.code === 'cascade_awg_probe_stale')) {
          setAwgProof(null)
          setSpeedProbe(IDLE_SPEED_PROBE)
          setProbeRows(current => ({ ...current, awg: idleProbeRows().awg }))
          setProbeProgress(current => current?.transport === 'awg' ? null : current)
        }
        if (addressCheckRejected(err)) retryAddressCheck()
        handleError(err)
      }
    } finally {
      setBusy(false)
    }
  }

  async function retry() {
    if (!cascade || retryNeedsCountry || busy || recoveryConfirm) return
    setBusy(true)
    setError(null)
    try {
      setCascade(await reinstallCascade(cascade.id, countryError ? entryCountry : undefined))
      setEntryRecovery(null)
    } catch (err) {
      handleError(err)
    } finally {
      setBusy(false)
    }
  }

  async function checkEntryRecovery() {
    if (!recoveryTarget || busy || entryRecovery) return
    setBusy(true)
    setError(null)
    setEntryRecovery({ state: 'checking' })
    try {
      const preview = await previewCascadeEntryRecovery(recoveryTarget.entryId, recoveryTarget.cascadeId)
      setEntryRecovery({ state: 'confirm', preview })
    } catch (err) {
      setEntryRecovery(null)
      handleError(err)
    } finally {
      setBusy(false)
    }
  }

  async function removeOldGateway() {
    if (!recoveryTarget || busy || entryRecovery?.state !== 'confirm') return
    setBusy(true)
    setError(null)
    setEntryRecovery({ state: 'removing' })
    try {
      await recoverCascadeEntry(recoveryTarget.entryId, entryRecovery.preview.token, recoveryTarget.cascadeId)
      setEntryRecovery({ state: 'removed' })
      onChanged()
    } catch (err) {
      setEntryRecovery(null)
      handleError(err)
    } finally {
      setBusy(false)
    }
  }

  function pickEntry(id: number) {
    if (id !== entryId) {
      changeAddress(() => {
        setEntryCountry('')
        setEntryEndpoint('')
        setEntryIpv4Source('')
      })
    }
    setEntryId(id)
  }

  function pickExit(id: number) {
    if (id !== exitId) {
      changeAddress(() => {
        setExitEndpoint('')
        setEntryIpv4Source('')
      })
    }
    setExitId(id)
  }

  function countryInput() {
    return (
      <label>
        {t('Страна входа')}
        <input
          className="mono"
          value={entryCountry}
          maxLength={2}
          autoCapitalize="characters"
          spellCheck={false}
          aria-invalid={invalidCountry}
          disabled={busy || recoveryConfirm}
          required={countryError}
          placeholder={countryError ? undefined : t('Автоматически')}
          onChange={event => setEntryCountry(event.target.value.toUpperCase())}
        />
        <span className={`small ${invalidCountry ? 'err-text' : 'muted'}`}>
          {t('Две латинские буквы, например RU. Код определяет, какие сайты пойдут через вход.')}
        </span>
      </label>
    )
  }

  function downloadProbe(report: TransportProbeReport) {
    const data = new Response(JSON.stringify(report, null, 2) + '\n', {
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
    })
    const suffix = report.purpose === 'speed' ? '-speed' : ''
    void downloadResponse(data, `cascade-${report.transport ?? 'transport'}${suffix}-diagnostics.json`)
      .catch(() => setError(t('Не удалось скачать диагностику.')))
  }

  const stepIdx = STEPS.findIndex((s) => s.key === step)
  const measurement = cascade ? cascadeMeasurement(cascade) : null
  const steps = (
    <div className="cas-steps">
      {STEPS.map((s, i) => (
        <span
          key={s.key}
          className={i < stepIdx || step === 'done' ? 'done' : i === stepIdx ? 'on' : ''}
        >
          {t(s.label)}
        </span>
      ))}
    </div>
  )

  function hop(s: Server | null, ip: string, sub: string, isExit = false, country = '') {
    const flag = countryFlag(country || s?.country || '')
    return (
      <div className={`srv-hop${isExit ? ' srv-hop-exit' : ''}`}>
        {flag && <span className="server-flag">{flag}</span>}
        <div>
          <strong>{sub}</strong>
          <div className="mono muted small">{ip || s?.host}</div>
        </div>
      </div>
    )
  }

  // Use the role label when the only available name repeats the address.
  const named = (s: Server | null, role: string) =>
    s && s.name !== s.host ? s.name : t(role)

  function sides(installing: boolean) {
    const purpose = probeProgress?.purpose ?? 'connectivity'
    const currentProgress = probeProgress && entryId !== null && exitId !== null
      && matchingProbeProgress(probeProgress, probeProgress.run_id, transport, entryId, exitId, purpose) ? probeProgress : null
    const progressPurpose = currentProgress?.purpose ?? 'connectivity'
    const row = progressPurpose === 'speed' ? speedProbe : probeRows[transport]
    const timedEstimate = !installing && progressPurpose === 'speed' && row.report?.speed_estimated === true
    return <div className="cas-sides" data-probe-progress={installing ? undefined : progressPurpose}>
      {(['entry', 'exit'] as const).map(side => {
        const server = side === 'entry' ? entry : exit
        const country = side === 'entry' ? cascade ? cascadeEntryCountry(cascade, entry) : entryCountry || entry?.country : exit?.country
        const flag = countryFlag(country || '')
        const interserver = installing && cascade?.address_family === 'ipv6'
          ? side === 'entry' ? cascade.entry_ip : cascade.exit_ip : ''
        const ip = interserver ? server?.host : installing ? side === 'entry' ? cascade?.entry_ip : cascade?.exit_ip : server?.host
        let progress = installing ? cascade?.progress?.[side] : currentProgress?.sides[side]
        // Legacy jobs have only a phase. An error without a phase belongs to neither side.
        if (installing && !progress && cascade) progress = {
          status: cascade.status === 'ready' || cascade.phase === 'entry' && side === 'exit' ? 'done'
            : cascade.phase === side ? cascade.status === 'error' ? 'error' : 'running' : 'pending',
          stage: cascade.status === 'ready' || cascade.phase === 'entry' && side === 'exit' ? 'completed'
            : cascade.phase === side ? cascade.status === 'error' ? 'failed' : 'installing' : 'queued',
          started_at: null, updated_at: null,
        }
        const observation = installing ? undefined : row.report?.sides?.[side]
        const cleanupFailed = !installing && row.report?.cleanup_unconfirmed?.includes(side)
        return <section key={side} className="cas-side">
          <div className="cas-side-head">
            {flag && <span className="server-flag">{flag}</span>}
            <div><strong>{server?.name || ip || t(side === 'entry' ? 'Вход' : 'Выход')}</strong><span className="mono muted small">{ip || server?.host}</span></div>
          </div>
          <div className="cas-side-role small muted">{side === 'entry' ? t('Вход · подключение клиентов') : t('Выход · доступ в интернет')}</div>
          {interserver && <div className="mono small muted">IPv6: {interserver}</div>}
          <SideProgress side={progress} observation={observation} now={clockNow} timedEstimate={timedEstimate}
            waiting={installing ? t('Ожидает своей очереди') : currentProgress || row.report ? t('Ход этого сервера не подтвержден') : t('Готов к проверке')} />
          {cleanupFailed && <p className="small err-text">{t('Очистка временных ресурсов не подтверждена')}</p>}
        </section>
      })}
    </div>
  }

  function route(withClients: boolean) {
    const probe = probeRows[transport].result
    const selectedTransport = cascade?.transport ?? transport
    const selectedProbeTone = probeRowTone(probeRows[selectedTransport])
    const exitIp = cascade?.result.egress || probe?.exit_ip || cascade?.exit_ip || exit?.host || ''
    return (
      <div className="srv-route">
        {withClients && (
          <>
            <span className="srv-route-label">{t('Клиенты')}</span>
            <span className="srv-route-arrow">→</span>
          </>
        )}
        {hop(entry, cascade?.address_family === 'ipv6' ? entry?.host || '' : cascade?.entry_ip || probe?.entry_ip || '', named(entry, 'вход'), false, cascade ? cascadeEntryCountry(cascade, entry) : entryCountry)}
        {step === 'link' ? (
          <div
            className={`cc-link cas-link ${
              selectedProbeTone === 'run' ? 'cc-link-run' : selectedProbeTone === 'ok' ? 'cc-link-ok' : selectedProbeTone === 'bad' ? 'cc-link-bad' : ''
            }`}
          />
        ) : (
          <span className="srv-route-arrow">
            {(step === 'done' || step === 'install') && (
              <span className="tun-badge">{cascadeTransportLabel(selectedTransport)}</span>
            )}
            →
          </span>
        )}
        {hop(
          exit,
          exitIp,
          [named(exit, 'выход'), probe?.exit_org].filter(Boolean).join(', '),
          true,
          probe?.exit_country,
        )}
      </div>
    )
  }

  function picker(kind: 'entry' | 'exit') {
    const list = candidates(kind === 'exit' ? entryId : exitId, kind)
    const value = kind === 'entry' ? entryId : exitId
    const set = kind === 'entry' ? pickEntry : pickExit
    return (
      <>
        <div className="tabs">
          <button
            className={tab === 'panel' ? 'tab tab-active' : 'tab'}
            disabled={busy}
            onClick={() => setTab('panel')}
          >
            {t('Уже в панели')}
          </button>
          <button
            className={tab === 'new' ? 'tab tab-active' : 'tab'}
            disabled={busy}
            onClick={() => setTab('new')}
          >
            {t('Новый сервер')}
          </button>
        </div>
        {tab === 'panel' ? (
          <>
            {list.length === 0 ? (
              <p className="muted small">{t('Свободных серверов на связи нет, добавьте новый.')}</p>
            ) : (
              <div className="cas-pick">
                {list.map((s) => (
                  <label key={s.id} className={value === s.id ? 'on' : ''}>
                    <input
                      type="radio"
                      name={`cas-${kind}`}
                      disabled={busy}
                      checked={value === s.id}
                      onChange={() => set(s.id)}
                    />
                    {countryFlag(s.country) && (
                      <span className="server-flag">{countryFlag(s.country)}</span>
                    )}
                    <span className="cas-pick-name">{s.name}</span>
                    <span className="mono muted small">{s.host}</span>
                  </label>
                ))}
              </div>
            )}
            <p className="muted small">
              {kind === 'entry' ? t('Для входа показаны доступные серверы без других каскадов.') : t('Общий выход можно выбрать повторно. Серверы, уже используемые как вход, не показаны.')}
            </p>
            {kind === 'entry' && entry && cascadeEntryHasExistingRoute(entry) && (
              <p className="muted small" role="status">{t('Обнаружены признаки существующего маршрута. Панель проверит вход перед установкой.')}</p>
            )}
          </>
        ) : script ? (
          <>
            <p className="muted small">
              {t(
                'Выполните скрипт на сервере под root: он создаст пользователя панели и поставит ее ключ. Потом нажмите «Дальше».',
              )}
            </p>
            <pre className="script-box cas-script">{script.text}</pre>
            <div>
              <button className="ghost" onClick={async () => setCopied(await copyText(script.text))}>
                {copied ? t('Скопировано ✓') : t('Скопировать')}
              </button>
              {script.server.ssh_jump_server_id && <button className="ghost" disabled={busy} onClick={prepareScriptJump}>
                {t('Подготовить промежуточную ноду')}
              </button>}
            </div>
          </>
        ) : (
          <>
            <label>
              {t('Название')}
              <input
                value={nf.name}
                maxLength={128}
                disabled={busy}
                placeholder={t('Автоматически по имени сервера')}
                onChange={(e) => setNf({ ...nf, name: e.target.value })}
              />
            </label>
            <p className="muted small">{t('Если оставить пустым, панель возьмет имя из SSH-проверки, а если оно недоступно - адрес сервера.')}</p>
            <div className="cas-row2">
              <label>
                {t('Хост (IP или домен)')}
                <input
                  className="mono"
                  value={nf.host}
                  disabled={busy}
                  onChange={(e) => setNf({ ...nf, host: e.target.value })}
                  placeholder="203.0.113.10"
                />
              </label>
              <label>
                {t('Порт SSH')}
                <input
                  type="number"
                  value={nf.port}
                  disabled={busy}
                  onChange={(e) => setNf({ ...nf, port: Number(e.target.value) || 22 })}
                />
              </label>
            </div>
            <SshAccessEditor value={nfAccess} servers={all} onChange={setNfAccess} disabled={busy} />
            <div className="tabs">
              <button
                className={nfMode === 'password' ? 'tab tab-active' : 'tab'}
                disabled={busy}
                onClick={() => setNfMode('password')}
              >
                {t('Пароль')}
              </button>
              <button
                className={nfMode === 'script' ? 'tab tab-active' : 'tab'}
                disabled={busy}
                onClick={() => {
                  setNfMode('script')
                  setNf(current => ({ ...current, password: '' }))
                }}
              >
                {t('Скрипт')}
              </button>
            </div>
            {nfMode === 'password' ? (
              <>
                <div className="cas-row2">
                  <label>
                    {t('Пользователь')}
                    <input
                      className="mono"
                      value={nf.user}
                      disabled={busy}
                      onChange={(e) => setNf({ ...nf, user: e.target.value })}
                    />
                  </label>
                  <label>
                    {t('Пароль')}
                    <input
                      type="password"
                      autoComplete="new-password"
                      value={nf.password}
                      disabled={busy}
                      onChange={(e) => setNf({ ...nf, password: e.target.value })}
                    />
                  </label>
                </div>
                <p className="muted small">
                  {t(
                    'Пароль нужен один раз: панель заходит по нему, ставит свой ключ и дальше работает по ключу.',
                  )}
                </p>
                {hostKey && <HostKeyPrompt fingerprint={hostKey.fingerprint} keyType={hostKey.key_type} />}
              </>
            ) : (
              <p className="muted small">
                {t('Панель добавит сервер и покажет скрипт, его надо выполнить на сервере под root.')}
              </p>
            )}
          </>
        )}
      </>
    )
  }

  const pickReady =
    tab === 'panel'
      ? (step === 'entry' ? entry : exit) !== null
      : script !== null || (nf.host.trim() !== '' && (nfMode === 'script' || nf.password !== ''))

  const head = (title: string, closable = true) => (
    <div className="clients-head">
      <h3>{title}</h3>
      {closable && (
        <button className="ghost" disabled={recoveryBusy || onboardingBusy} onClick={close}>
          {t('Закрыть')}
        </button>
      )}
    </div>
  )

  return (
    <div className="modal-backdrop" onClick={dismiss}>
      <div className="card modal modal-wide cas-modal" onClick={(e) => e.stopPropagation()}>
        {step === 'entry' && (
          <>
            {head(t('Новый каскад'))}
            {steps}
            <p className="cas-lead">
              {t(
                'Вход - сервер, к которому подключаются клиенты. Сайты его страны будут открываться с него напрямую, остальное пойдет через выход в другой стране.',
              )}
            </p>
            {picker('entry')}
          </>
        )}

        {step === 'exit' && (
          <>
            {head(t('Новый каскад'))}
            {steps}
            <p className="cas-lead">
              {t(
                'Выход - сервер, через который клиенты будут выходить в интернет. У него могут быть свои клиенты и другие входы каскадов.',
              )}
            </p>
            {picker('exit')}
          </>
        )}

        {step === 'link' && (
          <>
            {head(t('Новый каскад'))}
            {steps}
            <FamilyCheckStatus result={addressResult} pending={addressesPending} retryDisabled={busy || probeRunning || recoveryConfirm} family={addressFamily}
              entryName={entry?.name || entry?.host || t('Вход')} exitName={exit?.name || exit?.host || t('Выход')}
              onRetry={retryAddressCheck} />
            <p className="muted small">{t('Выберите канал и запустите проверку. Этапы показаны отдельно для каждого сервера.')}</p>
            <label>{t('Адреса между узлами каскада')}<select value={addressFamily} disabled={busy || recoveryBusy || recoveryConfirm}
              onChange={event => changeAddress(() => setAddressFamily(event.target.value as AddressFamily))}>
              <option value="ipv4">IPv4</option><option value="ipv6">IPv6</option>
            </select></label>
            <p className="muted small">{t('Это только межсерверный канал. Адрес SSH и подключение клиентов по IPv4 не меняются. При выборе IPv6 перехода на IPv4 нет.')}</p>
            {addressFamily === 'ipv6' && <div className="cas-row2">
              <label>{t('IPv6 входа')}<input className="mono" maxLength={45} value={entryEndpoint} disabled={busy || recoveryBusy || recoveryConfirm}
                placeholder={t('Автоматически')} onChange={event => changeAddress(() => setEntryEndpoint(event.target.value))} /></label>
              <label>{t('IPv6 выхода')}<input className="mono" maxLength={45} value={exitEndpoint} disabled={busy || recoveryBusy || recoveryConfirm}
                placeholder={t('Автоматически')} onChange={event => changeAddress(() => setExitEndpoint(event.target.value))} /></label>
            </div>}
            {addressFamily === 'ipv4' && <details className="cas-port-options">
              <summary>{t('Вход за NAT')}</summary>
              <label>{t('Публичный IPv4 источника входа')}<input className="mono" maxLength={15} value={entryIpv4Source}
                disabled={busy || recoveryBusy || recoveryConfirm} placeholder={t('Автоматически')}
                onChange={event => changeAddress(() => setEntryIpv4Source(event.target.value))} /></label>
              <p className="muted small">{t('Укажите адрес, с которого выход видит пакеты выбранного транспорта. Он может отличаться от адреса обычного веб-трафика.')}</p>
            </details>}
            <div className="cas-opts cas-opts-compact">
              {PROBE_TRANSPORTS.map(k => <label key={k} className={`cas-transport-option${transport === k ? ' on' : ''}`}>
                <input type="radio" name="cas-transport" checked={transport === k} disabled={busy || recoveryBusy || recoveryConfirm}
                  onChange={() => { stopProbe(); setTransport(k); setError(null) }} />
                <span><b>{cascadeTransportLabel(k)}</b><small className="muted">{k === 'awg' ? t('UDP · шифрование') : k === 'vless' ? t('TCP · шифрование') : t('Без шифрования')}</small></span>
              </label>)}
            </div>
            {transport === 'awg' && probeProgress?.transport === 'awg' && <strong className="small">
              {t(probeProgress.purpose === 'speed' ? 'Ход замера скорости AWG' : 'Ход проверки связи AWG')}
            </strong>}
            {sides(false)}
            <div className="cas-probe-summary" data-probe-purpose="connectivity">
              <TransportProbeStatus row={selectedProbe} purpose={transport === 'awg' ? 'connectivity' : undefined} />
              {(probeFailed || transport === 'awg' && !awgReady) && !addressesBlocked && <p className="muted small" id="cas-probe-requirement">
                {prepareImage ? t('Подготовьте образ и повторите проверку перед сборкой.')
                  : transport === 'awg' ? t('Для сборки каскада по AWG подтвердите связь с выбранными настройками.')
                  : t('Перед сборкой повторите проверку выбранного транспорта.')}
              </p>}
              {(prepareImage || probeReport) && <div className="cas-probe-actions">
                {prepareImage && <button className="ghost" disabled={probeDisabled}
                  onClick={() => void runProbe('connectivity', transport)}>{t('Подготовить и проверить')}</button>}
                {probeReport && <button className="ghost" onClick={() => downloadProbe(probeReport)}>{t('Скачать диагностику')}</button>}
              </div>}
            </div>
            {transport === 'awg' && (speedSupported || speedProbe.state !== 'idle') && <div className="cas-probe-summary" data-probe-purpose="speed">
              <strong>{t('Замер скорости AWG')}</strong>
              <TransportProbeStatus row={speedProbe} purpose="speed" />
              <div className="cas-probe-actions">
                <button className="ghost" disabled={probeDisabled || !speedSupported || !awgReady}
                  onClick={() => void runProbe('speed')}>{t('Измерить скорость')}</button>
                {speedReport && <button className="ghost" onClick={() => downloadProbe(speedReport)}>
                  {t('Скачать диагностику замера скорости')}
                </button>}
              </div>
            </div>}
            <p className="muted small">{transport === 'gre' ? t('Туннель без шифрования межсерверного участка. Выбирайте только при осознанной необходимости открытого GRE.') : t('Работаем с межсерверным каналом. Клиентские ключи не меняются.')}</p>
            {(!entry?.country || entryCountry || hasManualIpv4) && countryInput()}
            {transport === 'awg' && <details className="cas-port-options">
              <summary>{t('UDP-порты межсерверного канала')}</summary>
              <p className="muted small">{t('Пустые поля — автоматический выбор. Проверенные UDP-порты сохраняются при установке.')}</p>
              <div className="cas-row2">
                <label>{t('UDP-порт входа')}<input inputMode="numeric" disabled={busy || recoveryConfirm} value={entryPort} onChange={e => changeProbePort(setEntryPort, e.target.value)} placeholder={t('Автоматически')} /></label>
                <label>{t('UDP-порт выхода')}<input inputMode="numeric" disabled={busy || recoveryConfirm} value={exitPort} onChange={e => changeProbePort(setExitPort, e.target.value)} placeholder={t('Автоматически')} /></label>
              </div>
            </details>}
          </>
        )}

        {step === 'install' && cascade && (
          <>
            {head(cascade.status === 'error' ? t('Каскад не собрался') : t('Собираю каскад'))}
            {steps}
            {sides(true)}
            {cascade.error && !entryOwnershipError && <p className="small err-text">{countryError
              ? t('Не удалось определить страну входа. Укажите ее вручную и повторите установку.') : cascade.error}</p>}
            {countryError && countryInput()}
            {cascade.log && <details className="cas-details"><summary>{t('Подробный журнал')}</summary><pre className="script-box deploy-log">{cascade.log}</pre></details>}
            {cascade.status === 'installing' && (
              <p className="muted small">
                {t('Окно можно закрыть, установка продолжится. Ход виден в карточке входа.')}
              </p>
            )}
          </>
        )}

        {step === 'done' && cascade && (
          <>
            {head(t('Каскад собран'))}
            {steps}
            {route(true)}
            {cascade.address_family === 'ipv6' && <p className="muted small">{t('Адреса между узлами каскада')}: <span className="mono">{cascade.entry_ip} → {cascade.exit_ip}</span></p>}
            <CascadeSecurity encrypted={cascade.encrypted} encryption={cascade.encryption} />
            <div className="cas-checks">
              {cascade.result.egress && (
                <div>
                  <span className="ok-text">✓</span>{' '}
                  {t('Проверка шлюза через выход показала адрес {ip}', { ip: cascade.result.egress })}
                </div>
              )}
              {(cascadeEntryCountry(cascade, entry) === 'RU' || cascade.result.ru) && (
                <div>
                  {localRoute === localExpected && <><span className="ok-text">✓</span>{' '}</>}
                  {localRoute === 'entry'
                    ? t('Шлюз открыл проверочный сайт страны входа напрямую')
                    : localRoute === 'exit'
                      ? localExpected === 'exit' ? t('Проверочный сайт страны входа идет через выход по ручному правилу')
                        : t('Шлюз открыл проверочный сайт страны входа через выход')
                      : t('Маршрут для сайта страны входа не подтвержден')}
                  {cascade.result.ru && <span className="muted"> · {t('адрес {ip}', { ip: cascade.result.ru })}</span>}
                </div>
              )}
              {measurement && (
                <div>
                  <span className="ok-text">✓</span>{' '}
                  {measurement.label === 'TCP'
                    ? t('Обычный TCP: ~{mbps} Мбит/с; это не замер VLESS.', { mbps: formatProbeMetric(measurement.mbps, lang, 'mbps') })
                    : t('{transport}: ~{mbps} Мбит/с по короткой проверке', { transport: measurement.label, mbps: formatProbeMetric(measurement.mbps, lang, 'mbps') })}
                </div>
              )}
              <div>
                <span className="ok-text">✓</span>{' '}
                {t('Туннель и шлюз установлены как службы systemd')}
              </div>
            </div>
            {entry && protocolsFromContainers(parseCheckInfo(entry)?.amnezia_containers ?? [], parseCheckInfo(entry)?.protocols ?? {}).length === 0 && (
              <p className="muted small">
                {t(
                  'Протоколов для клиентов на входе пока нет. Развернуть клиентский VPN можно в карточке сервера, меню «Ещё».',
                )}
              </p>
            )}
          </>
        )}

        {recoveryTarget && <div className="cas-recovery">
          {!entryRecovery && <p className="small err-text">{t('Установка остановилась на проверке старого шлюза на входе.')}</p>}
          {entryRecovery?.state === 'checking' && <p className="muted small" role="status">{t('Проверяем шлюз на входе…')}</p>}
          {entryRecovery?.state === 'confirm' && <>
            <strong>{t('Старый шлюз на входе')} · {cascadeTransportLabel(entryRecovery.preview.transport)}</strong>
            <p>{t('Панель снимет старый шлюз только на входе. VPN-клиенты и их конфигурации сохранятся.')}</p>
            <p className="muted small">{t('До установки нового каскада трафик клиентов может идти напрямую через вход.')}</p>
            <p className="muted small">{t('Затем можно повторить установку на уже выбранный выход.')}</p>
          </>}
          {entryRecovery?.state === 'removing' && <p className="muted small" role="status">{t('Снимаем шлюз…')}</p>}
          {entryRecovery?.state === 'removed' && <p className="ok-text small" role="status">{t('Старый шлюз снят. Повторите установку каскада.')}</p>}
        </div>}
        {error && <p className="small err-text" role="alert">{error}</p>}

        <div className="cas-actions">
          {((step === 'exit' && !replacement) || step === 'link') && (
            <button
              className="ghost"
              disabled={busy || recoveryConfirm}
              onClick={() => {
                stopProbe()
                setAddressCheck(null)
                setError(null)
                setCreateNeedsRecovery(false)
                setEntryRecovery(null)
                resetNewServer()
                setStep(step === 'exit' ? 'entry' : 'exit')
              }}
            >
              {t('Назад')}
            </button>
          )}
          {step === 'link' && (
            <button className="ghost" disabled={probeDisabled} onClick={() => void runProbe()}>
              {t(transport === 'awg' ? 'Проверить связь AWG' : 'Проверить выбранный транспорт')}
            </button>
          )}
          <div className="cas-actions-r">
            {hostKey && <>
              <button className="ghost" onClick={() => hostKey.answer(false)}>{t('Не отправлять пароль')}</button>
              <button onClick={() => hostKey.answer(true)}>{t('Ключ совпадает, подключиться')}</button>
            </>}
            {(step === 'entry' || step === 'exit') && !hostKey && (
              <button disabled={busy || !pickReady} onClick={next}>
                {busy ? t('Подключаюсь…') : t('Дальше')}
              </button>
            )}
            {recoveryTarget && !entryRecovery && <button className="ghost" disabled={busy} onClick={checkEntryRecovery}>
              {t('Проверить старый шлюз…')}
            </button>}
            {recoveryConfirm && <>
              <button className="ghost" onClick={() => setEntryRecovery(null)}>{t('Отмена')}</button>
              <button onClick={removeOldGateway}>{t('Снять старый шлюз')}</button>
            </>}
            {step === 'link' && !recoveryConfirm && (
              <button disabled={busy || invalidCountry || probeRunning || addressesPending || addressesBlocked || probeFailed || transport === 'awg' && !awgReady}
                aria-describedby={(probeFailed || transport === 'awg' && !awgReady) && !addressesBlocked ? 'cas-probe-requirement' : undefined} onClick={build}>
                {t('Собрать каскад')}
              </button>
            )}
            {step === 'install' && cascade?.status === 'error' && !recoveryConfirm && (
              <>
                <button className="ghost" disabled={busy} onClick={() => onRemove(cascade)}>
                  {t('Разобрать каскад…')}
                </button>
                <button disabled={busy || retryNeedsCountry} onClick={retry}>
                  {t('Запустить еще раз')}
                </button>
              </>
            )}
            {step === 'done' && <button onClick={onClose}>{t('Готово')}</button>}
          </div>
        </div>
      </div>
    </div>
  )
}
