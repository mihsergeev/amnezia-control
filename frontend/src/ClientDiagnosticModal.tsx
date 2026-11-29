import { useEffect, useRef, useState } from 'react'
import {
  ApiError, cancelClientDiagnostic, downloadClientDiagnostic, getClientDiagnostic, startClientDiagnostic,
  type ClientDiagnostic, type ClientProtocol, type DiagnosticStage,
} from './api'
import { getSessionGeneration } from './authSession'
import { forgetClientDiagnostic, rememberClientDiagnostic, resumeClientDiagnostic } from './clientDiagnosticRuns'
import { copyText } from './clipboard'
import { formatBytes } from './format'
import { useI18n } from './i18n'
import { useModalDismiss } from './useModalDismiss'
import './clientDiagnostic.css'

type Props = {
  serverId: number
  protocol: ClientProtocol
  clientId: string
  name: string
  onClose: () => void
  onUnauthorized: () => void
}

function isActive(status: ClientDiagnostic['status']) {
  return status === 'preparing' || status === 'waiting' || status === 'checking'
}

function shareUrl(token: string) {
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return ''
  const { origin, protocol } = window.location
  if (protocol !== 'https:' && protocol !== 'http:') return ''
  const url = new URL('/client-diagnostic', origin)
  url.hash = token
  return url.href
}

export function ClientDiagnosticModal({ serverId, protocol, clientId, name, onClose, onUnauthorized }: Props) {
  const { t, lang } = useI18n()
  const key = JSON.stringify([serverId, protocol, clientId])
  const [savedId, setSavedId] = useState(() => resumeClientDiagnostic(key))
  const [attempt, setAttempt] = useState<ClientDiagnostic | null>(null)
  const [link, setLink] = useState('')
  const [copy, setCopy] = useState<'copied' | 'select' | null>(null)
  const [feedback, setFeedback] = useState('')
  const [pollIssue, setPollIssue] = useState<'retrying' | 'lost' | null>(null)
  const [now, setNow] = useState(Date.now)
  const [operation, setOperation] = useState<'start' | 'cancel' | 'download' | null>(null)
  const running = useRef(operation)
  const activeId = useRef<string | null>(null)
  const mounted = useRef(false)
  const unauthorized = useRef(onUnauthorized)
  const linkInput = useRef<HTMLInputElement>(null)
  unauthorized.current = onUnauthorized

  const active = !!attempt && isActive(attempt.status)
  const watchId = operation !== 'cancel' && operation !== 'start' ? (attempt ? active ? attempt.id : null : savedId) : null
  const waiting = attempt?.status === 'waiting' && active
  const seconds = attempt ? Math.max(0, Math.ceil((Date.parse(attempt.expires_at) - now) / 1000)) : 0
  const canShare = waiting && seconds > 0 && !!link
  const loading = !!savedId && !attempt
  const dismiss = useModalDismiss(close)

  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])

  useEffect(() => {
    if (!waiting) return
    const timer = window.setInterval(() => setNow(Date.now()), 250)
    return () => window.clearInterval(timer)
  }, [waiting])

  useEffect(() => {
    if (!watchId) return
    const controller = new AbortController()
    let timer: number

    async function poll(id: string) {
      let delay = 1000
      try {
        const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(5000)])
        const data = await getClientDiagnostic(id, signal)
        if (controller.signal.aborted || running.current === 'cancel') return
        if (data.id !== id) throw new Error('Unexpected diagnostic ID')
        setNow(Date.now())
        setAttempt(data)
        setPollIssue(null)
        activeId.current = isActive(data.status) ? id : null
        if (data.status !== 'preparing' && data.status !== 'waiting') setLink('')
        if (!activeId.current) return
      } catch (error) {
        if (controller.signal.aborted || running.current === 'cancel') return
        if (error instanceof ApiError && error.status === 401) {
          unauthorized.current()
          return
        }
        if (error instanceof ApiError && (error.status === 403 || error.status === 404)) {
          forgetClientDiagnostic(key, id)
          activeId.current = null
          setPollIssue('lost')
          setSavedId(null)
          setAttempt(null)
          setLink('')
          return
        }
        setPollIssue('retrying')
        delay = 2500
      }
      timer = window.setTimeout(() => void poll(id), delay)
    }

    void poll(watchId)
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [watchId, key])

  function handleError(error: unknown, message: string) {
    if (error instanceof ApiError && error.status === 401) onUnauthorized()
    else setFeedback(message)
  }

  function setBusy(next: typeof operation) {
    running.current = next
    if (mounted.current) setOperation(next)
  }

  async function start() {
    if (running.current || activeId.current) return
    const session = getSessionGeneration()
    setBusy('start')
    setFeedback('')
    setPollIssue(null)
    setCopy(null)
    try {
      const { token, ...data } = await startClientDiagnostic(serverId, protocol, clientId)
      if (!/^[a-f0-9]{32}$/.test(data.id)) throw new Error('Invalid diagnostic ID')
      rememberClientDiagnostic(key, data.id, session)
      if (!mounted.current || getSessionGeneration() !== session) return
      activeId.current = isActive(data.status) ? data.id : null
      setNow(Date.now())
      setAttempt(data)
      setLink(activeId.current ? shareUrl(token) : '')
    } catch (error) {
      if (!mounted.current) return
      const busy = error instanceof ApiError && error.status === 429
      handleError(error, busy
        ? t('Сейчас выполняется другая проверка. Повторите попытку через несколько секунд.')
        : t('Не удалось запустить проверку. Повторите попытку.'))
    } finally {
      setBusy(null)
    }
  }

  function close() {
    if (running.current !== 'start' && running.current !== 'cancel') onClose()
  }

  async function cancel() {
    if (running.current) return
    const id = activeId.current
    if (!id) return
    setBusy('cancel')
    setFeedback('')
    try {
      await cancelClientDiagnostic(id)
      activeId.current = null
      if (!mounted.current) return
      setLink('')
    } catch (error) {
      if (!mounted.current) return
      handleError(error, t('Не удалось отменить проверку. Повторите попытку.'))
    } finally {
      setBusy(null)
    }
  }

  async function copyLink() {
    if (!canShare) return
    if (await copyText(link)) setCopy('copied')
    else {
      linkInput.current?.focus()
      linkInput.current?.select()
      setCopy('select')
    }
  }

  async function report(id: string) {
    if (running.current) return
    setBusy('download')
    setFeedback('')
    try {
      await downloadClientDiagnostic(id)
    } catch (error) {
      if (mounted.current) handleError(error, t('Не удалось скачать отчёт проверки.'))
    } finally {
      setBusy(null)
    }
  }

  function stageValue(value: DiagnosticStage) {
    switch (value) {
      case 'observed': return t('Зафиксировано')
      case 'not_observed': return active ? t('Пока не наблюдалось') : t('Не наблюдалось')
      case 'unsupported': return t('Протокол не даёт этих данных')
      default: return t('Недостаточно данных')
    }
  }

  function time(value: string | null) {
    if (!value || !Number.isFinite(Date.parse(value))) return null
    return <time dateTime={value}>{new Date(value).toLocaleTimeString(lang === 'en' ? 'en-GB' : 'ru-RU')}</time>
  }

  function statusText(status: ClientDiagnostic['status']) {
    switch (status) {
      case 'preparing': return t('Снимаем начальные показатели на сервере…')
      case 'waiting': return seconds > 0 ? t('Ждём запроса с устройства') : t('Получаем последние данные с сервера…')
      case 'checking': return t('Сверяем данные на сервере…')
      case 'complete': return t('Наблюдение завершено')
      case 'expired': return t('Время ожидания истекло')
      case 'cancelled': return t('Наблюдение отменено')
      case 'unavailable': return t('Не удалось получить начальные данные для проверки.')
    }
  }

  return <div className="modal-backdrop" onClick={dismiss}>
    <section className="card modal client-diagnostic" role="dialog" aria-modal="true" aria-labelledby="client-diagnostic-title">
      <div className="clients-head">
        <h3 id="client-diagnostic-title">{t('Диагностика подключения')}</h3>
        <button type="button" className="ghost" onClick={close} disabled={operation === 'start' || operation === 'cancel'}>{t('Закрыть')}</button>
      </div>
      <p className="client-diagnostic-client">{name}</p>
      {loading && <p className="muted" role="status">{t('Загружаем последнюю проверку…')}</p>}
      {!attempt && !loading && <p className="muted">{t('Создайте одноразовую ссылку, когда клиент будет готов к проверке. На отправку запроса с его устройства будет до 60 секунд.')}</p>}
      {pollIssue === 'lost' && <p className="form-error" role="status">{t('Отчёт о проверке больше недоступен.')}</p>}
      {attempt && <>
        <div className="client-diagnostic-status">
          <span role="status">{statusText(attempt.status)}</span>
          {waiting && seconds > 0 && <span className="muted">{t('Осталось {n} с', { n: seconds })}</span>}
        </div>
        {canShare && <div className="client-diagnostic-share">
          <label htmlFor="client-diagnostic-link">{t('Одноразовая ссылка для клиента')}</label>
          <p className="muted small">{t('Попросите клиента включить проверяемый VPN, открыть ссылку и нажать «Проверить подключение». Адрес панели должен быть доступен с его устройства.')}</p>
          <div className="client-diagnostic-link">
            <input id="client-diagnostic-link" ref={linkInput} value={link} readOnly autoComplete="off" spellCheck={false} />
            <button type="button" onClick={() => void copyLink()}>{t('Копировать ссылку')}</button>
          </div>
          {copy && <p className="small" role="status">{copy === 'copied' ? t('Ссылка скопирована') : t('Выделили ссылку для копирования')}</p>}
        </div>}
        {waiting && seconds > 0 && !link && (savedId === attempt.id
          ? <p className="muted small">{t('Ранее выданная ссылка действует до конца ожидания. Чтобы получить новую ссылку, отмените текущую проверку.')}</p>
          : <p className="form-error" role="alert">{t('Не удалось подготовить ссылку для этого адреса панели.')}</p>)}
        <dl className="client-diagnostic-stages">
          <div>
            <dt>{t('Запрос с устройства')}</dt>
            <dd data-stage={attempt.stages.browser}>{attempt.stages.browser === 'observed'
              ? <>{t('Получен')} {time(attempt.browser_observed_at)}</>
              : active ? t('Пока не получен') : t('Не получен')}</dd>
          </div>
          <div>
            <dt>{t('Новое рукопожатие или подключение')}</dt>
            <dd data-stage={attempt.stages.handshake}>{stageValue(attempt.stages.handshake)}</dd>
          </div>
          <div>
            <dt>{t('Новый трафик клиента')}</dt>
            <dd data-stage={attempt.stages.traffic}>
              {stageValue(attempt.stages.traffic)}
              {attempt.stages.rx_bytes != null && attempt.stages.tx_bytes != null && <span className="client-diagnostic-delta small">
                {t('Принято {rx}, отправлено {tx}', { rx: formatBytes(attempt.stages.rx_bytes), tx: formatBytes(attempt.stages.tx_bytes) })}
              </span>}
            </dd>
          </div>
          <div>
            <dt>{t('Адрес выхода проверочного запроса')}</dt>
            <dd data-stage={attempt.stages.egress}>{attempt.stages.egress === 'matches' ? t('Совпал с ожидаемым')
              : attempt.stages.egress === 'different' ? t('Отличается от ожидаемого') : t('Недостаточно данных')}</dd>
          </div>
        </dl>
        <p className="muted small">{t('Адрес выхода относится к проверочному запросу. Маршруты других сайтов и приложений могут отличаться.')}</p>
        <div className="client-diagnostic-times muted small">
          {attempt.window_started_at && <span>{t('Начало наблюдения')} {time(attempt.window_started_at)}</span>}
          {attempt.final_sampled_at && <span>{t('Последний снимок')} {time(attempt.final_sampled_at)}</span>}
          {attempt.finished_at && <span>{t('Время завершения')} {time(attempt.finished_at)}</span>}
        </div>
      </>}
      {pollIssue === 'retrying' && <p className="form-error" role="status">{t('Не удалось обновить результат. Пробуем снова…')}</p>}
      {feedback && <p className="form-error" role="alert">{feedback}</p>}
      <div className="modal-actions">
        {attempt && <button type="button" className="ghost" disabled={!!operation} onClick={() => void report(attempt.id)}>{t('Скачать JSON')}</button>}
        {active
          ? <button type="button" className="ghost" disabled={!!operation} onClick={() => void cancel()}>{t('Отменить проверку')}</button>
          : !loading && <button type="button" disabled={!!operation} onClick={() => void start()}>{operation === 'start'
              ? t('Запускаем проверку…') : attempt || pollIssue === 'lost' ? t('Новая проверка') : t('Начать проверку')}</button>}
      </div>
    </section>
  </div>
}
