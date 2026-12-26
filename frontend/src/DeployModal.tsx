import { useCallback, useEffect, useRef, useState } from 'react'
import { api, ApiError, type DeployStatus, type DeployProtocol } from './api'
import { trackLostStart, type LostStart } from './deployTracking'
import { useI18n } from './i18n'
import { useModalDismiss } from './useModalDismiss'
import { AwgAdvanced, type AwgParameters } from './AwgSettings'
import { awgSettingsError } from './awgSettingsError'

// после стольких неудачных опросов статуса подряд перестаем опрашивать
const MAX_POLL_FAILS = 5

type Props = {
  serverId: number
  serverName: string
  mode: 'deploy' | 'update' | 'adopt' | 'upgrade31'
  protocol?: DeployProtocol
  // update with new settings (OpenVPN over Cloak: subnet and ports)
  updateBody?: Record<string, unknown>
  onClose: () => void
  onDone: () => void
  onUnauthorized: () => void
}

export function DeployModal({
  serverId,
  serverName,
  mode,
  protocol = 'awg',
  updateBody,
  onClose,
  onDone,
  onUnauthorized,
}: Props) {
  const { t } = useI18n()
  const dismiss = useModalDismiss(onClose)
  const nativeProtocol = protocol === 'wireguard' || protocol === 'openvpn-native'
  const xraySetup = protocol === 'xray' && mode === 'deploy'
  const awgSetup = (protocol === 'awg' || protocol === 'awg3') && mode === 'deploy'
  const cloakSetup = protocol === 'openvpn' && mode === 'deploy'
  const needsSetup = xraySetup || awgSetup || cloakSetup || (nativeProtocol && mode === 'deploy')
  const label =
    protocol === 'xray'
      ? 'XRay'
      : protocol === 'wireguard' ? 'WireGuard'
      : protocol === 'openvpn-native' ? 'OpenVPN'
      : protocol === 'openvpn'
        ? 'OpenVPN + Cloak'
        : protocol === 'awg3'
          ? 'AmneziaWG 3.1'
          : 'AmneziaWG'
  const [status, setStatus] = useState<DeployStatus | null>(null)
  const [error, setError] = useState<string | null>(null)
  // Порт по умолчанию СВОЙ у каждого протокола: у 3.0 он обязан отличаться от
  // 2.0, иначе установка целилась бы в порт работающего сервера и упиралась в
  // защиту (а раньше — снесла бы его контейнер вместе с клиентами).
  const defaultPort =
    protocol === 'wireguard' ? 51820 : protocol === 'openvpn-native' ? 1194 : protocol === 'xray' ? 443 : protocol === 'openvpn' ? 8443 : protocol === 'awg3' ? 47300 : 47180
  const [port, setPort] = useState(defaultPort)
  const [autoPort, setAutoPort] = useState(true)
  const [subnet, setSubnet] = useState('')
  const [serverAddress, setServerAddress] = useState('')
  const [ovpnPort, setOvpnPort] = useState('')
  const [awgParams, setAwgParams] = useState<AwgParameters | null>(null)
  const [transport, setTransport] = useState<'udp' | 'tcp'>('udp')
  const [site, setSite] = useState('')
  const [dest, setDest] = useState('')
  const [configured, setConfigured] = useState(!needsSetup)
  // порт занят другим контейнером — предлагаем выбрать свободный и повторить
  const [portBusy, setPortBusy] = useState(false)
  const startedRef = useRef(false)
  const aliveRef = useRef(true)
  const timerRef = useRef<number | undefined>(undefined)
  // сколько опросов статуса подряд упали; pollWarn - показать, что связь сбоит
  const pollFailsRef = useRef(0)
  const [pollWarn, setPollWarn] = useState(false)
  // ответ на запуск потерян: на ноде мог остаться журнал прошлой установки. Верим
  // статусу, только когда журнал изменился после первого опроса
  const lostRef = useRef<LostStart | null>(null)
  // колбэки родителя пересоздаются при каждой его перерисовке (тема, язык):
  // через ref, чтобы опрос не перезапускал эффект и не обрывался
  const onDoneRef = useRef(onDone)
  const onUnauthorizedRef = useRef(onUnauthorized)
  useEffect(() => {
    onDoneRef.current = onDone
    onUnauthorizedRef.current = onUnauthorized
  })

  const handleError = useCallback(
    (err: unknown) => {
      if (err instanceof ApiError && err.status === 401) {
        onUnauthorizedRef.current()
        return
      }
      // 409 бывает разный (чужой контейнер, уже 3.1, идет другая установка).
      // Поле выбора порта нужно только при установке и только когда бэкенд
      // пишет "Порт {port}/{proto} уже занят: ...", остальное просто показываем
      if (
        mode === 'deploy' &&
        err instanceof ApiError &&
        err.status === 409 &&
        /^Порт \d+\/\w+ уже занят/.test(err.message)
      ) {
        setPortBusy(true)
        // подставляем соседний порт, чтобы не пришлось придумывать самому. Для
        // XRay с занятым 443 (часто это веб-сервер или сама панель) сразу 8443:
        // привычный TLS-порт выглядит естественнее, чем 444
        setPort((prev) =>
          protocol === 'xray' && prev === 443 ? 8443 : prev >= 65535 ? prev : prev + 1,
        )
      }
      setError(awgSetup ? awgSettingsError(err, t) : err instanceof Error ? err.message : t('Ошибка'))
    },
    [t, protocol, mode, awgSetup],
  )

  const poll = useCallback(async () => {
    if (!aliveRef.current) return
    try {
      const s = await api<DeployStatus>(
        `/api/servers/${serverId}/${protocol}/deploy/status`,
      )
      if (!aliveRef.current) return
      pollFailsRef.current = 0
      setPollWarn(false)
      if (lostRef.current) {
        const next = trackLostStart(lostRef.current, s)
        if (next === 'stale') {
          schedule(3000)
          return
        }
        if (next === 'gone') return
        lostRef.current = null
        setError(null)
      }
      setStatus(s)
      if (s.state === 'done') {
        onDoneRef.current()
        return
      }
      if (s.state === 'error') return
    } catch (err) {
      if (!aliveRef.current) return
      if (err instanceof ApiError && err.status === 401) {
        onUnauthorizedRef.current()
        return
      }
      // разовый сбой сети/панели не должен останавливать опрос: установка на
      // ноде идет дальше. Сдаемся только после нескольких неудач подряд
      pollFailsRef.current += 1
      setPollWarn(true)
      if (pollFailsRef.current >= MAX_POLL_FAILS) {
        setError(
          t('Не удалось получить статус, установка на ноде может продолжаться. Проверьте позже: {err}', {
            err: err instanceof Error ? err.message : t('Ошибка'),
          }),
        )
        return
      }
    }
    schedule(3000)
  }, [serverId, protocol, t])

  // один отложенный опрос за раз: новый заменяет прежний
  const schedule = (ms: number) => {
    window.clearTimeout(timerRef.current)
    timerRef.current = window.setTimeout(() => void pollRef.current(), ms)
  }
  const pollRef = useRef(poll)
  pollRef.current = poll

  const start = useCallback(
    async (p: number) => {
      setError(null)
      setPortBusy(false)
      pollFailsRef.current = 0
      setPollWarn(false)
      lostRef.current = null
      try {
        const path =
          mode === 'update'
            ? `/api/servers/${serverId}/${protocol}/update`
            : mode === 'adopt'
              ? `/api/servers/${serverId}/${protocol}/adopt`
              : mode === 'upgrade31'
                ? `/api/servers/${serverId}/${protocol}/upgrade31`
                : `/api/servers/${serverId}/${protocol}/deploy`
        await api(path, {
          method: 'POST',
          body: mode === 'deploy' ? JSON.stringify({
            port: awgSetup && autoPort ? null : p,
            ...(awgSetup ? { subnet: subnet.trim() || null, server_address: serverAddress.trim() || null, params: awgParams } : {}),
            ...(cloakSetup ? { subnet: subnet.trim() || null, ovpn_port: Number(ovpnPort) || null } : {}),
            ...(nativeProtocol ? { transport: protocol === 'wireguard' ? 'udp' : transport } : {}),
            ...(xraySetup ? { site: site.trim(), dest: dest.trim() } : {}),
          }) : mode === 'update' && updateBody ? JSON.stringify(updateBody) : undefined,
        })
      } catch (err) {
        handleError(err)
        if ((xraySetup || awgSetup || cloakSetup) && err instanceof ApiError && [409, 422].includes(err.status)) {
          setConfigured(false)
        }
        // ответ потерялся, а установка могла начаться: следим за ее ходом
        if (!(err instanceof ApiError) || err.status === 502 || err.status === 504) {
          lostRef.current = { polls: 0, first: null }
          schedule(2500)
        }
        return
      }
      schedule(2500)
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [serverId, mode, protocol, nativeProtocol, transport, xraySetup, awgSetup, cloakSetup, autoPort, subnet, serverAddress, ovpnPort, awgParams, site, dest, updateBody, handleError],
  )

  // установка запускается один раз за жизнь окна; остановка опроса - только
  // при закрытии окна, а не при пересоздании start (иначе опрос обрывался, а
  // повторный запуск эффект пропускал, и окно висело на "выполняется")
  const startRef = useRef(start)
  startRef.current = start
  useEffect(() => {
    aliveRef.current = true
    if (!startedRef.current && !needsSetup) {
      startedRef.current = true
      void startRef.current(defaultPort)
    } else if (startedRef.current && timerRef.current === undefined) {
      // StrictMode: первый cleanup снял таймер - продолжаем опрос
      schedule(1000)
    }
    return () => {
      aliveRef.current = false
      if (timerRef.current) window.clearTimeout(timerRef.current)
      timerRef.current = undefined
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const running = configured && !error && (!status || status.state === 'running' || status.state === 'unknown')
  const done = status?.state === 'done'
  const failed = status?.state === 'error'

  const title =
    mode === 'update'
      ? t('Обновление {label}', { label })
      : mode === 'adopt'
        ? t('Взятие под управление · {label}', { label })
        : mode === 'upgrade31'
          ? t('Обновление до AmneziaWG 3.1')
          : t('Установка {label}', { label })

  return (
    <div className="modal-backdrop" onClick={dismiss}>
      <div className="card modal modal-wide" onClick={(e) => e.stopPropagation()}>
        <div className="clients-head">
          <h3>
            {title} · {serverName}
          </h3>
          <button className="ghost" onClick={onClose}>
            {t('Закрыть')}
          </button>
        </div>

        <p className="muted small">
          {mode === 'upgrade31'
            ? t('Контейнер amnezia-awg2 обновляется до протокола 3.1 на месте: порт, ключ сервера и подсеть сохраняются, к конфигу добавляются параметры третьей версии. Клиенты 2.0 после этого не подключатся — их нужно перевыпустить. Перед обновлением снят снимок для отката.')
            : mode === 'adopt'
            ? t('Панель перечитывает конфиг из текущего контейнера, сохраняет его порт и ключи и заменяет его своим образом. Клиенты остаются — туннель кратко перезапустится. Перед этим снят снимок для отката.')
            : mode === 'update' && updateBody
            ? t('Контейнер пересобирается с новыми настройками. Сертификаты, ключи Cloak и клиенты сохраняются.')
          : mode === 'update'
            ? t('Сервер тянет свежий базовый образ и пересобирает контейнер. Клиенты и ключи сохраняются.')
            : protocol === 'wireguard'
              ? t('Отдельный обычный WireGuard по UDP. Клиентам выдаются стандартные .conf, без параметров AmneziaWG.')
            : protocol === 'openvpn-native'
              ? t('Отдельный обычный OpenVPN с сертификатами клиентов. Для подключения нужен только файл .ovpn, без Cloak.')
            : protocol === 'xray'
              ? t('Сервер собирает образ Xray-core и запускает VLESS + REALITY на выбранном порту. Это займёт 1–3 минуты.')
              : protocol === 'openvpn'
                ? t('Сервер собирает образ (openvpn + Cloak + shadowsocks) и генерирует PKI. Это займёт 1–3 минуты.')
                : protocol === 'awg3'
                  ? t('Сервер собирает AmneziaWG 3.1 из исходников (движок + утилиты закреплённых версий) и запускает его. Готового образа с бинарями 3.x пока нет, поэтому первая сборка занимает 3–7 минут.')
                  : t('Сервер собирает образ из amneziavpn/amneziawg-go:latest и запускает AmneziaWG. Это займёт 1–3 минуты.')}
        </p>

        {configured && <div className="deploy-state">
          {running && <span className="deploy-spinner">{t('● выполняется…')}</span>}
          {done && <span className="status-ok">{t('✓ готово')}</span>}
          {failed && <span className="status-fail">{t('✗ ошибка (см. лог)')}</span>}
        </div>}

        {error && <p className="form-error">{t(error)}</p>}
        {!error && pollWarn && (
          <p className="muted small">{t('Не удалось получить статус, повторяем запрос...')}</p>
        )}

        {(!configured || portBusy) && (
          <form onSubmit={(event) => {
            event.preventDefault()
            startedRef.current = true
            setConfigured(true)
            void start(port)
          }}>
            {awgSetup && <>
              <p className="muted small">{t('По умолчанию свободные UDP-порт, IPv4-подсеть и адрес интерфейса выбираются автоматически. Проверяются сети сервера и других VPN. Для ручного выбора заполните поля.')}</p>
              <label className="check-row"><input type="checkbox" checked={autoPort} onChange={e => setAutoPort(e.target.checked)} />{t('Выбрать свободный UDP-порт автоматически')}</label>
              <div className="awg-settings-fields">
                <label>{t('IPv4-подсеть (CIDR)')}<input value={subnet} onChange={e => setSubnet(e.target.value)} placeholder={t('Автоматически')} maxLength={32} /></label>
                <label>{t('IPv4-адрес интерфейса')}<input value={serverAddress} onChange={e => setServerAddress(e.target.value)} placeholder={t('Первый адрес подсети')} maxLength={32} /></label>
              </div>
              <AwgAdvanced params={awgParams} onChange={setAwgParams} loadDefaults={() => api(`/api/servers/${serverId}/${protocol}/settings/defaults`)} />
            </>}
            {cloakSetup && <>
              <p className="muted small">{t('Подсеть и порт OpenVPN можно не менять: по умолчанию 10.8.0.0/24 и 1194. Подсеть проверяется на пересечение с сетями сервера, Docker и других VPN. Внешний порт ниже — TCP-порт Cloak, к нему подключаются клиенты.')}</p>
              <div className="awg-settings-fields">
                <label>{t('Подсеть OpenVPN (CIDR)')}<input value={subnet} onChange={e => setSubnet(e.target.value)} placeholder="10.8.0.0/24" maxLength={32} spellCheck={false} /></label>
                <label>{t('Порт OpenVPN внутри контейнера')}<input type="number" min={1} max={65535} value={ovpnPort} onChange={e => setOvpnPort(e.target.value)} placeholder="1194" /></label>
              </div>
            </>}
            {xraySetup && <div className="reality-setup">
              <label>
                {t('Свой SNI (домен-маска)')}
                <input value={site} onChange={(event) => setSite(event.target.value)}
                  placeholder="www.example.com" maxLength={254} autoComplete="off" spellCheck={false} />
              </label>
              <label>
                {t('Цель REALITY (Dest)')}
                <input value={dest} onChange={(event) => setDest(event.target.value)}
                  placeholder="www.example.com:443" maxLength={260} autoComplete="off" spellCheck={false} />
              </label>
              <p className="muted small">
                {t('Оба поля необязательны. Если указан только один домен, он используется и для SNI, и для цели. Порт цели по умолчанию — 443. Для цели с IP-адресом укажите SNI из сертификата сайта. Цель должна поддерживать TLS 1.3 и HTTP/2.')}
              </p>
            </div>}
            <div className="row port-retry">
              <label className="muted small">{t('Порт для установки')}
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={port}
                  disabled={awgSetup && autoPort}
                  onChange={(e) => setPort(Number(e.target.value))}
                  style={{ maxWidth: 140 }}
                />
              </label>
              {protocol === 'openvpn-native' && <label className="muted small">{t('Транспорт')}
                <select aria-label={t('Транспорт')} value={transport} onChange={e => setTransport(e.target.value as 'udp' | 'tcp')}><option value="udp">UDP</option><option value="tcp">TCP</option></select>
              </label>}
              <button
                type="submit"
                disabled={!Number.isInteger(port) || port < 1 || port > 65535}
              >
                {awgSetup && autoPort ? t('Развернуть') : t('Развернуть на этом порту')}
              </button>
            </div>
          </form>
        )}

        {configured && <pre className="script-box deploy-log">
          {status?.log || t('запуск…')}
        </pre>}

        <div className="modal-actions">
          <button onClick={onClose}>{done ? t('Готово') : t('Закрыть')}</button>
        </div>
        {running && (
          <p className="muted small">
            {t('Можно закрыть окно — процесс продолжится на сервере.')}
          </p>
        )}
      </div>
    </div>
  )
}
