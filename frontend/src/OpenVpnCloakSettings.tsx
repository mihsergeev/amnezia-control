import { useEffect, useState, type FormEvent } from 'react'
import {
  api,
  ApiError,
  type OvpnCheck,
  type OvpnClientProfile,
  type OvpnCloakSettings,
  type OvpnDiagnostics,
  type OvpnServerSettings,
} from './api'
import { useI18n } from './i18n'
import { useModalDismiss } from './useModalDismiss'

type Props = {
  serverId: number
  serverName: string
  onClose: () => void
  onUnauthorized: () => void
  // server settings are applied by the regular update of the container
  onApplyServer?: (settings: OvpnServerSettings) => void
}

const CHECK_LABELS: Record<string, string> = {
  openvpn_running: 'OpenVPN запущен',
  cloak_running: 'Cloak (ck-server) запущен',
  openvpn_listen: 'OpenVPN слушает порт в контейнере',
  cloak_listen: 'Cloak слушает порт в контейнере',
  proxybook: 'ProxyBook Cloak указывает на порт OpenVPN',
  published_port: 'Порт Cloak опубликован на сервере',
  tun: 'Интерфейс tun0 с адресом из подсети',
  nat: 'NAT (MASQUERADE) для подсети',
  forward: 'Пересылка трафика из tun0',
  egress: 'Выход в интернет из контейнера',
  profile_extra: 'Доп. директивы профиля клиента прошли проверку',
  reachable: 'Порт Cloak отвечает панели (TLS)',
  clients_online: 'Клиентов онлайн',
}

function lines(text: string): string[] {
  return text.split(/[\s,]+/).map((v) => v.trim()).filter(Boolean)
}

export function OpenVpnCloakSettings({ serverId, serverName, onClose, onUnauthorized, onApplyServer }: Props) {
  const { t } = useI18n()
  const base = `/api/servers/${serverId}/openvpn`
  const [state, setState] = useState<OvpnCloakSettings | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [subnet, setSubnet] = useState('')
  const [ovpnPort, setOvpnPort] = useState('')
  const [port, setPort] = useState('')
  const [profile, setProfile] = useState<OvpnClientProfile | null>(null)
  const [routes, setRoutes] = useState('')
  const [savedCount, setSavedCount] = useState<number | null>(null)
  const [diag, setDiag] = useState<OvpnDiagnostics | null>(null)
  const [diagBusy, setDiagBusy] = useState(false)
  const dismiss = useModalDismiss(() => {
    if (!busy) onClose()
  })

  function fail(err: unknown) {
    if (err instanceof ApiError && err.status === 401) onUnauthorized()
    else setError(err instanceof Error ? err.message : String(err))
  }

  function fill(result: OvpnCloakSettings) {
    setState(result)
    setSubnet(result.subnet)
    setOvpnPort(String(result.ovpn_port))
    setPort(String(result.port))
    setProfile(result.profile)
    setRoutes(result.profile.routes.join('\n'))
  }

  useEffect(() => {
    let alive = true
    api<OvpnCloakSettings>(`${base}/cloak-settings`)
      .then((result) => { if (alive) fill(result) })
      .catch((err: unknown) => { if (alive) fail(err) })
    return () => { alive = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [base])

  const serverChanges: OvpnServerSettings = {}
  if (state) {
    if (subnet.trim() && subnet.trim() !== state.subnet) serverChanges.subnet = subnet.trim()
    if (Number(ovpnPort) && Number(ovpnPort) !== state.ovpn_port) serverChanges.ovpn_port = Number(ovpnPort)
    if (Number(port) && Number(port) !== state.port) serverChanges.port = Number(port)
  }
  const serverChanged = Object.keys(serverChanges).length > 0

  function applyServer(event: FormEvent) {
    event.preventDefault()
    if (!serverChanged || !onApplyServer) return
    const message = serverChanges.port
      ? t('Применить настройки на «{name}»? Контейнер OpenVPN/Cloak будет пересоздан, сертификаты, ключи Cloak и клиенты сохранятся.\n\nПорт Cloak меняется: клиенты подключаются к нему, поэтому всем нужно заново выгрузить конфиг. Сохранённые в панели конфиги обновятся после установки.', { name: serverName })
      : t('Применить настройки на «{name}»? Контейнер OpenVPN/Cloak будет пересоздан, сертификаты, ключи Cloak и клиенты сохранятся. Клиентские конфиги менять не нужно, подключенные клиенты переподключатся.', { name: serverName })
    if (!window.confirm(message)) return
    onApplyServer(serverChanges)
  }

  async function saveProfile(event: FormEvent) {
    event.preventDefault()
    if (!profile) return
    setBusy(true)
    setError('')
    setSavedCount(null)
    try {
      const result = await api<{ profile: OvpnClientProfile; updated: number }>(`${base}/client-profile`, {
        method: 'POST',
        body: JSON.stringify({ ...profile, routes: lines(routes) }),
      })
      setProfile(result.profile)
      setRoutes(result.profile.routes.join('\n'))
      setSavedCount(result.updated)
    } catch (err) {
      fail(err)
    } finally {
      setBusy(false)
    }
  }

  async function runDiagnostics() {
    setDiagBusy(true)
    setError('')
    try {
      setDiag(await api<OvpnDiagnostics>(`${base}/diagnostics`, { method: 'POST' }))
    } catch (err) {
      fail(err)
    } finally {
      setDiagBusy(false)
    }
  }

  function mark(check: OvpnCheck) {
    if (check.ok === null) return 'ℹ'
    if (check.ok) return '✓'
    return check.optional ? '⚠' : '✗'
  }

  const set = (patch: Partial<OvpnClientProfile>) => {
    setProfile((prev) => (prev ? { ...prev, ...patch } : prev))
    setSavedCount(null)
  }

  return (
    <div className="modal-backdrop" onClick={dismiss}>
      <div className="card modal modal-wide ovpn-settings" role="dialog" aria-modal="true"
        aria-labelledby="ovpn-settings-title" onClick={(e) => e.stopPropagation()}>
        <div className="clients-head">
          <h3 id="ovpn-settings-title">{t('Настройки OpenVPN + Cloak')} · {serverName}</h3>
          <button className="ghost" onClick={onClose} disabled={busy}>{t('Закрыть')}</button>
        </div>
        {error && <p className="form-error">{t(error)}</p>}
        {!state && !error && <p className="muted">{t('загрузка…')}</p>}

        {state && (
          <form onSubmit={applyServer} className="ovpn-settings-section">
            <h4>{t('Сервер')}</h4>
            <div className="awg-settings-fields">
              <label>{t('Подсеть OpenVPN (CIDR)')}
                <input value={subnet} onChange={(e) => setSubnet(e.target.value)} maxLength={32} spellCheck={false} />
              </label>
              <label>{t('Порт OpenVPN внутри контейнера')}
                <input type="number" min={1} max={65535} value={ovpnPort} onChange={(e) => setOvpnPort(e.target.value)} />
              </label>
              <label>{t('Внешний TCP-порт Cloak')}
                <input type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} />
              </label>
            </div>
            <p className="muted small">
              {t('ProxyBook Cloak: localhost:{port}. Шифры сервера: {ciphers}, auth {auth}. Маскировка: {redir}.', {
                port: String(state.proxybook_port ?? '—'), ciphers: state.ciphers.join(', '), auth: state.auth, redir: state.redir,
              })}
            </p>
            <p className="muted small">
              {t('Изменение применяется переустановкой контейнера: сертификаты, ключи Cloak, клиенты и клиентский профиль сохраняются, ProxyBook следует за портом OpenVPN, правила NAT пересоздаются для новой подсети. Перед применением снимается снимок для отката.')}
            </p>
            {onApplyServer && (
              <div className="modal-actions">
                <button type="submit" disabled={!serverChanged || busy}>{t('Применить (переустановка контейнера)')}</button>
              </div>
            )}
          </form>
        )}

        {state && profile && (
          <form onSubmit={saveProfile} className="ovpn-settings-section">
            <h4>{t('Клиентские конфиги')}</h4>
            <p className="muted small">
              {t('Меняются только выдаваемые файлы: сертификаты не перевыпускаются, ключи Cloak и сервер не трогаются. Сохранённые в панели конфиги пересобираются сразу, на устройствах их нужно выгрузить заново.')}
            </p>
            <div className="awg-settings-fields">
              <label>{t('DNS 1')}
                <input value={profile.dns1} placeholder={state.dns_default[0] ?? ''} maxLength={64}
                  onChange={(e) => set({ dns1: e.target.value })} />
              </label>
              <label>{t('DNS 2')}
                <input value={profile.dns2} placeholder={state.dns_default[1] ?? ''} maxLength={64}
                  onChange={(e) => set({ dns2: e.target.value })} />
              </label>
              <label>{t('Шифр данных')}
                <select value={profile.cipher} onChange={(e) => set({ cipher: e.target.value })}>
                  <option value="">{t('Как раньше (AES-256-GCM)')}</option>
                  {state.ciphers.map((cipher) => <option key={cipher} value={cipher}>{cipher}</option>)}
                </select>
              </label>
              <label>{t('Локальный порт Cloak (роутер)')}
                <input type="number" min={1} max={65535} value={profile.local_port}
                  onChange={(e) => set({ local_port: Number(e.target.value) })} />
              </label>
            </div>
            <label className="check-row">
              <input type="checkbox" checked={profile.full_tunnel} onChange={(e) => set({ full_tunnel: e.target.checked })} />
              {t('Весь трафик через VPN (redirect-gateway)')}
            </label>
            {!profile.full_tunnel && (
              <label>{t('Сети через VPN (CIDR, по одной в строке)')}
                <textarea rows={3} value={routes} spellCheck={false} onChange={(e) => { setRoutes(e.target.value); setSavedCount(null) }} />
              </label>
            )}
            <label>{t('Дополнительные директивы OpenVPN')}
              <textarea rows={3} value={profile.extra} spellCheck={false} placeholder="remap-usr1 SIGTERM"
                onChange={(e) => set({ extra: e.target.value })} />
            </label>
            <p className="muted small">
              {t('Директивы, которые запускают программы или подменяют сервер и ключи (up, script-security, remote, ca...), не принимаются. Auth берётся с сервера ({auth}).', { auth: state.auth })}
            </p>
            {savedCount !== null && (
              <p className="status-ok small">{t('Сохранено, обновлено конфигов: {count}', { count: String(savedCount) })}</p>
            )}
            <div className="modal-actions">
              <button type="submit" disabled={busy}>{busy ? '…' : t('Сохранить профиль')}</button>
            </div>
          </form>
        )}

        {state && (
          <section className="ovpn-settings-section">
            <h4>{t('Диагностика')}</h4>
            {diag && (
              <>
                <p className={diag.ok ? 'status-ok' : 'status-fail'}>
                  {diag.ok ? t('Протокол работает') : t('Есть проблемы')}
                </p>
                <ul className="ovpn-checks">
                  {diag.checks.map((check) => (
                    <li key={check.id} className={check.ok === false ? (check.optional ? 'check-warn' : 'check-fail') : ''}>
                      <span className="ovpn-check-mark">{mark(check)}</span>
                      {t(CHECK_LABELS[check.id] ?? check.id)}
                      {check.detail && <span className="muted mono"> · {check.detail}</span>}
                    </li>
                  ))}
                </ul>
              </>
            )}
            <div className="modal-actions">
              <button type="button" className="ghost" disabled={diagBusy} onClick={() => void runDiagnostics()}>
                {diagBusy ? t('Проверяем…') : t('Проверить')}
              </button>
            </div>
          </section>
        )}
      </div>
    </div>
  )
}
