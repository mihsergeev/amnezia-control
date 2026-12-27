import { useCallback, useEffect, useRef, useState } from 'react'
import {
  ApiError,
  api,
  DEFAULT_PANEL_TITLE,
  downloadBackup,
  getToken,
  logoUrl,
  logoutServer,
  panelTabTitle,
  restoreBackup,
  type Branding,
} from './api'
import { hasRememberedLogin, refreshSession, setToken, watchSessionEnd } from './authSession'
import { clearClientDiagnosticRuns } from './clientDiagnosticRuns'
import { LoginPage } from './LoginPage'
import { AboutModal, PROJECT_URL } from './AboutModal'
import { DebugLogsModal } from './DebugLogsModal'
import { PanelUpdatesPage } from './PanelUpdatesPage'
import { PanelLogo } from './PanelLogo'
import { ServersPage } from './ServersPage'
import { Dashboard } from './Dashboard'
import { ApiKeysPage } from './ApiKeysPage'
import { ClientSearchPage } from './ClientSearchPage'
import { AuditPage } from './AuditPage'
import { Menu } from './Menu'
import { BackupsModal } from './BackupsModal'
import { AlertsModal } from './AlertsModal'
import { ShareServicesModal } from './ShareServicesModal'
import { TwoFAModal } from './TwoFAModal'
import { BrowserAccessModal, type BrowserAccessList } from './BrowserAccessModal'
import { PasswordModal } from './PasswordModal'
import { StepUpModal } from './StepUpModal'
import { useI18n } from './i18n'
import { usePanelUpdates } from './usePanelUpdates'
import './App.css'

type View = 'servers' | 'overview' | 'search' | 'audit' | 'apikeys'

function App() {
  const { t, lang, setLang } = useI18n()
  const [authed, setAuthed] = useState(() => getToken() !== null)
  const [restoration, setRestoration] = useState<'idle' | 'pending' | 'retry'>(() =>
    !getToken() && hasRememberedLogin() ? 'pending' : 'idle',
  )
  const [view, setView] = useState<View>('servers')
  const [configVersion, setConfigVersion] = useState<string | null>(null)
  // подтверждение паролем перед скачиванием бэкапа или восстановлением
  const [stepUp, setStepUp] = useState<
    { kind: 'backup' } | { kind: 'restore'; file: File } | null
  >(null)
  const [backupsOpen, setBackupsOpen] = useState(false)
  const [alertsOpen, setAlertsOpen] = useState(false)
  const [shareOpen, setShareOpen] = useState(false)
  const [twoFaOpen, setTwoFaOpen] = useState(false)
  const [browserAccessList, setBrowserAccessList] = useState<BrowserAccessList | null>(null)
  const [pwOpen, setPwOpen] = useState(false)
  const [aboutOpen, setAboutOpen] = useState(false)
  const [updatesOpen, setUpdatesOpen] = useState(false)
  const [debugLogsOpen, setDebugLogsOpen] = useState(false)
  // Undefined while loading. A null version uses the standard logo.
  const [branding, setBranding] = useState<Branding>()
  const [theme, setTheme] = useState<'dark' | 'light'>(() =>
    document.documentElement.getAttribute('data-theme') === 'light'
      ? 'light'
      : 'dark',
  )
  const fileRef = useRef<HTMLInputElement>(null)
  const headerActions = useRef<HTMLSpanElement>(null)
  const logoVersion = branding?.version
  const logoSrc = logoVersion ? logoUrl(logoVersion, theme) : logoVersion
  const headerTitle = branding && !branding.hide_header_title
    ? branding.header_title || DEFAULT_PANEL_TITLE
    : null
  const tabTitle = branding && panelTabTitle(branding)

  useEffect(() => {
    const controller = new AbortController()
    api<Branding>('/api/branding', { signal: controller.signal })
      .then((next) => {
        if (!controller.signal.aborted) setBranding((current) => current ?? next ?? { version: null })
      })
      .catch(() => {
        if (!controller.signal.aborted) setBranding((current) => current ?? { version: null })
      })
    return () => controller.abort()
  }, [])

  useEffect(() => {
    if (tabTitle !== undefined) document.title = tabTitle
  }, [tabTitle])

  useEffect(() => {
    const icon = document.querySelector<HTMLLinkElement>('link[rel="icon"]')
    if (!icon || logoSrc === undefined) return
    if (logoSrc === null) {
      icon.href = '/favicon.png'
      return
    }

    // Wide and tall logos need transparent padding in the square tab icon.
    const image = new Image()
    image.onload = () => {
      const canvas = document.createElement('canvas')
      canvas.width = canvas.height = 64
      const ctx = canvas.getContext('2d')
      if (!ctx) return
      const scale = 60 / Math.max(image.naturalWidth, image.naturalHeight)
      const width = image.naturalWidth * scale
      const height = image.naturalHeight * scale
      ctx.drawImage(image, (64 - width) / 2, (64 - height) / 2, width, height)
      icon.href = canvas.toDataURL('image/png')
    }
    image.onerror = () => { icon.href = '/favicon.png' }
    image.src = logoSrc
    return () => { image.onload = image.onerror = null }
  }, [logoSrc])

  function toggleTheme() {
    const next = theme === 'dark' ? 'light' : 'dark'
    setTheme(next)
    if (next === 'light') {
      document.documentElement.setAttribute('data-theme', 'light')
    } else {
      document.documentElement.removeAttribute('data-theme')
    }
    localStorage.setItem('acontrol_theme', next)
  }

  async function backup(password: string) {
    try {
      await downloadBackup(password)
      setStepUp(null)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        logout()
        return
      }
      // неверный пароль и прочее покажет окно подтверждения
      throw new Error(
        t('Не удалось скачать бэкап: {msg}', {
          msg: err instanceof Error ? err.message : t('неизвестно'),
        }),
      )
    }
  }

  async function restore(file: File, password: string) {
    let total: number
    let sshRequiresPrepare: number[] = []
    let held: { clients: number; days: number } | undefined
    try {
      const r = await restoreBackup(file, password)
      total = Object.values(r.restored).reduce((a, b) => a + b, 0)
      sshRequiresPrepare = r.ssh_requires_check ?? []
      held = r.expired_held
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        logout()
        return
      }
      throw new Error(
        t('Ошибка восстановления: {msg}', {
          msg: err instanceof Error ? err.message : t('неизвестно'),
        }),
      )
    }
    setStepUp(null)
    const sshNotice = sshRequiresPrepare.length ? '\n' + t('Для серверов {ids} проверьте SSH-доступ и при необходимости подготовьте маршрут. Клиенты и конфиги восстановлены.', { ids: sshRequiresPrepare.join(', ') }) : ''
    const heldNotice = held ? '\n' + t('Клиентов с истекшим сроком в архиве: {n}. Панель отзовет их через {days} дн., до этого можно продлить срок.', { n: held.clients, days: held.days }) : ''
    window.alert(t('Восстановлено записей: {n}. Страница перезагрузится.', { n: total }) + sshNotice + heldNotice)
    window.location.reload()
  }

  async function onRestoreFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file) return
    if (
      !window.confirm(
        t(
          'Восстановить панель из «{name}»?\n\nВСЕ текущие серверы, конфиги, заметки и SSH-ключ панели будут ЗАМЕНЕНЫ данными из архива. Действие необратимо.',
          { name: file.name },
        ),
      )
    )
      return
    setStepUp({ kind: 'restore', file })
  }

  // версию отдает только /api/config после входа: health без авторизации ее
  // больше не показывает
  useEffect(() => {
    if (!authed) {
      setConfigVersion(null)
      return
    }
    api<{ version?: string }>('/api/config')
      .then((body) => setConfigVersion(body?.version || null))
      .catch(() => setConfigVersion(null))
  }, [authed])

  // Локальный выход (токен истек или отозван). Окна закрываем, иначе они
  // оставались висеть поверх формы входа.
  // useCallback: logout уходит детям как onUnauthorized и сидит в зависимостях
  // их загрузок - новая функция на каждую перерисовку (тема, язык) заново
  // запрашивала все открытые списки и обрывала опрос установки
  const closeSession = useCallback(() => {
    setAuthed(false)
    setRestoration('idle')
    setStepUp(null)
    setBackupsOpen(false)
    setAlertsOpen(false)
    setTwoFaOpen(false)
    setBrowserAccessList(null)
    setPwOpen(false)
    setShareOpen(false)
    setAboutOpen(false)
    setUpdatesOpen(false)
    setDebugLogsOpen(false)
  }, [])

  useEffect(() => watchSessionEnd(() => {
    clearClientDiagnosticRuns()
    closeSession()
  }), [closeSession])

  useEffect(() => {
    if (restoration !== 'pending') return
    let active = true
    refreshSession().then((token) => {
      if (!active) return
      setAuthed(Boolean(token && getToken() === token))
      setRestoration('idle')
    }).catch(() => {
      if (active) setRestoration(hasRememberedLogin() ? 'retry' : 'idle')
    })
    return () => { active = false }
  }, [restoration])

  const logout = useCallback(() => setToken(null), [])
  const updates = usePanelUpdates(authed, logout)
  const updateAvailable = updates.info?.status === 'available' && !updates.info.stale && !updates.failed
  const version = updates.info?.current_version?.replace(/^v/, '') || configVersion
  const activeView = updatesOpen ? null : view

  function openView(next: View) {
    setUpdatesOpen(false)
    setView(next)
  }

  function closeUpdates() {
    setUpdatesOpen(false)
    headerActions.current?.querySelector<HTMLButtonElement>('button[aria-expanded]')?.focus()
  }

  return (
    <main className={authed ? 'page' : 'page auth-page'}>
      <header className="header">
        {/* на экране входа лого уже есть в карточке — в шапке не дублируем */}
        {authed && (
          <a className="brand" href="/" aria-label={t('На главную')}>
            <PanelLogo src={logoSrc} className="brand-logo" headerSize={branding?.size} />
            {headerTitle && <h1 className="brand-title" dir="auto" title={headerTitle}>{headerTitle}</h1>}
          </a>
        )}
        {authed && (
          <nav className="topnav">
            <button
              className={activeView === 'servers' ? 'navlink navlink-active' : 'navlink'}
              onClick={() => openView('servers')}
            >
              {t('Серверы')}
            </button>
            <button
              className={activeView === 'overview' ? 'navlink navlink-active' : 'navlink'}
              onClick={() => openView('overview')}
            >
              {t('Обзор')}
            </button>
            <button
              className={activeView === 'search' ? 'navlink navlink-active' : 'navlink'}
              onClick={() => openView('search')}
            >
              {t('Поиск')}
            </button>
            <button
              className={activeView === 'audit' ? 'navlink navlink-active' : 'navlink'}
              onClick={() => openView('audit')}
            >
              {t('Журнал')}
            </button>
            <button
              className={activeView === 'apikeys' ? 'navlink navlink-active' : 'navlink'}
              onClick={() => openView('apikeys')}
            >
              {t('API-ключи')}
            </button>
          </nav>
        )}
        <span className="header-right" ref={headerActions}>
          {version && (
            <a
              className="muted source-link"
              href={PROJECT_URL}
              target="_blank"
              rel="noopener noreferrer"
              title={t('Исходный код (AGPL-3.0)')}
            >
              v{version}
            </a>
          )}
          <button
            className="ghost icon-btn"
            onClick={toggleTheme}
            title={t('Тема')}
          >
            {theme === 'dark' ? '☀' : '☾'}
          </button>
          <button
            className="ghost icon-btn"
            onClick={() => setLang(lang === 'ru' ? 'en' : 'ru')}
            title={t('Язык')}
          >
            {lang === 'ru' ? 'EN' : 'RU'}
          </button>
          {authed && (
            <>
              <input
                ref={fileRef}
                type="file"
                accept=".gz,.tar.gz,application/gzip"
                style={{ display: 'none' }}
                onChange={onRestoreFile}
              />
              <Menu
                className="ghost icon-btn"
                caret={false}
                title={t('Меню')}
                description={updateAvailable ? t('Доступно обновление панели.') : undefined}
                label={<span className={updateAvailable ? 'menu-gear menu-gear-update' : 'menu-gear'}>⚙</span>}
                items={[
                  { label: t('О панели'), onClick: () => setAboutOpen(true) },
                  { label: t('Обновления'), onClick: () => setUpdatesOpen(true) },
                  { label: t('Дебаг-логи'), onClick: () => setDebugLogsOpen(true) },
                  { label: t('Алерты'), onClick: () => setAlertsOpen(true) },
                  { label: t('Ссылки на конфиги'), onClick: () => setShareOpen(true) },
                  {
                    label: t('Двухфакторная аутентификация'),
                    onClick: () => setTwoFaOpen(true),
                  },
                  { label: t('Сохранённые сеансы'), onClick: () => setBrowserAccessList('sessions') },
                  { label: t('Доверенные устройства'), onClick: () => setBrowserAccessList('trusted-devices') },
                  { label: t('Сменить пароль'), onClick: () => setPwOpen(true) },
                  { divider: true },
                  {
                    label: t('Скачать бэкап'),
                    onClick: () => setStepUp({ kind: 'backup' }),
                  },
                  { label: t('Авто-бэкапы…'), onClick: () => setBackupsOpen(true) },
                  {
                    label: t('Восстановить из файла…'),
                    onClick: () => fileRef.current?.click(),
                  },
                  { divider: true },
                  { label: t('Выйти'), danger: true, onClick: () => void logoutServer() },
                ]}
              />
            </>
          )}
        </span>
      </header>

      {authed ? (
        <>
          <div hidden={updatesOpen}>
            {view === 'overview' ? (
              <Dashboard onUnauthorized={logout} />
            ) : view === 'search' ? (
              <ClientSearchPage onUnauthorized={logout} />
            ) : view === 'audit' ? (
              <AuditPage onUnauthorized={logout} />
            ) : view === 'apikeys' ? (
              <ApiKeysPage onUnauthorized={logout} />
            ) : (
              <ServersPage onUnauthorized={logout} />
            )}
          </div>
          {updatesOpen && (
            <PanelUpdatesPage
              info={updates.info}
              version={version}
              checking={updates.checking}
              failed={updates.failed}
              onCheck={() => { void updates.check(true) }}
              onRefreshRelease={updates.check}
              onUnauthorized={logout}
              onBack={closeUpdates}
            />
          )}
        </>
      ) : (
        restoration === 'pending' ? (
          <div className="login-wrap">
            <p className="muted" role="status">{t('Восстанавливаем сохранённый вход…')}</p>
          </div>
        ) : (
          <LoginPage
            logoSrc={logoSrc}
            logoSize={branding?.login_size}
            onLogin={() => {
              setAuthed(true)
              setRestoration('idle')
            }}
            onRetryRestore={restoration === 'retry' ? () => setRestoration('pending') : undefined}
          />
        )
      )}

      {debugLogsOpen && <DebugLogsModal onClose={() => setDebugLogsOpen(false)} onUnauthorized={logout} />}
      {aboutOpen && (
        <AboutModal
          version={version}
          branding={branding}
          logoSrc={logoSrc}
          onChanged={setBranding}
          onClose={() => setAboutOpen(false)}
          onUnauthorized={logout}
        />
      )}
      {backupsOpen && (
        <BackupsModal
          onClose={() => setBackupsOpen(false)}
          onUnauthorized={logout}
        />
      )}

      {alertsOpen && (
        <AlertsModal
          onClose={() => setAlertsOpen(false)}
          onUnauthorized={logout}
        />
      )}

      {shareOpen && (
        <ShareServicesModal
          onClose={() => setShareOpen(false)}
          onUnauthorized={logout}
        />
      )}

      {twoFaOpen && (
        <TwoFAModal
          onClose={() => setTwoFaOpen(false)}
          onUnauthorized={logout}
        />
      )}
      {browserAccessList && (
        <BrowserAccessModal
          key={browserAccessList}
          list={browserAccessList}
          onClose={() => setBrowserAccessList(null)}
          onUnauthorized={logout}
        />
      )}

      {stepUp && (
        <StepUpModal
          text={
            stepUp.kind === 'backup'
              ? t('В бэкапе SSH-ключ панели ко всем нодам, секрет 2FA и ключи клиентов. Введите пароль от панели, чтобы скачать его.')
              : t('Восстановление заменит все данные панели, включая учетную запись администратора. Введите пароль от панели, чтобы продолжить.')
          }
          onSubmit={(pw) =>
            stepUp.kind === 'backup' ? backup(pw) : restore(stepUp.file, pw)
          }
          onCancel={() => setStepUp(null)}
        />
      )}

      {pwOpen && (
        <PasswordModal onClose={() => setPwOpen(false)} onUnauthorized={logout} />
      )}
    </main>
  )
}

export default App
