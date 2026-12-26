import { useEffect, useState } from 'react'
import {
  ApiError,
  addShareService,
  deleteShareService,
  getShareServices,
  type ShareService,
} from './api'
import { useI18n } from './i18n'
import { resetShareServices } from './ShareLink'
import { useModalDismiss } from './useModalDismiss'
import { StepUpModal } from './StepUpModal'

type Props = {
  onClose: () => void
  onUnauthorized: () => void
}

const ENGINE_LABEL: Record<string, string> = {
  sup3rs3cret: 'sup3rS3cretMes5age',
  pwpush: 'Password Pusher',
}

/** Сервисы одноразовых ссылок: в окне конфига появляется кнопка «Ссылка». */
export function ShareServicesModal({ onClose, onUnauthorized }: Props) {
  const { t } = useI18n()
  const dismiss = useModalDismiss(onClose)
  const [services, setServices] = useState<ShareService[]>([])
  const [loading, setLoading] = useState(true)
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [allowHttp, setAllowHttp] = useState(false)
  const [pending, setPending] = useState<{ name: string; url: string; allowHttp: boolean } | null>(null)
  const plainHttp = /^\s*http:\/\//i.test(url)

  useEffect(() => {
    getShareServices()
      .then(setServices)
      .catch((err) => {
        if (err instanceof ApiError && err.status === 401) onUnauthorized()
        else setError(err instanceof Error ? t(err.message) : t('Ошибка'))
      })
      .finally(() => setLoading(false))
  }, [onUnauthorized, t])

  async function run(op: () => Promise<ShareService[]>) {
    setBusy(true)
    setError(null)
    try {
      setServices(await op())
      resetShareServices()
      return true
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onUnauthorized()
      setError(err instanceof Error ? t(err.message) : t('Ошибка'))
      return false
    } finally {
      setBusy(false)
    }
  }

  async function add(password: string) {
    if (!pending) return
    setBusy(true)
    try {
      setServices(await addShareService(pending.name, pending.url, password, pending.allowHttp))
      resetShareServices()
      setName('')
      setUrl('')
      setAllowHttp(false)
      setError(null)
      setPending(null)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onUnauthorized()
      throw err
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="modal-backdrop" onClick={dismiss}>
      <div className="card modal" onClick={(e) => e.stopPropagation()}>
        <div className="clients-head">
          <h3>{t('Ссылки на конфиги')}</h3>
          <button className="ghost" onClick={onClose}>
            {t('Закрыть')}
          </button>
        </div>
        <p className="muted small share-service-help">
          {t(
            'Панель передает конфиг в сервис одноразовых ссылок. Ссылку можно открыть один раз, а через 7 дней она истечет.',
          )}{' '}
          {t('Поддерживаются')}{' '}
          <a href="https://github.com/algolia/sup3rS3cretMes5age" target="_blank" rel="noreferrer">
            sup3rS3cretMes5age
          </a>{' '}
          {t('и')}{' '}
          <a href="https://github.com/pglombardo/PasswordPusher" target="_blank" rel="noreferrer">
            Password Pusher
          </a>.{' '}
          {t('Разверните любой из этих сервисов и укажите его адрес. В окне конфига появится кнопка «Ссылка».')}{' '}
          {t('Сервис видит конфиг целиком, вместе с ключом клиента: подключайте только сервис, которому доверяете как самой панели.')}
        </p>

        {loading ? (
          <p className="muted">{t('загрузка…')}</p>
        ) : (
          <>
            {services.length > 0 && (
              <div className="share-services">
                {services.map((s) => (
                  <div className="share-service" key={s.id}>
                    <div>
                      <b>{s.name}</b>
                      <div className="muted small mono">{s.url}</div>
                      <div className="muted small">{ENGINE_LABEL[s.engine] ?? s.engine}</div>
                      {s.insecure && (
                        <div className="form-error small">{t('Без HTTPS: конфиги идут по сети открытым текстом')}</div>
                      )}
                    </div>
                    <button
                      className="ghost danger"
                      disabled={busy}
                      onClick={() => run(() => deleteShareService(s.id))}
                    >
                      {t('Удалить')}
                    </button>
                  </div>
                ))}
              </div>
            )}

            <div className="settings-group">
              <h4>{t('Добавить сервис')}</h4>
              <label className="field">
                <span>{t('Название')}</span>
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t('Например, как группа серверов')}
                />
              </label>
              <label className="field">
                <span>URL</span>
                <input
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder="https://secret.example.com"
                />
              </label>
              {plainHttp && (
                <label className="checkbox">
                  <input
                    type="checkbox"
                    checked={allowHttp}
                    onChange={(e) => setAllowHttp(e.currentTarget.checked)}
                  />
                  {t('Разрешить адрес без HTTPS: конфиг с ключом пойдет к сервису и к получателю ссылки открытым текстом. Только для сервиса в доверенной сети.')}
                </label>
              )}
              <p className="muted small">
                {t(
                  'Если название совпадает с группой сервера, этот сервис предлагается первым для его клиентов.',
                )}
              </p>
            </div>

            {error && <p className="form-error">{t(error)}</p>}

            <div className="modal-actions">
              <button
                onClick={() => setPending({ name: name.trim(), url: url.trim(), allowHttp: plainHttp && allowHttp })}
                disabled={busy || !name.trim() || !url.trim() || (plainHttp && !allowHttp)}
              >
                {busy ? t('Проверяю…') : t('Добавить')}
              </button>
            </div>
          </>
        )}
      </div>
      {pending && <StepUpModal
        text={t('Этот сервис будет получать клиентские конфиги. Введите пароль от панели, чтобы добавить его.')}
        onSubmit={add}
        onCancel={() => setPending(null)}
      />}
    </div>
  )
}
