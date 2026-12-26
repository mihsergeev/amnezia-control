import { useCallback, useEffect, useState } from 'react'
import {
  ApiError,
  listVpnServers,
  createApiKey,
  listApiKeys,
  revokeApiKey,
  updateApiKey,
  type ApiKey,
  type Server,
} from './api'
import { copyText } from './clipboard'
import { useI18n } from './i18n'
import { StepUpModal } from './StepUpModal'

type Props = { onUnauthorized: () => void }

export function ApiKeysPage({ onUnauthorized }: Props) {
  const { t, lang } = useI18n()
  const [items, setItems] = useState<ApiKey[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [keyScope, setKeyScope] = useState<NonNullable<ApiKey['scope']>>('clients')
  const [creating, setCreating] = useState(false)
  // Полный ключ существует только здесь и только до перезагрузки страницы —
  // на бэкенде лежит лишь хэш, повторно показать его невозможно.
  const [fresh, setFresh] = useState<{ name: string; key: string } | null>(null)
  const [copied, setCopied] = useState(false)
  const [servers, setServers] = useState<Server[]>([])
  // правка ограничений ключа: срок и серверы задаются после выпуска, в списке
  const [editing, setEditing] = useState<{
    id: number
    date: string
    ids: number[]
    all: boolean
  } | null>(null)
  // выпуск и изменение ключа - после повторного ввода пароля
  const [stepUp, setStepUp] = useState<'create' | 'edit' | null>(null)

  const load = useCallback(async () => {
    try {
      setItems(await listApiKeys())
      setError(null)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return onUnauthorized()
      setError(t('не удалось загрузить ключи'))
    }
  }, [onUnauthorized, t])

  useEffect(() => {
    void load()
  }, [load])

  useEffect(() => {
    listVpnServers()
      .then(setServers)
      .catch(() => setServers([]))
  }, [])

  function startEdit(k: ApiKey) {
    setEditing({
      id: k.id,
      date: k.expires_at ? k.expires_at.slice(0, 10) : '',
      ids: k.server_ids,
      all: k.server_ids.length === 0,
    })
  }

  // ошибку степ-апа (неверный пароль, код) показывает окно подтверждения
  async function saveEdit(password: string) {
    if (!editing) return
    try {
      // срок до конца выбранного дня по UTC
      const exp = editing.date ? `${editing.date}T23:59:59+00:00` : null
      await updateApiKey(editing.id, exp, editing.ids, editing.all, password)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return onUnauthorized()
      throw err instanceof ApiError ? err : new Error(t('не удалось сохранить ключ'))
    }
    setStepUp(null)
    setEditing(null)
    await load()
  }

  function scope(k: ApiKey) {
    if (!k.server_ids.length) return t('все серверы')
    const names = new Map(servers.map((s) => [s.id, s.name]))
    return k.server_ids.map((id) => names.get(id) ?? `#${id}`).join(', ')
  }

  function expired(k: ApiKey) {
    return !!k.expires_at && new Date(k.expires_at).getTime() <= Date.now()
  }

  function create() {
    if (!name.trim() || creating) return
    setStepUp('create')
  }

  async function doCreate(password: string) {
    setCreating(true)
    try {
      const created = await createApiKey(name.trim(), password, keyScope)
      setStepUp(null)
      setFresh({ name: created.name, key: created.key })
      setCopied(false)
      setName('')
      await load()
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return onUnauthorized()
      throw err instanceof ApiError ? err : new Error(t('не удалось создать ключ'))
    } finally {
      setCreating(false)
    }
  }

  async function revoke(item: ApiKey) {
    if (!confirm(t('Отозвать ключ «{name}»? Интеграция сразу перестанет работать.', { name: item.name }))) {
      return
    }
    try {
      await revokeApiKey(item.id)
      await load()
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return onUnauthorized()
      setError(t('не удалось отозвать ключ'))
    }
  }

  function fmt(iso: string | null) {
    if (!iso) return '—'
    return new Date(iso).toLocaleString(lang === 'en' ? 'en-GB' : 'ru-RU', {
      dateStyle: 'medium',
      timeStyle: 'short',
    })
  }

  return (
    <section>
      <div className="page-head">
        <h2>{t('API-ключи')}</h2>
        <div className="page-head-actions">
          <a className="ghost" href="/api/docs" target="_blank" rel="noreferrer">
            {t('Документация API')}
          </a>
          <button className="ghost" onClick={load}>
            {t('Обновить')}
          </button>
        </div>
      </div>

      <div className="card">
        <p className="muted">
          {t(
            'Ключи для клиентских операций работают через /api/v1: выдают и отзывают клиентов AmneziaWG, читают конфиги и список серверов.',
          )}
        </p>
        <p className="muted small">
          {t('Ключ для клиентских операций видит приватные конфиги. Ключ «Только статистика» читает метрики и трафик. Срок и серверы задаются кнопкой «Изменить».')}
        </p>
        <p className="muted small">
          {t('Передавайте ключ в заголовке X-API-Key.')}
        </p>
      </div>

      {error && <p className="form-error">{t(error)}</p>}

      {fresh && (
        <div className="card">
          <h3>{t('Ключ создан')}</h3>
          <p className="form-error">
            {t('Скопируйте его сейчас — панель хранит только хэш и показать ключ повторно не сможет.')}
          </p>
          <div className="key-reveal">
            <code className="mono">{fresh.key}</code>
            <button
              onClick={() => {
                // по http navigator.clipboard недоступен, copyText падает на execCommand
                void copyText(fresh.key).then((ok) => {
                  setCopied(ok)
                  if (!ok) setError(t('Не удалось скопировать, выделите ключ и скопируйте вручную'))
                })
              }}
            >
              {copied ? t('Скопировано ✓') : t('Копировать')}
            </button>
          </div>
          <button className="ghost" onClick={() => setFresh(null)}>
            {t('Я сохранил ключ')}
          </button>
        </div>
      )}

      <div className="card">
        <h3>{t('Новый ключ')}</h3>
        <div className="row">
          <input
            value={name}
            maxLength={120}
            placeholder={t('Кому выдан (напр. billing-panel)')}
            onChange={(e) => setName(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void create()}
          />
          <select
            aria-label={t('Назначение ключа')}
            value={keyScope}
            onChange={(e) => setKeyScope(e.target.value === 'stats' ? 'stats' : 'clients')}
          >
            <option value="clients">{t('Клиентские операции')}</option>
            <option value="stats">{t('Только статистика')}</option>
          </select>
          <button onClick={create} disabled={!name.trim() || creating}>
            {creating ? t('Создаю…') : t('Создать ключ')}
          </button>
        </div>
      </div>

      {items === null ? (
        <p className="muted">{t('загрузка…')}</p>
      ) : items.length === 0 ? (
        <div className="card">
          <p className="muted">{t('Ключей пока нет.')}</p>
        </div>
      ) : (
        <div className="table-card">
          <table>
            <thead>
              <tr>
                <th>{t('Название')}</th>
                <th>{t('Ключ')}</th>
                <th>{t('Создан')}</th>
                <th>{t('Последнее использование')}</th>
                <th>{t('Серверы')}</th>
                <th>{t('Действует до')}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {items.map((k) => (
                <tr key={k.id} className={k.revoked ? 'row-muted' : undefined}>
                  <td>
                    {k.name}
                    <div className="muted small">
                      {k.scope === 'stats' ? t('Только статистика') : t('Клиентские операции')}
                    </div>
                  </td>
                  <td className="mono muted">ack_{k.prefix}_…</td>
                  <td className="muted small">{fmt(k.created_at)}</td>
                  <td className="muted small">
                    {k.last_used_at ? fmt(k.last_used_at) : t('не использовался')}
                  </td>
                  {editing?.id === k.id ? (
                    <>
                      <td className="small">
                        <label className="apikey-server">
                          <input
                            type="checkbox"
                            checked={editing.all}
                            onChange={(e) => setEditing({ ...editing, all: e.target.checked })}
                          />{' '}
                          <b>{t('все серверы')}</b>
                        </label>
                        {!editing.all && servers.map((s) => (
                          <label key={s.id} className="apikey-server">
                            <input
                              type="checkbox"
                              checked={editing.ids.includes(s.id)}
                              onChange={(e) =>
                                setEditing({
                                  ...editing,
                                  ids: e.target.checked
                                    ? [...editing.ids, s.id]
                                    : editing.ids.filter((x) => x !== s.id),
                                })
                              }
                            />{' '}
                            {s.name}
                          </label>
                        ))}
                        {!editing.all && !editing.ids.length && (
                          <span className="form-error">{t('отметьте хотя бы один сервер')}</span>
                        )}
                      </td>
                      <td className="small">
                        <input
                          type="date"
                          value={editing.date}
                          onChange={(e) => setEditing({ ...editing, date: e.target.value })}
                        />
                        <div className="muted">{t('пусто = бессрочно')}</div>
                      </td>
                      <td>
                        <button
                          disabled={!editing.all && !editing.ids.length}
                          onClick={() => setStepUp('edit')}
                        >
                          {t('Сохранить')}
                        </button>{' '}
                        <button className="ghost" onClick={() => setEditing(null)}>
                          {t('Отмена')}
                        </button>
                      </td>
                    </>
                  ) : (
                    <>
                      <td className="muted small">{scope(k)}</td>
                      <td className={expired(k) ? 'small form-error' : 'muted small'}>
                        {k.expires_at
                          ? expired(k)
                            ? t('истек {date}', { date: fmt(k.expires_at) })
                            : fmt(k.expires_at)
                          : t('бессрочно')}
                      </td>
                      <td>
                        {k.revoked ? (
                          <span className="muted small">{t('отозван')}</span>
                        ) : (
                          <>
                            <button className="ghost" onClick={() => startEdit(k)}>
                              {t('Изменить')}
                            </button>{' '}
                            <button className="ghost danger" onClick={() => revoke(k)}>
                              {t('Отозвать')}
                            </button>
                          </>
                        )}
                      </td>
                    </>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {stepUp && (
        <StepUpModal
          text={
            stepUp === 'create'
              ? t('Ключ действует, пока его не отзовут, и видит приватные конфиги клиентов. Введите пароль от панели, чтобы выпустить его.')
              : t('Изменение серверов и срока API-ключа. Введите пароль от панели.')
          }
          onSubmit={(pw) => (stepUp === 'create' ? doCreate(pw) : saveEdit(pw))}
          onCancel={() => setStepUp(null)}
        />
      )}
    </section>
  )
}
