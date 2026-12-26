import { useState } from 'react'
import { api, ApiError, type ImportResult } from './api'
import { useI18n } from './i18n'
import { hostKeyId, keyFiles, shownKeys, type ImportHostKey } from './importKeys'
import { useModalDismiss } from './useModalDismiss'

type Props = {
  onClose: () => void
  onDone: () => void
  onUnauthorized: () => void
}

type Tab = 'amnezia' | 'bulk'

export function ImportModal({ onClose, onDone, onUnauthorized }: Props) {
  const { t } = useI18n()
  const dismiss = useModalDismiss(onClose)
  const [tab, setTab] = useState<Tab>('amnezia')
  const [amneziaText, setAmneziaText] = useState('')
  const [bulkText, setBulkText] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [keys, setKeys] = useState<ImportHostKey[] | null>(null)
  const [trusted, setTrusted] = useState<Set<string>>(new Set())
  const [results, setResults] = useState<ImportResult[] | null>(null)

  function importMore() {
    setResults(null)
    setKeys(null)
    setError(null)
    setAmneziaText('')
    setBulkText('')
  }

  function handleError(err: unknown) {
    if (err instanceof ApiError && err.status === 401) {
      onUnauthorized()
      return
    }
    setError(err instanceof Error ? t(err.message) : t('Неизвестная ошибка'))
  }

  function source(): { links: string[] } | { text: string } {
    if (tab === 'bulk') return { text: bulkText }
    return { links: amneziaText.split('\n').map((l) => l.trim()).filter(Boolean) }
  }

  // Пароль уходит только серверу, чей отпечаток подтвердил человек: сначала
  // показываем ключи, импорт идет вторым шагом. Уже закрепленный ключ тоже
  // показываем: фоновая проверка могла запомнить его сама
  async function fetchKeys() {
    setBusy(true)
    setError(null)
    try {
      const found = await api<ImportHostKey[]>('/api/import/host-keys', {
        method: 'POST',
        body: JSON.stringify(source()),
      })
      if (found.length) {
        setTrusted(new Set())
        setKeys(found)
      } else await runImport([])
    } catch (err) {
      handleError(err)
    } finally {
      setBusy(false)
    }
  }

  async function runImport(confirmed: ImportHostKey[]) {
    setBusy(true)
    setError(null)
    try {
      const res = await api<{ results: ImportResult[] }>(tab === 'bulk' ? '/api/import/bulk' : '/api/import/amnezia', {
        method: 'POST',
        body: JSON.stringify({
          ...source(),
          host_keys: confirmed.map(({ host, port, fingerprint }) => ({ host, port, fingerprint })),
        }),
      })
      setResults(res.results)
      onDone()
    } catch (err) {
      handleError(err)
    } finally {
      setBusy(false)
    }
  }

  function toggle(id: string) {
    setTrusted((prev) => {
      const next = new Set(prev)
      if (!next.delete(id)) next.add(id)
      return next
    })
  }

  const pending = shownKeys(keys ?? [])

  return (
    <div className="modal-backdrop" onClick={dismiss}>
      <div className="card modal modal-wide" onClick={(e) => e.stopPropagation()}>
        <div className="clients-head">
          <h3>{t('Импорт серверов')}</h3>
          <button className="ghost" onClick={onClose}>
            {t('Закрыть')}
          </button>
        </div>

        {error && <p className="form-error">{t(error)}</p>}

        {results ? (
          // После импорта форма скрывается: показываем только результат и явный
          // primary «Готово» (закрыть) вместо оставшейся кнопки «Импортировать».
          <>
            <div className="import-results">
              <h4>{t('Результат')}</h4>
              {results.map((r, i) => (
                <div key={i} className="import-row">
                  <span className={`dot ${r.ok ? 'dot-ok' : 'dot-fail'}`} />
                  <span className="import-host mono">{r.host}</span>
                  <span className={r.ok ? 'muted small' : 'form-error'}>
                    {t(r.message)}
                  </span>
                </div>
              ))}
            </div>
            <div className="modal-actions">
              <button className="ghost" onClick={importMore}>
                {t('Импортировать ещё')}
              </button>
              <button onClick={onClose}>{t('Готово')}</button>
            </div>
          </>
        ) : keys ? (
          <>
            <p>
              {t(
                'Сверьте ключи SSH перед отправкой паролей. Отметьте серверы, у которых отпечаток совпал. Остальные добавятся без автонастройки, их пароли не отправляются.',
              )}
            </p>
            <p className="muted small">
              {t('На самом сервере (консоль хостера или уже открытая сессия) выполните')}{' '}
              {keyFiles(keys).map((file) => (
                <span key={file} className="mono import-key-command">
                  ssh-keygen -lf {file}
                </span>
              ))}
            </p>
            <div className="import-results">
              {keys.map((k) => {
                const id = hostKeyId(k)
                return (
                  <label key={id} className="checkbox import-key">
                    <input
                      type="checkbox"
                      checked={trusted.has(id)}
                      disabled={busy || !k.fingerprint}
                      onChange={() => toggle(id)}
                    />
                    <span className="import-key-text">
                      <span className="mono">{id}</span>
                      {k.fingerprint ? (
                        <span className="mono small">
                          {k.fingerprint} ({k.key_type})
                        </span>
                      ) : (
                        <span className="form-error">{t(k.error)}</span>
                      )}
                      {k.known && <span className="muted small">{t('ключ уже закреплен в панели')}</span>}
                    </span>
                  </label>
                )
              })}
            </div>
            <div className="modal-actions import-key-actions">
              <button className="ghost" disabled={busy} onClick={() => setKeys(null)}>
                {t('Назад')}
              </button>
              {pending.length > 1 && (
                <button
                  className="ghost"
                  disabled={busy}
                  onClick={() => setTrusted(new Set(pending.map(hostKeyId)))}
                >
                  {t('Отметить все')}
                </button>
              )}
              <button disabled={busy} onClick={() => void runImport(pending.filter((k) => trusted.has(hostKeyId(k))))}>
                {busy ? t('Импорт…') : t('Импортировать с отмеченными ключами')}
              </button>
            </div>
          </>
        ) : (
          <>
            <div className="tabs">
              <button
                className={tab === 'amnezia' ? 'tab tab-active' : 'tab'}
                onClick={() => setTab('amnezia')}
              >
                {t('Из Amnezia (vpn://)')}
              </button>
              <button
                className={tab === 'bulk' ? 'tab tab-active' : 'tab'}
                onClick={() => setTab('bulk')}
              >
                {t('Списком')}
              </button>
            </div>

            {tab === 'amnezia' ? (
              <>
                <p className="muted small">
                  {t('В клиенте Amnezia: на сервере «Поделиться» → ')}
                  <b>{t('Полный доступ')}</b>
                  {t(' → скопируйте ссылку ')}
                  <span className="mono">vpn://…</span>
                  {t(
                    ' и вставьте сюда (можно несколько, по одной в строке). Панель извлечёт адрес и SSH-доступ и сама настроит сервер.',
                  )}
                </p>
                <textarea
                  className="import-area"
                  placeholder="vpn://..."
                  value={amneziaText}
                  onChange={(e) => setAmneziaText(e.target.value)}
                  rows={5}
                />
                <div className="modal-actions">
                  <button onClick={() => void fetchKeys()} disabled={busy || !amneziaText.trim()}>
                    {busy ? t('Проверяю ключи серверов…') : t('Импортировать')}
                  </button>
                </div>
              </>
            ) : (
              <>
                <p className="muted small">
                  {t('По одной строке на сервер: ')}
                  <span className="mono">{t('хост[:порт] пользователь пароль')}</span>
                  {t(
                    '. Пароль нужен для автонастройки; без него сервер добавится, но ключ поставите скриптом. Пример:',
                  )}
                </p>
                <pre className="script-box">
                  203.0.113.10 root MyPass123{'\n'}198.51.100.7:2222 acontrol Pass456
                </pre>
                <textarea
                  className="import-area"
                  placeholder={t('хост[:порт] пользователь пароль')}
                  value={bulkText}
                  onChange={(e) => setBulkText(e.target.value)}
                  rows={5}
                />
                <div className="modal-actions">
                  <button onClick={() => void fetchKeys()} disabled={busy || !bulkText.trim()}>
                    {busy ? t('Проверяю ключи серверов…') : t('Импортировать')}
                  </button>
                </div>
              </>
            )}
          </>
        )}
      </div>
    </div>
  )
}
