import { useState } from 'react'
import { useI18n } from './i18n'
import { daysFromNowIso } from './expiryDate'

// ISO → значение для <input type="datetime-local"> в локальной зоне.
function isoToLocalInput(iso: string): string {
  const d = new Date(iso)
  const off = d.getTimezoneOffset() * 60_000
  return new Date(d.getTime() - off).toISOString().slice(0, 16)
}

function localInputToIso(local: string): string | null {
  if (!local) return null
  const ms = new Date(local).getTime()
  if (Number.isNaN(ms)) return null
  return new Date(ms).toISOString()
}

// An empty or past custom date must not save as "no term" or revoke at once.
function customOk(local: string): boolean {
  const iso = localInputToIso(local)
  return iso !== null && new Date(iso).getTime() > Date.now()
}

type SelectMode = 'none' | '7' | '30' | '90' | 'custom'

// Выпадающий выбор срока для форм выдачи и инлайн-редактирования.
export function ExpirySelect({
  value,
  onChange,
  autoFocus,
  onValid,
}: {
  value: string | null
  onChange: (iso: string | null) => void
  autoFocus?: boolean
  onValid?: (ok: boolean) => void
}) {
  const { t } = useI18n()
  const [mode, setMode] = useState<SelectMode>(value ? 'custom' : 'none')
  const [custom, setCustom] = useState<string>(
    value ? isoToLocalInput(value) : '',
  )

  function pick(next: SelectMode) {
    setMode(next)
    onValid?.(next !== 'custom' || customOk(custom))
    if (next === 'none') onChange(null)
    else if (next === 'custom') onChange(localInputToIso(custom))
    else onChange(daysFromNowIso(Number(next)))
  }

  return (
    <span className="expiry-select">
      <select
        autoFocus={autoFocus}
        value={mode}
        onChange={(e) => pick(e.target.value as SelectMode)}
      >
        <option value="none">{t('Бессрочно')}</option>
        <option value="7">{t('7 дней')}</option>
        <option value="30">{t('30 дней')}</option>
        <option value="90">{t('90 дней')}</option>
        <option value="custom">{t('Своя дата…')}</option>
      </select>
      {mode === 'custom' && (
        <input
          type="datetime-local"
          required
          min={isoToLocalInput(new Date().toISOString())}
          value={custom}
          onChange={(e) => {
            setCustom(e.target.value)
            onValid?.(customOk(e.target.value))
            onChange(localInputToIso(e.target.value))
          }}
        />
      )}
    </span>
  )
}

// Классификация срока для окраски бейджа.
function classify(iso: string): { kind: 'expired' | 'soon' | 'ok'; days: number } {
  const days = Math.ceil((new Date(iso).getTime() - Date.now()) / 86_400_000)
  if (days <= 0) return { kind: 'expired', days }
  if (days <= 3) return { kind: 'soon', days }
  return { kind: 'ok', days }
}

// Ячейка «срок» в таблице клиентов: бейдж + инлайн-редактирование.
export function ExpiryCell({
  value,
  onSave,
  disabled,
}: {
  value: string | null | undefined
  /** false - не сохранилось: редактор остается открытым */
  onSave: (iso: string | null) => Promise<boolean | void> | boolean | void
  disabled?: boolean
}) {
  const { t, lang } = useI18n()
  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState<string | null>(value ?? null)
  const [saving, setSaving] = useState(false)
  const [valid, setValid] = useState(true)

  async function save() {
    setSaving(true)
    try {
      if ((await onSave(draft)) !== false) setEditing(false)
    } finally {
      setSaving(false)
    }
  }

  if (editing) {
    return (
      <span className="expiry-edit">
        <ExpirySelect value={draft} onChange={setDraft} onValid={setValid} autoFocus />
        <button className="ghost" disabled={saving || !valid} onClick={save}>
          {saving ? '…' : t('Сохранить')}
        </button>
        <button
          className="ghost"
          disabled={saving}
          onClick={() => {
            setDraft(value ?? null)
            setEditing(false)
          }}
        >
          {t('Отмена')}
        </button>
      </span>
    )
  }

  const start = () => {
    if (disabled) return
    setDraft(value ?? null)
    setValid(true)
    setEditing(true)
  }

  if (!value) {
    return (
      <button className="expiry-badge expiry-none" onClick={start} title={t('Задать срок')}>
        ∞
      </button>
    )
  }

  const { kind } = classify(value)
  const date = new Date(value).toLocaleDateString(lang === 'en' ? 'en-GB' : 'ru-RU', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
  })
  const label = kind === 'expired' ? t('истёк') : t('до {date}', { date })

  return (
    <button
      className={`expiry-badge expiry-${kind}`}
      onClick={start}
      title={t('Изменить срок')}
    >
      {label}
    </button>
  )
}
