// This entry point is independent of the panel and its authentication state.
let token = /^#([A-Za-z0-9_-]{43})$/.exec(window.location.hash)?.[1] ?? ''
window.history.replaceState(null, '', window.location.pathname)

const text = navigator.language.toLowerCase().startsWith('ru') ? {
  lang: 'ru',
  title: 'Диагностика подключения',
  ready: 'Включите VPN на этом устройстве и нажмите кнопку.',
  confirm: 'Проверить подключение',
  sending: 'Отправляем запрос…',
  sent: 'Запрос принят. Результат появится у администратора.',
  unavailable: 'Ссылка недействительна, уже использована или истекла. Попросите администратора прислать новую.',
  busy: 'Проверка ещё готовится. Нажмите кнопку снова через несколько секунд.',
  retry: 'Не удалось отправить запрос. Проверьте подключение и нажмите кнопку снова.',
} : {
  lang: 'en',
  title: 'Connection diagnostics',
  ready: 'Turn on the VPN on this device and press the button.',
  confirm: 'Check connection',
  sending: 'Sending the request…',
  sent: 'Request received. The administrator will see the result.',
  unavailable: 'This link is invalid, has already been used, or has expired. Ask the administrator for a new one.',
  busy: 'The check is still getting ready. Press the button again in a few seconds.',
  retry: 'The request could not be sent. Check your connection and press the button again.',
}

document.documentElement.lang = text.lang
document.title = text.title
document.querySelector('h1')!.textContent = text.title
const status = document.querySelector('#status')!
const button = document.querySelector('button')!
status.textContent = token ? text.ready : text.unavailable
button.textContent = text.confirm
button.hidden = !token
window.addEventListener('pagehide', () => {
  token = ''
  button.hidden = true
  status.textContent = text.unavailable
})

button.addEventListener('click', async (event) => {
  if (!event.isTrusted || !token || button.disabled) return
  button.disabled = true
  status.textContent = text.sending
  const controller = new AbortController()
  const timer = window.setTimeout(() => controller.abort(), 8000)
  try {
    const response = await fetch('/api/client-diagnostics/observe', {
      method: 'POST',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      cache: 'no-store',
      redirect: 'error',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
      signal: controller.signal,
    })
    if (!token) return
    if (response.status === 204 || response.status === 404 || response.status === 410) {
      token = ''
      button.hidden = true
      status.textContent = response.status === 204 ? text.sent : text.unavailable
    } else {
      status.textContent = response.status === 409 || response.status === 429 ? text.busy : text.retry
    }
  } catch {
    if (token) status.textContent = text.retry
  } finally {
    window.clearTimeout(timer)
    button.disabled = false
  }
})

export {}
