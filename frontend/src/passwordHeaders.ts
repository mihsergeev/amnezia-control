// Значение заголовка - только Latin-1: пароль с кириллицей fetch отклонял до
// отправки. Такой пароль уходит в percent-encoding с признаком для бэкенда.
export function passwordHeaders(password: string): Record<string, string> {
  if (/^[\x21-\x7e]*$/.test(password)) return { 'X-Confirm-Password': password }
  return { 'X-Confirm-Password': encodeURIComponent(password), 'X-Confirm-Encoding': 'percent' }
}
