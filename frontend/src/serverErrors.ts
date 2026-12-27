import { getLang, translate } from './i18n'

// Тексты ошибок бэкенда с подставленными значениями: по словарю EN их не найти.
// Пара: русский шаблон, английский шаблон.
const TEMPLATES: [string, string][] = [
  ['Ошибка SSH: {error}', 'SSH error: {error}'],
  ['Не удалось запросить Docker Hub: {error}', 'Could not query Docker Hub: {error}'],
  ['Сервер не ответил: {error}', 'The server did not respond: {error}'],
  ['Не удалось получить ключ сервера: {error}', 'Could not get the server key: {error}'],
  ['Промежуточный доступ подготовлен, но вход на целевой сервер не подтвержден: {error}', 'The jump access is ready, but signing in to the target server was not confirmed: {error}'],
  ['Ключ сервера ({fingerprint}) не совпадает с подтвержденным отпечатком. Пароль не отправлен. Проверьте сервер и повторите', 'The server key ({fingerprint}) does not match the confirmed fingerprint. The password was not sent. Check the server and try again'],
  ['Ключ установлен, но вход по нему не подтвержден: {error}', 'The key is installed, but signing in with it was not confirmed: {error}'],
  ['Фактический источник SSH {actual} не входит в разрешенный список: {sources}', 'The actual SSH source {actual} is not in the allowed list: {sources}'],
  ['Цель видит источник SSH {source}, ожидается {allowed}. Укажите его в расширенных настройках', 'The target sees SSH source {source}, expected {allowed}. Specify it in the advanced settings'],
  ['Настройка SSH не завершена ({state}): {error}', 'SSH setup is not finished ({state}): {error}'],
  ['SSH-подготовка не подтверждена: {output}', 'SSH preparation was not confirmed: {output}'],
  ['Пароль длиннее {n} байт: такой длины не учитывает bcrypt. Сократите его (буква кириллицы занимает 2 байта)', 'The password is longer than {n} bytes, which bcrypt does not take into account. Shorten it (a Cyrillic letter takes 2 bytes)'],
  ['неверный адрес сервера в строке {n}', 'invalid server address on line {n}'],
  ['недопустимое имя SSH-пользователя в строке {n}', 'invalid SSH username on line {n}'],
  ['«{name}» не на связи: проверьте сервер и повторите', '"{name}" is offline: check the server and try again'],
  ['На выходе заняты все порты для VLESS ({ports})', 'All VLESS ports on the exit are busy ({ports})'],
  ['Разобрать не удалось: {errors}', 'Could not dismantle: {errors}'],
  ['бэкап не записан: {problems}', 'the backup was not written: {problems}'],
  ['в архиве недопустимое имя SSH-пользователя: {user}', 'invalid SSH username in the archive: {user}'],
  ['Не удалось полностью вернуть файлы. Проверьте каталог {path} перед повтором.', 'Could not restore all files. Check the directory {path} before trying again.'],
  ['версия формата {version} не поддерживается (панель понимает {supported})', 'format version {version} is not supported (the panel understands {supported})'],
  ['недопустимое имя SSH-пользователя в файле: {user}', 'invalid SSH username in the file: {user}'],
  ['Сервер {host}:{port} уже есть в панели («{name}»). Удалите его или загружайте файл в другую панель.', 'Server {host}:{port} is already in the panel ("{name}"). Remove it or upload the file to another panel.'],
  ['не удалось загрузить таблицу {table} из файла', 'could not load table {table} from the file'],
  ['не удалось записать {path}: {error}', 'could not write {path}: {error}'],
  ['команда завершилась с кодом {code}', 'the command exited with code {code}'],
  ['Не удалось прочитать данные AmneziaWG (код {code})', 'Could not read the AmneziaWG data (code {code})'],
  ['адрес {ip} занят клиентом «{name}», возобновить нельзя: перевыпустите конфиг', 'address {ip} is used by client "{name}", so it cannot be resumed: reissue the config'],
  ['Результат изменения настроек неизвестен; требуется восстановление операции {id}', 'The result of the settings change is unknown; operation {id} has to be recovered'],
  ['Результат изменения неизвестен. Резервная копия сохранена; повторный запрос выполнит восстановление операции {id}', 'The result of the change is unknown. The backup is kept; repeating the request will recover operation {id}'],
  ['Порт {port} внутри контейнера занят Cloak или Shadowsocks', 'Port {port} inside the container is used by Cloak or Shadowsocks'],
  ['Контейнер {container} не удалился: {error}', 'Container {container} was not removed: {error}'],
  ['сервис ответил {status}', 'the service responded with {status}'],
  ['Цель REALITY не прошла проверку TLS 1.3 и HTTP/2 для SNI {name}', 'The REALITY target failed the TLS 1.3 and HTTP/2 check for SNI {name}'],
]

// Английские тексты схем и pydantic -> русские
const FROM_ENGLISH: [string, string][] = [
  ['Enter a DNS name without a scheme, wildcard or port for SNI', 'Для SNI укажите DNS-имя без схемы, маски и порта'],
  ['Enter a domain, IPv4 address or [IPv6 address], with an optional port from 1 to 65535', 'Укажите домен, адрес IPv4 или [адрес IPv6], при необходимости с портом от 1 до 65535'],
  ['Dest cannot use the port reserved for Xray statistics', 'Dest не может использовать порт, занятый статистикой Xray'],
  ['Enter an SNI domain when Dest is an IP address', 'Если Dest указан IP-адресом, задайте домен SNI'],
  ['Both SNI and Dest are required', 'Нужно заполнить и SNI, и Dest'],
  ['Enter an IPv4 or IPv6 address without a port or zone', 'Укажите адрес IPv4 или IPv6 без порта и зоны'],
  ['Enter a routable unicast address of the selected family', 'Укажите маршрутизируемый адрес выбранного семейства'],
  ['Explicit interserver endpoints require IPv6 mode and IPv6 addresses', 'Адреса узлов вручную задаются только в режиме IPv6 и должны быть адресами IPv6'],
  ['Enter a public unicast IPv4 source address', 'Укажите публичный адрес IPv4 источника'],
  ['Expected a supported two-letter country code', 'Такого двухбуквенного кода страны нет в списке поддерживаемых'],
  ['Expected a supported two-letter country code or an empty string', 'Укажите поддерживаемый двухбуквенный код страны или оставьте поле пустым'],
  ['Control characters are not allowed in display labels', 'В названии группы и устройства нельзя использовать управляющие символы'],
  ['String should have at most {n} characters', 'Не больше {n} символов'],
  ['String should have at least {n} character', 'Не меньше {n} символов'],
  ['String should have at least {n} characters', 'Не меньше {n} символов'],
  ['String should match pattern \'^[A-Za-z_][A-Za-z0-9_-]*$\'', 'Имя пользователя SSH: латинские буквы, цифры, дефис и подчеркивание, первой идет буква или подчеркивание'],
  ['Input should be less than or equal to {n}', 'Значение должно быть не больше {n}'],
  ['Input should be greater than or equal to {n}', 'Значение должно быть не меньше {n}'],
  ['Input should be a valid integer, unable to parse string as an integer', 'Нужно целое число'],
  ['List should have at most {n} items after validation, not {m}', 'Не больше {n} записей за раз, выбрано {m}'],
]

type Rule = { pattern: RegExp; names: string[]; text: string }

function rules(pairs: [string, string][]): Rule[] {
  return pairs.map(([from, text]) => {
    const names: string[] = []
    const source = from.split(/(\{\w+\})/).map((part) => {
      const name = /^\{(\w+)\}$/.exec(part)?.[1]
      if (!name) return part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      names.push(name)
      return '(.+?)'
    }).join('')
    return { pattern: new RegExp(`^${source}$`, 's'), names, text }
  })
}

const toEnglish = rules(TEMPLATES)
const toRussian = rules(FROM_ENGLISH)

/** Ошибка сервера на языке интерфейса; незнакомый текст остается как есть. */
export function serverMessage(message: string): string {
  const own = translate(message)
  if (own !== message) return own
  for (const { pattern, names, text } of getLang() === 'en' ? toEnglish : toRussian) {
    const found = pattern.exec(message)
    if (found) return names.reduce((out, name, i) => out.replace(`{${name}}`, () => found[i + 1]), text)
  }
  return message
}
