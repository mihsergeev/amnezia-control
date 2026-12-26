import { keyFileType } from './sshAccess.ts'

export type ImportHostKey = {
  host: string
  port: number
  known: boolean
  fingerprint: string
  key_type: string
  error: string
}

export function hostKeyId({ host, port }: Pick<ImportHostKey, 'host' | 'port'>): string {
  return `${host.includes(':') ? `[${host}]` : host}:${port}`
}

// Серверы, чей ключ может сверить человек. Ни один не отмечен заранее.
export function shownKeys(keys: ImportHostKey[]): ImportHostKey[] {
  return keys.filter((k) => k.fingerprint)
}

// Файлы ключей для сверки: у серверов в списке они бывают разных типов
export function keyFiles(keys: ImportHostKey[]): string[] {
  const types = shownKeys(keys).map((k) => keyFileType(k.key_type))
  return [...new Set(types.length ? types : ['ed25519'])].map((type) => `/etc/ssh/ssh_host_${type}_key.pub`)
}
