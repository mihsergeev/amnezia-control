import { useI18n } from './i18n'
import { keyFileType } from './sshAccess'

/** Отпечаток ключа SSH, который сверяют перед отправкой пароля на новый сервер. */
export function HostKeyPrompt({ fingerprint, keyType }: { fingerprint: string; keyType: string }) {
  const { t } = useI18n()
  return (
    <div className="bootstrap-block" role="status">
      <p>{t('Сервер добавлен. Перед отправкой пароля сверьте ключ SSH сервера:')}</p>
      <p className="mono">{fingerprint} ({keyType})</p>
      <p className="muted small">
        {t('На самом сервере (консоль хостера или уже открытая сессия) выполните')}{' '}
        <span className="mono">ssh-keygen -lf /etc/ssh/ssh_host_{keyFileType(keyType)}_key.pub</span>.{' '}
        {t('Отпечатки должны совпасть. Пароль уйдет только серверу с этим ключом.')}
      </p>
    </div>
  )
}
