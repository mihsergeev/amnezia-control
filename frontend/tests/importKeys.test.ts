import assert from 'node:assert/strict'
import test from 'node:test'
import { hostKeyId, keyFiles, shownKeys } from '../src/importKeys.ts'

const key = { host: '192.0.2.1', port: 22, known: false, fingerprint: 'SHA256:a', key_type: 'ssh-ed25519', error: '' }

test('every server that presented a key waits for confirmation, a pinned one too', () => {
  const silent = { ...key, host: '192.0.2.2', fingerprint: '', error: 'x' }
  const known = { ...key, host: '192.0.2.3', known: true }
  assert.deepEqual(shownKeys([key, silent, known]), [key, known])
})

test('the command is shown for every key type in the list', () => {
  const rsa = { ...key, key_type: 'rsa-sha2-512' }
  assert.deepEqual(keyFiles([key, key, rsa]), ['/etc/ssh/ssh_host_ed25519_key.pub', '/etc/ssh/ssh_host_rsa_key.pub'])
  assert.deepEqual(keyFiles([]), ['/etc/ssh/ssh_host_ed25519_key.pub'])
})

test('the same host on two ports is two entries', () => {
  assert.notEqual(hostKeyId(key), hostKeyId({ ...key, port: 2222 }))
  assert.equal(hostKeyId({ host: '2001:db8::1', port: 22 }), '[2001:db8::1]:22')
})
