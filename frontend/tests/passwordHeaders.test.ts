import assert from 'node:assert/strict'
import { test } from 'node:test'
import { passwordHeaders } from '../src/passwordHeaders.ts'

test('sends plain ASCII passwords as before', () => {
  assert.deepEqual(passwordHeaders('Abc%20+1'), { 'X-Confirm-Password': 'Abc%20+1' })
})

test('encodes passwords that a header cannot carry', () => {
  for (const password of ['Пароль 1', 'ключ', ' lead', 'é', 'emoji 🔑']) {
    const headers = new Headers(passwordHeaders(password))
    assert.equal(headers.get('X-Confirm-Encoding'), 'percent')
    assert.equal(decodeURIComponent(headers.get('X-Confirm-Password') ?? ''), password)
  }
})
