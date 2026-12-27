import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { after, before, test } from 'node:test'
import { createServer, type ViteDevServer } from 'vite'

let vite: ViteDevServer
const load = async (lang: string) => {
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true, value: { getItem: () => lang, setItem() {}, removeItem() {} },
  })
  vite.moduleGraph.invalidateAll()
  const { serverMessage } = await vite.ssrLoadModule('/src/serverErrors.ts')
  return serverMessage as (text: string) => string
}

before(async () => {
  vite = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom', logLevel: 'error' })
})
after(() => vite.close())

test('translates server errors with values into English', async () => {
  const say = await load('en')
  assert.equal(say('Ошибка SSH: no $& route'), 'SSH error: no $& route')
  assert.equal(say('Неверный пароль'), 'Wrong password')
  assert.equal(say('незнакомая ошибка'), 'незнакомая ошибка')
})

test('translates schema errors into Russian', async () => {
  const say = await load('ru')
  assert.equal(say('String should have at most 128 characters'), 'Не больше 128 символов')
  assert.equal(say('Ошибка SSH: x'), 'Ошибка SSH: x')
})

test('every audit action has a label', () => {
  const labels = readFileSync('src/AuditPage.tsx', 'utf8')
  const root = '../backend/app'
  const actions = new Set<string>()
  for (const file of readdirSync(root, { recursive: true }).map(String).filter(f => f.endsWith('.py'))) {
    const text = readFileSync(`${root}/${file}`, 'utf8')
    for (const m of text.matchAll(/audit\.record\(\s*session,\s*[^,()]+,\s*"([a-z0-9_]+)"/g)) actions.add(m[1])
  }
  assert.ok(actions.size > 40, `found ${actions.size}`)
  assert.deepEqual([...actions].filter(a => !new RegExp(`^  '?${a}'?:`, 'm').test(labels)), [])
})
