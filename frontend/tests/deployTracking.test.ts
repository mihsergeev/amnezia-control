import assert from 'node:assert/strict'
import test from 'node:test'
import { trackLostStart, type LostStart } from '../src/deployTracking.ts'

test('the log of an earlier installation is not taken for the lost one', () => {
  const lost: LostStart = { polls: 0, first: null }
  const old = { state: 'done' as const, log: 'DEPLOY_DONE' }
  const seen = Array.from({ length: 100 }, () => trackLostStart(lost, old))
  assert.ok(seen.slice(0, -1).every(value => value === 'stale'))
  assert.equal(seen.at(-1), 'gone')
})

test('a changed log belongs to the new installation', () => {
  const lost: LostStart = { polls: 0, first: null }
  assert.equal(trackLostStart(lost, { state: 'done', log: 'DEPLOY_DONE' }), 'stale')
  assert.equal(trackLostStart(lost, { state: 'running', log: 'build' }), 'fresh')
  const empty: LostStart = { polls: 0, first: null }
  assert.equal(trackLostStart(empty, { state: 'unknown', log: '' }), 'stale')
  assert.equal(trackLostStart(empty, { state: 'error', log: 'DEPLOY_ERROR: run' }), 'fresh')
})
