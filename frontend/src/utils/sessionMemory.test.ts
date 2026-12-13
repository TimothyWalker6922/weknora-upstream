import assert from 'node:assert/strict'
import test from 'node:test'
import { currentLogin, sessionMemory } from './sessionMemory.ts'

test('logout and replacement invalidate pending updates even on a new login with the same input', () => {
  const guest = currentLogin()
  sessionMemory.setItem('token', 'synthetic')
  assert.equal(guest(), false)
  const first = currentLogin()
  sessionMemory.setItem('switch_notice', 'synthetic notice')
  sessionMemory.setItem('memberships', '[]')
  assert.equal(first(), true)
  sessionMemory.clear()
  assert.equal(sessionMemory.getItem('switch_notice'), null)
  assert.equal(sessionMemory.getItem('memberships'), null)
  sessionMemory.setItem('token', 'synthetic')
  assert.equal(first(), false)
  const second = currentLogin()
  sessionMemory.setItem('token', 'different')
  assert.equal(second(), false)
  sessionMemory.clear()
})
