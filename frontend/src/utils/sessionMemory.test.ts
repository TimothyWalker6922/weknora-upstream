import assert from 'node:assert/strict'
import test from 'node:test'
import { currentGuest, currentLogin, sessionMemory } from './sessionMemory.ts'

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

test('same-login renewal preserves current operations, logout and re-login do not', async () => {
  const { refreshAccessTokenShared, clearAuthStorage } = await import('./authRefresh.ts')
  sessionMemory.setItem('token','synthetic')
  sessionMemory.setItem('refresh_token','synthetic-renewal')
  const pending = currentLogin()
  await refreshAccessTokenShared({refresh: async () => ({
    success:true, data:{ token:'updated', refreshToken:'updated-renewal' }
  })})
  assert.equal(pending(),true)
  clearAuthStorage()
  assert.equal(pending(),false)
  sessionMemory.setItem('token','updated')
  assert.equal(pending(),false)
  sessionMemory.clear()
})

test('a pending authorization cannot replace a newer login or outlive a page', () => {
  sessionMemory.clear()
  const guest = currentGuest()
  assert.equal(guest(), true)
  sessionMemory.setItem('token', 'synthetic')
  assert.equal(guest(), false)
  sessionMemory.clear()
  assert.equal(guest(), false)
  const next = currentGuest()
  sessionMemory.clear()
  assert.equal(next(), false)
})
