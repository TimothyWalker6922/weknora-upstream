// Private to one native SPA instance. No browser storage, global object,
// host bridge, URL or cross-window messaging is involved.
type Field = 'token' | 'refresh_token' | 'user' | 'tenant' | 'knowledge_bases'
  | 'current_kb' | 'selected_tenant_id' | 'selected_tenant_name' | 'memberships' | 'lite_mode' | 'switch_notice'

const values = new Map<Field, string>()

let generation = 0

// Capture only an epoch, never keep old identity data alive in a callback.
export function currentGuest() {
  const captured = generation
  return () => captured === generation && !values.has('token')
}

export function currentLogin() {
  const captured = generation
  return () => captured === generation && values.has('token')
}

export const sessionMemory = {
  getItem(field: Field): string | null {
    return values.get(field) ?? null
  },
  setItem(field: Field, value: string) {
    if (field === 'token') generation++
    values.set(field, value)
  },
  // Only used after the existing refresh coordinator checked its generation.
  renewAccess(value: string) {
    values.set('token', value)
  },
  removeItem(field: Field) {
    if (field === 'token') generation++
    values.delete(field)
  },
  clear() {
    generation++
    values.clear()
  },
}
