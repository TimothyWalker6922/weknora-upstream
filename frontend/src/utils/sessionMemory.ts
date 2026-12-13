// Private to one native SPA instance. No browser storage, global object,
// host bridge, URL or cross-window messaging is involved.
type Field = 'token' | 'refresh_token' | 'user' | 'tenant' | 'knowledge_bases'
  | 'current_kb' | 'selected_tenant_id' | 'selected_tenant_name' | 'memberships' | 'lite_mode'

const values = new Map<Field, string>()

export const sessionMemory = {
  getItem(field: Field): string | null {
    return values.get(field) ?? null
  },
  setItem(field: Field, value: string) {
    values.set(field, value)
  },
  removeItem(field: Field) {
    values.delete(field)
  },
  clear() {
    values.clear()
  },
}
