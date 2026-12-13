// One immutable display preset for a rebuilt workspace instance. This
// setting neither authorizes access nor changes standalone preferences.
const preset = Object.freeze({
  version: 1, locale: 'zh-CN', themeMode: 'light', resolvedTheme: 'light',
} as const)

function readDisplay() {
  if (typeof window === 'undefined') return null
  const host = window as Window & {
    __POWERED_BY_WUJIE__?: boolean
    $wujie?: { props?: unknown }
  }
  if (host.__POWERED_BY_WUJIE__ !== true) return null
  const input = host.$wujie?.props
  const entries = Object.entries(preset)
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Reflect.ownKeys(input).length !== entries.length ||
      !entries.every(([key, value]) => {
        const field = Object.getOwnPropertyDescriptor(input, key)
        return field?.enumerable && Object.hasOwn(field, 'value') && field.value === value
      })) {
    throw new Error('Unsupported display preferences')
  }
  return preset
}

export const workspaceDisplay = readDisplay()
