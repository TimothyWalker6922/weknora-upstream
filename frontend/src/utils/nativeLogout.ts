import { ref } from 'vue'
import { MessagePlugin } from 'tdesign-vue-next'
import { logout, checkNativeLogin } from '@/api/auth'
import { useAuthStore } from '@/stores/auth'
import { currentLogin } from './sessionMemory'
import type { Router } from 'vue-router'

let channel: BroadcastChannel | undefined
let leaving = false
export const uncertainExit = ref(false)

// A notification can only request a fresh server check. It never identifies
// a person, conveys credentials, grants access or establishes revocation.
export function observeNativeLogout(router: Router) {
  if (typeof BroadcastChannel === 'undefined') return
  const store = useAuthStore()
  const bus = new BroadcastChannel('native.workspace.lifecycle')
  channel = bus
  bus.onmessage = async ({data}) => {
    const valid = currentLogin()
    if (data !== 'recheck' || !valid()) return
    // A logout notification must not renew a revoked login or force a
    // document navigation inside a rebuilt child. Recheck this login once.
    const ok = await checkNativeLogin(store.user?.id, store.tenant?.id)
    if (!ok && valid()) {
      store.logout()
      await router.replace('/login')
    }
  }
  const close = () => {
    window.removeEventListener('pagehide', close)
    bus.close()
    if (channel === bus) channel = undefined
  }
  window.addEventListener('pagehide', close)
  return close
}

export async function leaveNative(router: Router, success: string, failure: string) {
  const valid = currentLogin()
  if (leaving || !valid()) return
  const store = useAuthStore()
  leaving = true
  try {
    uncertainExit.value = true
    const result = await logout()
    if (result.success) uncertainExit.value = false
    channel?.postMessage('recheck')
    if (!valid()) return
    store.logout()
    await router.replace('/login')
    if (result.success) MessagePlugin.success(success)
    else MessagePlugin.error(failure)
  } finally {
    leaving = false
  }
}
