import { readonly, shallowRef } from 'vue'
import { desktop, type State } from './desktopBridge'
import { createDesktopConnection } from './desktopConnection'

const snapshot = shallowRef<State>()
export const desktopStatus = createDesktopConnection(() => desktop<State>('status'), (s, v) => {
  snapshot.value = s
  visible.value = v
})
const visible = shallowRef(desktopStatus.view())

export const desktopSnapshot = readonly(snapshot)
export const desktopVisible = readonly(visible)
