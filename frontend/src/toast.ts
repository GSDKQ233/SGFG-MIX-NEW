import { reactive } from 'vue'

export type ToastType = 'ok' | 'error' | 'warn' | 'info'

export interface Toast {
  id: number
  type: ToastType
  text: string
  duration: number
}

let nextId = 1
const timers = new Map<number, number>()

export const toasts = reactive<Toast[]>([])

export function dismissToast(id: number) {
  window.clearTimeout(timers.get(id))
  timers.delete(id)
  const i = toasts.findIndex((x) => x.id === id)
  if (i >= 0) toasts.splice(i, 1)
}

export function showToast(type: ToastType, text: string, duration = 2400) {
  // Collapse an identical toast that is still on screen instead of stacking it.
  const same = toasts.find((x) => x.type === type && x.text === text)
  if (same) dismissToast(same.id)
  const t: Toast = { id: nextId++, type, text, duration }
  toasts.push(t)
  while (toasts.length > 4) dismissToast(toasts[0].id)
  timers.set(t.id, window.setTimeout(() => dismissToast(t.id), duration))
}
