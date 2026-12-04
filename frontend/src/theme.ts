import { ref } from 'vue'

// Appearance: follow Windows, or force light/dark. The choice is shared by the
// main window and the options window through localStorage.
export type ThemeChoice = 'system' | 'light' | 'dark'

const KEY = 'sgfg-theme'
const media = window.matchMedia('(prefers-color-scheme: dark)')

function read(): ThemeChoice {
  const v = localStorage.getItem(KEY)
  return v === 'light' || v === 'dark' ? v : 'system'
}

export const themeChoice = ref<ThemeChoice>(read())

function apply(animate: boolean) {
  const dark = themeChoice.value === 'dark' || (themeChoice.value === 'system' && media.matches)
  const root = document.documentElement
  const next = dark ? 'dark' : 'light'
  if (root.dataset.theme === next) return
  const fade = animate && !window.matchMedia('(prefers-reduced-motion: reduce)').matches
  if (fade) root.classList.add('theme-fade')
  root.dataset.theme = next
  if (fade) window.setTimeout(() => root.classList.remove('theme-fade'), 360)
}

export function setTheme(choice: ThemeChoice) {
  themeChoice.value = choice
  if (choice === 'system') localStorage.removeItem(KEY)
  else localStorage.setItem(KEY, choice)
  apply(true)
}

export function initTheme() {
  apply(false)
  media.addEventListener('change', () => apply(true))
  window.addEventListener('storage', (e) => {
    if (e.key !== KEY) return
    themeChoice.value = read()
    apply(true)
  })
}
