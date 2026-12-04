<script setup lang="ts">
import { Window } from '@wailsio/runtime'
import avatarUrl from '../assets/avatar.png'

defineProps<{
  title: string
  subtitle?: string
  version?: string
  showMin?: boolean
  showMax?: boolean
}>()

const emit = defineEmits<{ (e: 'close'): void }>()
</script>

<template>
  <div class="titlebar drag-region" @dblclick="showMax ? Window.ToggleMaximise() : undefined">
    <div class="tb-left">
      <img class="tb-logo" :src="avatarUrl" alt="" />
      <span class="tb-title">{{ title }}</span>
      <template v-if="subtitle"><span class="tb-sep" aria-hidden="true">/</span><span class="tb-subtitle">{{ subtitle }}</span></template>
      <span v-if="version" class="tb-ver" :aria-label="`版本 ${version}`">{{ version }}</span>
    </div>
    <div class="tb-actions no-drag" @dblclick.stop>
      <button v-if="showMin" class="tb-btn" title="最小化" aria-label="最小化" @click="Window.Minimise()">
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M6 12h12"/></svg>
      </button>
      <button v-if="showMax" class="tb-btn" title="最大化" aria-label="最大化或还原" @click="Window.ToggleMaximise()">
        <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"><rect x="5" y="5" width="14" height="14" rx="3"/></svg>
      </button>
      <button class="tb-btn close" title="关闭" aria-label="关闭" @click="emit('close')">
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M17 7 7 17M7 7l10 10"/></svg>
      </button>
    </div>
  </div>
</template>

<style scoped>
.titlebar {
  position: relative;
  flex: none;
  height: 40px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 8px 0 14px;
  background: var(--titlebar-bg);
  border-bottom: 1px solid var(--titlebar-border);
  box-shadow: 0 1px 0 #50745e0d;
  backdrop-filter: blur(16px);
  user-select: none;
  animation: tb-drop 0.5s var(--ease-out) both;
}
.titlebar::after {
  content: '';
  position: absolute;
  left: 0;
  right: 0;
  bottom: -1px;
  height: 1px;
  background: linear-gradient(90deg, #8abf9e55, #b9d6c220 45%, #d7abc345);
  pointer-events: none;
}
@keyframes tb-drop { from { opacity: 0; transform: translateY(-6px); } to { opacity: 1; transform: none; } }

.tb-left { display: flex; align-items: center; gap: 9px; min-width: 0; }
.tb-logo { width: 20px; height: 20px; border-radius: 6px; flex: none; box-shadow: 0 1px 3px #24382e1a; }
.tb-title { flex: none; font-size: 12.5px; font-weight: 700; letter-spacing: 0.14em; color: var(--brand-ink); }
.tb-sep { color: var(--faint); font-size: 12px; }
.tb-subtitle { font-size: 12px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.tb-ver {
  flex: none;
  height: 20px;
  display: inline-flex;
  align-items: center;
  padding: 0 9px;
  font-size: 10px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  letter-spacing: 0.03em;
  border-radius: 999px;
  color: var(--sakura-strong);
  background: linear-gradient(160deg, var(--sakura-soft), var(--sakura-soft-2));
  border: 1px solid #d8acc340;
}

.tb-actions { display: flex; align-items: center; gap: 2px; flex: none; margin-left: 16px; }
.tb-btn {
  width: 34px;
  height: 28px;
  border: 0;
  border-radius: 8px;
  display: grid;
  place-items: center;
  cursor: pointer;
  color: var(--muted);
  background: transparent;
  transition: background var(--dur-fast) ease, color var(--dur-fast) ease, transform 0.12s ease;
}
.tb-btn:hover { background: #3a9d7216; color: var(--brand-ink); }
.tb-btn.close:hover { background: #e06c8f; color: #fff; }
.tb-btn:active { transform: scale(0.92); }
.tb-btn svg { transition: transform var(--dur) var(--ease-spring); }
.tb-btn.close:hover svg { transform: rotate(90deg); }
</style>
