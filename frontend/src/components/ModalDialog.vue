<script setup lang="ts">
import { nextTick, ref, watch } from 'vue'
import CandyButton from './CandyButton.vue'

const props = defineProps<{
  open: boolean
  title: string
  lines: string[]
  danger?: boolean
}>()

const emit = defineEmits<{ (e: 'close'): void }>()
const card = ref<HTMLElement | null>(null)
watch(() => props.open, v => { if (v) void nextTick(() => card.value?.querySelector<HTMLElement>('button')?.focus()) })

async function copyAll() {
  try { await navigator.clipboard.writeText(props.lines.join('\n')) } catch {}
}
</script>

<template>
  <Transition name="fade">
    <div v-if="open" class="modal-mask" @click.self="emit('close')" @keydown.esc="emit('close')">
      <Transition name="pop" appear>
        <div ref="card" class="modal-card" role="alertdialog" aria-modal="true" :aria-label="title">
          <div class="modal-head">
            <span class="modal-icon" :class="{ danger }" aria-hidden="true">
              <svg v-if="danger" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M12 7v6M12 16.5v.5"/></svg>
              <svg v-else viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M12 11v6M12 7.5v.5"/></svg>
            </span>
            <div class="modal-title" :class="{ danger }">{{ title }}</div>
          </div>
          <div class="modal-body">
            <p v-for="(line, i) in lines" :key="i">{{ line }}</p>
          </div>
          <div class="modal-footer">
            <CandyButton variant="quiet" size="sm" @click="copyAll">复制内容</CandyButton>
            <CandyButton :variant="danger ? 'danger' : 'primary'" @click="emit('close')">知道了</CandyButton>
          </div>
        </div>
      </Transition>
    </div>
  </Transition>
</template>

<style scoped>
.modal-mask {
  position: fixed;
  inset: 0;
  z-index: 900;
  display: grid;
  place-items: center;
  background: var(--overlay);
  backdrop-filter: blur(4px);
}
.modal-card {
  width: 420px;
  max-width: calc(100vw - 40px);
  max-height: calc(100vh - 80px);
  overflow: auto;
  background: var(--dialog-bg);
  border-radius: var(--radius-lg);
  border: 1px solid var(--dialog-border);
  box-shadow: var(--shadow-lg);
  padding: 20px 22px 16px;
}
.modal-head { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; }
.modal-icon { width: 28px; height: 28px; flex: none; display: grid; place-items: center; border-radius: 50%; color: var(--brand); background: var(--brand-soft); }
.modal-icon.danger { color: var(--danger); background: var(--danger-soft); }
.modal-title { font-size: 15px; font-weight: 650; color: var(--ink); }
.modal-body { font-size: 12.5px; line-height: 1.8; color: var(--ink-2); margin: 0 0 16px 38px; user-select: text; }
.modal-body p { overflow-wrap: anywhere; }
.modal-footer { display: flex; justify-content: flex-end; gap: 8px; }
</style>
