<script setup lang="ts">
import { dismissToast, toasts } from '../toast'
</script>

<template>
  <div class="toast-host" role="status" aria-live="polite">
    <TransitionGroup name="toast">
      <button v-for="t in toasts" :key="t.id" type="button" class="toast" :class="t.type" title="点击关闭" @click="dismissToast(t.id)">
        <span class="toast-icon" aria-hidden="true">
          <svg v-if="t.type === 'ok'" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5" /></svg>
          <svg v-else-if="t.type === 'error'" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"><path d="M18 6 6 18M6 6l12 12" /></svg>
          <svg v-else-if="t.type === 'warn'" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"><path d="M12 5v9M12 18.5v.5" /></svg>
          <svg v-else viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"><path d="M12 11v6M12 7.5V8" /></svg>
        </span>
        <span class="toast-text">{{ t.text }}</span>
        <span class="toast-timer" :style="{ animationDuration: t.duration + 'ms' }" aria-hidden="true"></span>
      </button>
    </TransitionGroup>
  </div>
</template>

<style scoped>
.toast-host {
  position: fixed;
  top: 50px;
  right: 16px;
  z-index: 999;
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 8px;
  pointer-events: none;
}
.toast {
  position: relative;
  overflow: hidden;
  display: flex;
  align-items: center;
  gap: 9px;
  min-width: 170px;
  max-width: min(360px, calc(100vw - 32px));
  padding: 10px 14px 10px 10px;
  border: 1px solid var(--dialog-border);
  border-radius: 13px;
  font-size: 12px;
  text-align: left;
  color: var(--ink);
  background: var(--dialog-bg);
  backdrop-filter: blur(16px);
  box-shadow: 0 10px 30px #1f3a2a1a, 0 2px 6px #1f3a2a0d;
  pointer-events: auto;
  cursor: pointer;
}
.toast-icon { flex: none; display: grid; place-items: center; width: 22px; height: 22px; border-radius: 50%; }
.toast.ok .toast-icon { color: #fff; background: var(--brand); }
.toast.error .toast-icon { color: #fff; background: #d0708c; }
.toast.warn .toast-icon { color: #fff; background: #d6a24a; }
.toast.info .toast-icon { color: #fff; background: #7ea2c4; }
.toast-text { line-height: 1.45; overflow-wrap: anywhere; }
.toast-timer {
  position: absolute;
  left: 0;
  bottom: 0;
  height: 2px;
  width: 100%;
  transform-origin: left;
  background: currentColor;
  opacity: 0.18;
  animation: toast-timer linear forwards;
}
.toast.ok .toast-timer { color: var(--brand); }
.toast.error .toast-timer { color: var(--danger); }
.toast.warn .toast-timer { color: var(--amber); }
.toast.info .toast-timer { color: var(--info); }
@keyframes toast-timer { from { transform: scaleX(1); } to { transform: scaleX(0); } }
</style>
