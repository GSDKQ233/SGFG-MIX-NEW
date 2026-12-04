<script setup lang="ts">
const props = defineProps<{
  modelValue: boolean
  label: string
  description?: string
  disabled?: boolean
}>()

const emit = defineEmits<{
  (e: 'update:modelValue', v: boolean): void
  (e: 'change', v: boolean): void
}>()

function toggle() {
  if (props.disabled) return
  const v = !props.modelValue
  emit('update:modelValue', v)
  emit('change', v)
}
</script>

<template>
  <button type="button" class="toggle-row" role="switch" :aria-checked="modelValue" :aria-label="label" :class="{ disabled }" :disabled="disabled" @click="toggle">
    <span class="toggle-copy"><span class="toggle-label">{{ label }}</span><span v-if="description" class="toggle-description">{{ description }}</span></span>
    <span class="toggle-track" :class="{ on: modelValue }" aria-hidden="true">
      <span class="toggle-knob"></span>
    </span>
  </button>
</template>

<style scoped>
.toggle-row {
  width: 100%;
  border: 0;
  background: transparent;
  text-align: left;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 12px 6px;
  cursor: pointer;
  border-radius: 10px;
  transition: background 0.2s ease, opacity 0.4s ease;
}

.toggle-copy { display: flex; flex-direction: column; gap: 4px; }
.toggle-description { font-size: 10px; color: var(--muted); line-height: 1.5; }

.toggle-row .toggle-track,
.toggle-row .toggle-label {
  transition: opacity 0.4s ease;
}

.toggle-row:hover:not(.disabled) {
  background: #3a9d720d;
}

.toggle-row.disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.toggle-label {
  font-size: 13px;
  font-weight: 400;
  color: var(--ink);
}

.toggle-track {
  flex: none;
  width: 40px;
  height: 23px;
  border-radius: 999px;
  background: var(--track-off);
  position: relative;
  transition: background 0.28s ease, box-shadow 0.28s ease;
  box-shadow: inset 0 1px 3px rgba(0, 0, 0, 0.08);
}

.toggle-track.on {
  background: linear-gradient(180deg, #5bb88d, var(--brand));
  box-shadow: 0 0 0 3px #3a9d7218;
}
.toggle-row:focus-visible { outline: 2px solid var(--brand); outline-offset: 0; }

.toggle-knob {
  position: absolute;
  top: 3px;
  left: 3px;
  width: 17px;
  height: 17px;
  border-radius: 50%;
  background: #fff;
  box-shadow: 0 2px 6px rgba(0, 0, 0, 0.2);
  transition: transform 0.32s var(--ease-spring), width 0.2s ease;
}

.toggle-track.on .toggle-knob {
  transform: translateX(17px);
}

.toggle-row:active:not(.disabled) .toggle-knob { width: 21px; }
.toggle-row:active:not(.disabled) .toggle-track.on .toggle-knob { transform: translateX(13px); }
</style>
