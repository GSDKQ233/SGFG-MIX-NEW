<script setup lang="ts">
import { ref } from 'vue'

const props = withDefaults(
  defineProps<{
    variant?: 'primary' | 'danger' | 'ghost' | 'soft' | 'plain' | 'quiet'
    size?: 'sm' | 'md' | 'lg'
    disabled?: boolean
    loading?: boolean
    type?: 'button' | 'submit'
  }>(),
  { variant: 'primary', size: 'md', disabled: false, loading: false, type: 'button' },
)

const emit = defineEmits<{ (e: 'click', ev: MouseEvent): void }>()
const btnRef = ref<HTMLButtonElement | null>(null)

function onClick(ev: MouseEvent) {
  if (props.disabled || props.loading) return
  const el = btnRef.value
  if (el && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    const rect = el.getBoundingClientRect()
    const size = Math.max(rect.width, rect.height)
    const span = document.createElement('span')
    span.className = 'ripple'
    span.style.width = span.style.height = `${size}px`
    const x = ev.clientX ? ev.clientX - rect.left : rect.width / 2
    const y = ev.clientY ? ev.clientY - rect.top : rect.height / 2
    span.style.left = `${x - size / 2}px`
    span.style.top = `${y - size / 2}px`
    el.appendChild(span)
    window.setTimeout(() => span.remove(), 650)
  }
  emit('click', ev)
}
</script>

<template>
  <button
    ref="btnRef"
    class="btn"
    :type="type"
    :class="[variant !== 'primary' && variant, size !== 'md' && size, { loading }]"
    :disabled="disabled || loading"
    :aria-busy="loading || undefined"
    @click="onClick"
  >
    <span v-if="loading" class="spin" aria-hidden="true"></span>
    <slot />
  </button>
</template>
