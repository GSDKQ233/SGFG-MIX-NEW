<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'

// Segmented control with a sliding thumb. Arrow keys move between tabs.
const props = defineProps<{
  modelValue: string
  items: { key: string; label: string; dot?: boolean }[]
  label: string
}>()
const emit = defineEmits<{ (e: 'update:modelValue', v: string): void }>()

const root = ref<HTMLElement | null>(null)
const thumb = ref({ left: 0, width: 0, ready: false })
let observer: ResizeObserver | undefined

function measure() {
  const el = root.value?.querySelector<HTMLElement>(`[data-key="${CSS.escape(props.modelValue)}"]`)
  if (!el) return
  thumb.value = { left: el.offsetLeft, width: el.offsetWidth, ready: true }
}

function pick(key: string) { emit('update:modelValue', key) }

function onKey(ev: KeyboardEvent) {
  if (ev.key !== 'ArrowRight' && ev.key !== 'ArrowLeft') return
  const i = props.items.findIndex(x => x.key === props.modelValue)
  const n = props.items.length
  const next = props.items[(i + (ev.key === 'ArrowRight' ? 1 : n - 1)) % n]
  pick(next.key)
  void nextTick(() => root.value?.querySelector<HTMLElement>(`[data-key="${CSS.escape(next.key)}"]`)?.focus())
  ev.preventDefault()
}

watch(() => [props.modelValue, props.items.length], () => nextTick(measure))
onMounted(() => {
  measure()
  observer = new ResizeObserver(measure)
  if (root.value) observer.observe(root.value)
})
onBeforeUnmount(() => observer?.disconnect())
</script>

<template>
  <div ref="root" class="seg" role="tablist" :aria-label="label" @keydown="onKey">
    <span v-if="thumb.ready" class="seg-thumb" :style="{ left: thumb.left + 'px', width: thumb.width + 'px' }" aria-hidden="true"></span>
    <button v-for="item in items" :key="item.key" type="button" role="tab" :data-key="item.key"
      :class="{ active: modelValue === item.key }" :aria-selected="modelValue === item.key"
      :tabindex="modelValue === item.key ? 0 : -1" @click="pick(item.key)">
      {{ item.label }}<i v-if="item.dot" class="seg-dot" aria-label="有未保存的修改"></i>
    </button>
  </div>
</template>

<style scoped>
.seg-dot { width: 5px; height: 5px; border-radius: 50%; background: var(--amber); box-shadow: 0 0 0 2px var(--amber-soft); }
</style>
