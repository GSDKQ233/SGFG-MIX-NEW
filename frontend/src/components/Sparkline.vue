<script setup lang="ts">
import { computed, useId } from 'vue'

// Tiny area chart of recent download and upload rates.
const props = defineProps<{ down: number[]; up: number[] }>()
const id = useId().replace(/[^a-zA-Z0-9_-]/g, '')
const W = 200, H = 44
function path(values: number[], peak: number, close: boolean) {
  if (values.length < 2) return ''
  const step = W / (values.length - 1)
  const pts = values.map((v, i) => [i * step, H - 2 - (v / peak) * (H - 6)])
  let d = `M ${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`
  for (let i = 1; i < pts.length; i++) {
    const [x0, y0] = pts[i - 1], [x1, y1] = pts[i]
    const cx = (x0 + x1) / 2
    d += ` C ${cx.toFixed(1)} ${y0.toFixed(1)} ${cx.toFixed(1)} ${y1.toFixed(1)} ${x1.toFixed(1)} ${y1.toFixed(1)}`
  }
  return close ? `${d} L ${W} ${H} L 0 ${H} Z` : d
}
const peak = computed(() => Math.max(1024, ...props.down, ...props.up))
const downArea = computed(() => path(props.down, peak.value, true))
const downLine = computed(() => path(props.down, peak.value, false))
const upLine = computed(() => path(props.up, peak.value, false))
const idle = computed(() => !props.down.some(v => v > 0) && !props.up.some(v => v > 0))
</script>

<template>
  <div v-if="idle" class="spark idle" aria-hidden="true"><span>等待流量</span></div>
  <svg v-else class="spark" :viewBox="`0 0 ${W} ${H}`" preserveAspectRatio="none" aria-hidden="true">
    <defs>
      <linearGradient :id="`${id}-fill`" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#c17c9c" stop-opacity=".28"/><stop offset="1" stop-color="#c17c9c" stop-opacity="0"/></linearGradient>
    </defs>
    <path v-if="downArea" :d="downArea" :fill="`url(#${id}-fill)`" />
    <path v-if="downLine" :d="downLine" class="down" />
    <path v-if="upLine" :d="upLine" class="up" />
  </svg>
</template>

<style scoped>
.spark { width: 100%; height: 44px; display: block; overflow: visible; }
.idle { display: grid; place-items: center; border-radius: 8px; border: 1px dashed var(--line-strong); color: var(--faint); font-size: 10.5px; letter-spacing: 0.04em;
  background: repeating-linear-gradient(90deg, transparent 0 14px, var(--line) 14px 15px); }
path { transition: d 0.9s linear; }
.down { fill: none; stroke: #c17c9c; stroke-width: 1.6; vector-effect: non-scaling-stroke; }
.up { fill: none; stroke: #51a580; stroke-width: 1.4; stroke-dasharray: 3 3; vector-effect: non-scaling-stroke; }
</style>
