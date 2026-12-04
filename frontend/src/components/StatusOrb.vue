<script setup lang="ts">
import avatarUrl from '../assets/avatar.png'

// Hexagonal "shell" status mark.
// idle: grey outline · busy: travelling arc · on: filled outline with shell ripples · error: pink outline
defineProps<{ state: 'idle' | 'busy' | 'on' | 'error'; pink?: boolean }>()
// Pointy-top hexagon in a 100x100 box.
const HEX = '50,3 91,26.5 91,73.5 50,97 9,73.5 9,26.5'
</script>

<template>
  <div class="orb" :class="[state, { pink }]" aria-hidden="true">
    <svg class="ring" viewBox="0 0 100 100">
      <defs>
        <linearGradient id="orb-on" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#7be0ae"/><stop offset="1" stop-color="#1f8a5e"/></linearGradient>
        <linearGradient id="orb-pink" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#f6b3d0"/><stop offset="1" stop-color="#b45a85"/></linearGradient>
      </defs>
      <polygon class="ripple r1" :points="HEX" />
      <polygon class="ripple r2" :points="HEX" />
      <polygon class="plate" :points="HEX" />
      <polygon class="track" :points="HEX" />
      <polygon class="arc" :points="HEX" pathLength="100" />
    </svg>
    <img class="face" :src="avatarUrl" alt="" />
    <span class="badge"></span>
  </div>
</template>

<style scoped>
.orb { position: relative; width: 92px; height: 92px; flex: none; display: grid; place-items: center; }
.ring { position: absolute; inset: 0; width: 100%; height: 100%; overflow: visible; }
.plate { fill: var(--surface-solid); }
.track { fill: none; stroke: var(--line-strong); stroke-width: 4; stroke-linejoin: round; }
.arc {
  fill: none; stroke: var(--idle-dot); stroke-width: 4; stroke-linejoin: round; stroke-linecap: round;
  stroke-dasharray: 100 100; stroke-dashoffset: 0;
  transition: stroke 0.5s ease, stroke-dasharray 0.6s var(--ease-out);
}
.ripple { fill: none; stroke: var(--brand); stroke-width: 2; opacity: 0; transform-origin: 50px 50px; transform-box: view-box; }
.face {
  position: relative; width: 60px; height: 60px; object-fit: cover;
  clip-path: polygon(50% 0, 100% 25%, 100% 75%, 50% 100%, 0 75%, 0 25%);
  filter: grayscale(0.6) opacity(0.85);
  transition: filter 0.5s ease, transform 0.5s var(--ease-spring);
}
.badge {
  position: absolute; right: 8px; bottom: 12px; width: 15px; height: 15px; border-radius: 50%;
  border: 3px solid var(--surface-solid); background: var(--idle-dot);
  transition: background 0.4s ease, transform 0.4s var(--ease-spring);
}

.busy .arc { stroke: url(#orb-on); stroke-dasharray: 22 78; animation: orb-run 1.3s linear infinite; }
.busy.pink .arc { stroke: url(#orb-pink); }
.busy .face { filter: grayscale(0.2); transform: scale(0.96); }
.busy .badge { background: #d9a441; animation: badge-blink 1s ease-in-out infinite; }

.on .arc { stroke: url(#orb-on); stroke-width: 5; }
.on.pink .arc { stroke: url(#orb-pink); }
.on .plate { fill: var(--brand-soft); }
.on.pink .plate { fill: var(--sakura-soft); }
.on .face { filter: none; transform: scale(1.03); }
.on .badge { background: var(--green-500); transform: scale(1.08); }
.on .ripple { animation: orb-ripple 3s var(--ease-out) infinite; }
.on.pink .ripple { stroke: var(--sakura); }
.on .r2 { animation-delay: 1.5s; }

.error .arc { stroke: #d98aa6; }
.error .badge { background: var(--danger); }

@keyframes orb-run { to { stroke-dashoffset: -100; } }
@keyframes orb-ripple { 0% { opacity: 0.4; transform: scale(1); } 100% { opacity: 0; transform: scale(1.45); } }
@keyframes badge-blink { 50% { transform: scale(0.82); } }
@media (prefers-reduced-motion: reduce) { .busy .arc, .on .ripple { animation: none; } }
</style>
