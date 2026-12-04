<script setup lang="ts">
import avatarUrl from '../assets/avatar.png'

// idle: grey ring · busy: rotating arc · on: green ring with soft ripples · error: pink ring
defineProps<{ state: 'idle' | 'busy' | 'on' | 'error'; pink?: boolean }>()
</script>

<template>
  <div class="orb" :class="[state, { pink }]" aria-hidden="true">
    <span class="ripple-ring r1"></span>
    <span class="ripple-ring r2"></span>
    <svg class="ring" viewBox="0 0 100 100">
      <defs>
        <linearGradient id="orb-on" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#6fd3a3"/><stop offset="1" stop-color="#2f8f66"/></linearGradient>
        <linearGradient id="orb-pink" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#f0a9c8"/><stop offset="1" stop-color="#b9668c"/></linearGradient>
      </defs>
      <circle class="track" cx="50" cy="50" r="45" />
      <circle class="arc" cx="50" cy="50" r="45" pathLength="100" />
    </svg>
    <img class="face" :src="avatarUrl" alt="" />
    <span class="badge"></span>
  </div>
</template>

<style scoped>
.orb { position: relative; width: 84px; height: 84px; flex: none; display: grid; place-items: center; }
.ring { position: absolute; inset: 0; width: 100%; height: 100%; transform: rotate(-90deg); overflow: visible; }
.track { fill: none; stroke: var(--line-strong); stroke-width: 5; }
.arc {
  fill: none;
  stroke: var(--idle-dot);
  stroke-width: 5;
  stroke-linecap: round;
  stroke-dasharray: 100 100;
  stroke-dashoffset: 0;
  transition: stroke 0.5s ease, stroke-dasharray 0.6s var(--ease-out);
  transform-origin: 50px 50px;
}
.face {
  width: 62px;
  height: 62px;
  border-radius: 50%;
  object-fit: cover;
  border: 3px solid var(--surface-solid);
  box-shadow: 0 4px 14px #24382e1c;
  filter: grayscale(0.55) opacity(0.85);
  transition: filter 0.5s ease, transform 0.5s var(--ease-spring);
}
.badge {
  position: absolute;
  right: 6px;
  bottom: 6px;
  width: 16px;
  height: 16px;
  border-radius: 50%;
  border: 3px solid var(--surface-solid);
  background: var(--idle-dot);
  transition: background 0.4s ease, transform 0.4s var(--ease-spring);
}
.ripple-ring { position: absolute; inset: 4px; border-radius: 50%; border: 2px solid var(--brand); opacity: 0; pointer-events: none; }

.busy .arc { stroke: url(#orb-on); stroke-dasharray: 28 72; animation: orb-spin 1.1s linear infinite; }
.busy.pink .arc { stroke: url(#orb-pink); }
.busy .face { filter: grayscale(0.2); transform: scale(0.96); }
.busy .badge { background: #d9a441; animation: badge-blink 1s ease-in-out infinite; }

.on .arc { stroke: url(#orb-on); }
.on.pink .arc { stroke: url(#orb-pink); }
.on .face { filter: none; transform: scale(1.02); }
.on .badge { background: var(--green-500); transform: scale(1.08); }
.on .ripple-ring { animation: orb-ripple 2.8s var(--ease-out) infinite; }
.on.pink .ripple-ring { border-color: var(--sakura); }
.on .r2 { animation-delay: 1.4s; }

.error .arc { stroke: #d98aa6; }
.error .badge { background: var(--danger); }

@keyframes orb-spin { to { transform: rotate(360deg); } }
@keyframes orb-ripple { 0% { opacity: 0.35; transform: scale(1); } 100% { opacity: 0; transform: scale(1.42); } }
@keyframes badge-blink { 50% { transform: scale(0.82); } }
</style>
