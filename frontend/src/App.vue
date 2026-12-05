<script setup lang="ts">
import MainView from './views/MainView.vue'
import OptionsView from './views/OptionsView.vue'
import ToastHost from './components/ToastHost.vue'
import { onMounted, onUnmounted, ref } from 'vue'
import { Events } from '@wailsio/runtime'
import DesktopManager from './views/DesktopManager.vue'

const desktopEdition = new URLSearchParams(window.location.search).get('edition') === 'desktop'
const isOptions = !desktopEdition && window.location.hash.replace(/^#\/?/, '').startsWith('options')
const managed = ref(desktopEdition || (!isOptions && window.location.hash === '#/manage'))
const visited = ref(managed.value)
function windowManager() { window.location.hash='/manage' }
function home() { window.location.hash='/' }
function navigate() { managed.value = desktopEdition || window.location.hash === '#/manage'; if (managed.value) visited.value = true }
let off: (() => void) | undefined
onMounted(() => {
  if (isOptions) return
  window.addEventListener('hashchange', navigate)
  navigate()
  off = Events.On('sgfg:open-management', () => {window.location.hash='/manage'})
})
onUnmounted(() => { window.removeEventListener('hashchange', navigate); off?.() })
</script>

<template>
  <OptionsView v-if="isOptions" />
  <template v-else>
    <MainView v-if="!desktopEdition" v-show="!managed" @manage="windowManager" />
    <DesktopManager v-if="visited" v-show="managed" :active="managed" :show-back="!desktopEdition" @back="home" />
  </template>
  <ToastHost />
</template>
