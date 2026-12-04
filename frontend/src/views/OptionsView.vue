<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import type { ConnectOptions, RelayOptions } from '../../bindings/sgfg-ng/internal/proxy/models'
import { createSerialSaver } from '../serialSaver'
import { api, onState } from '../bridge'
import { showToast } from '../toast'
import CandyToggle from '../components/CandyToggle.vue'
import CandyInput from '../components/CandyInput.vue'
import ModalDialog from '../components/ModalDialog.vue'
import TunPanel from '../components/TunPanel.vue'
import TitleBar from '../components/TitleBar.vue'
import SegTabs from '../components/SegTabs.vue'
import { setTheme, themeChoice, type ThemeChoice } from '../theme'
import { openManagement } from '../desktopBridge'

const connected = ref(false)
const section = ref('general')
const themeItems = [
  { key: 'system', label: '跟随系统' },
  { key: 'light', label: '浅色' },
  { key: 'dark', label: '深色' },
]
const theme = computed({ get: () => themeChoice.value, set: (v: string) => setTheme(v as ThemeChoice) })
const sections = [
  { key: 'general', label: '常规' },
  { key: 'tun', label: 'TUN 分流' },
  { key: 'process', label: '进程代理' },
  { key: 'relay', label: '局域网中继' },
]
const localPort = ref(7788)
const tabItems = computed(() => sections.map(item => ({ ...item, dot: item.key === 'relay' ? relayUnsaved.value : item.key !== 'tun' && unsaved.value })))

const optSysProxy = ref(true)
const optAllowLan = ref(false)
const optSocks5 = ref(false)
const customPort = ref('')
const optProcessProxy = ref(false)
const processNames = ref('')
const ready = ref(false)
const pendingSaves = ref(0)
const saving = computed(() => pendingSaves.value > 0)
const savedOptions = ref<ConnectOptions | null>(null)
const saveSnapshot = createSerialSaver<ConnectOptions>(api.setOptions)
const unsaved = computed(() => ready.value && JSON.stringify(optionSnapshot()) !== JSON.stringify(savedOptions.value))

const relayOn = ref(false)
const relayBusy = ref(false)
const relayPort = ref('8388')
const relayPassword = ref('')
const diceSpin = ref(false)
const relayPending = ref(0)
const relaySaving = computed(() => relayPending.value > 0)
const savedRelay = ref<RelayOptions | null>(null)
const saveRelaySnapshot = createSerialSaver<RelayOptions>(api.setRelayOptions)
const relayUnsaved = computed(() => ready.value && JSON.stringify(relaySnapshot()) !== JSON.stringify(savedRelay.value))

function relaySnapshot(): RelayOptions {
  return { port: parsePort(relayPort.value), password: relayPassword.value }
}

async function saveRelay(): Promise<boolean> {
  if (!ready.value) return false
  const snapshot = relaySnapshot()
  relayPending.value++
  try {
    savedRelay.value = await saveRelaySnapshot(snapshot)
    return true
  } catch (err) {
    showToast('error', String(err), 3500)
    return false
  } finally { relayPending.value-- }
}

function discardRelay() {
  if (!savedRelay.value || relaySaving.value) return
  relayPort.value = String(savedRelay.value.port)
  relayPassword.value = savedRelay.value.password
}

const modal = reactive({ open: false, title: '', lines: [] as string[], danger: false })

function showModal(title: string, lines: string[], danger = false) {
  modal.title = title
  modal.lines = lines
  modal.danger = danger
  modal.open = true
}

const displayPort = ref(7788)

function optionSnapshot(): ConnectOptions {
  return {
    useSocks5: optSocks5.value,
    allowLan: optAllowLan.value,
    sysProxy: optSysProxy.value,
    localPort: parsePort(customPort.value),
    processProxy: optProcessProxy.value,
    processNames: [...new Set(processNames.value.split(/[\n,;，；]+/).map(s => s.trim().toLowerCase()).filter(Boolean))],
  }
}

async function save() {
  if (!ready.value) return
  const snapshot = optionSnapshot()
  pendingSaves.value++
  try {
    // Only update the saved baseline. Never write a response into the draft.
    savedOptions.value = await saveSnapshot(snapshot)
  } catch (err) {
    showToast('error', String(err), 3500)
  } finally {
    pendingSaves.value--
  }
}

function parsePort(s: string): number {
  const t = s.trim()
  if (!t) return 0
  return /^\d+$/.test(t) ? Number(t) : -1
}

async function loadOptions() {
  try {
    const [o, r] = await Promise.all([api.options(), api.relayOptions()])
    optSysProxy.value = o.sysProxy
    optAllowLan.value = o.allowLan
    optSocks5.value = o.useSocks5
    optProcessProxy.value = o.processProxy
    processNames.value = (o.processNames ?? []).join('\n')
    customPort.value = o.localPort > 0 ? String(o.localPort) : ''
    displayPort.value = o.localPort > 0 ? o.localPort : 7788
    savedOptions.value = optionSnapshot()
    relayPort.value = String(r.port)
    relayPassword.value = r.password
    savedRelay.value = relaySnapshot()
    ready.value = true
  } catch (err) { showToast('error', `读取选项失败，请重新打开窗口：${err}`) }
}

function discardDraft() {
  const o = savedOptions.value
  if (!o || saving.value) return
  optSysProxy.value = o.sysProxy
  optAllowLan.value = o.allowLan
  optSocks5.value = o.useSocks5
  optProcessProxy.value = o.processProxy
  processNames.value = o.processNames.join('\n')
  customPort.value = o.localPort ? String(o.localPort) : ''
  displayPort.value = o.localPort || 7788
}

function onSysProxyChange(v: boolean) {
  if (v) optSocks5.value = false
  save()
}

function onProcessProxyChange(v: boolean) {
  if (v) {
    optSocks5.value = true
    optSysProxy.value = false
  }
  save()
}

function onSocks5Change(v: boolean) {
  if (v) {
    optSysProxy.value = false
  }
  save()
}

function onPortCommit() {
  const n = parsePort(customPort.value)
  if (n === -1 || (n !== 0 && (n < 1024 || n > 65535))) {
    showToast('error', '端口需为 1024-65535，或留空使用默认 7788', 2600)
    return
  }
  displayPort.value = n > 0 ? n : 7788
  save()
}

async function onRelayChange(v: boolean) {
  if (relayBusy.value) return
  if (v && !connected.value) {
    showToast('warn', '建立连接后才可以开启 SS 中继')
    relayOn.value = false
    return
  }
  relayBusy.value = true
  try {
    if (v) {
      const port = parsePort(relayPort.value)
      if (!port || port < 1 || port > 65535) {
        showToast('error', '中继端口无效')
        relayOn.value = false
        return
      }
      if (!relayPassword.value) {
        showToast('error', '请先生成或输入中继密码')
        relayOn.value = false
        return
      }
      if (!(await saveRelay())) { relayOn.value = false; return }
      const err = await api.startRelay(port, relayPassword.value)
      if (err) {
        showToast('error', err)
        relayOn.value = false
      } else {
        showModal('提示', [
          '请在局域网其他设备运行 Shadowsocks',
          '服务器: 本机内网 IP',
          `远程端口: ${port}`,
          `密码: ${relayPassword.value}`,
          '加密方式: AES-128-GCM',
        ])
      }
    } else {
      const err = await api.stopRelay()
      if (err) showToast('error', err)
    }
  } finally {
    relayBusy.value = false
  }
}

async function genPassword() {
  diceSpin.value = true
  window.setTimeout(() => (diceSpin.value = false), 500)
  try {
    relayPassword.value = await api.generatePassword()
    await saveRelay()
  } catch {
    showToast('error', '密码生成失败')
  }
}

function closeWindow() {
  if (saving.value || unsaved.value || relaySaving.value || relayUnsaved.value || relayBusy.value) {
    showToast('warn', '请先保存或撤销修改', 3500)
    return
  }
  api.closeOptions()
}

onMounted(async () => {
  onState((s) => {
    connected.value = s.state === 'connected'
    if (s.localPort) localPort.value = s.localPort
    if (s.relayActive !== relayOn.value && !relayBusy.value) relayOn.value = s.relayActive
  })
  await loadOptions()
  try {
    const s = await api.status()
    connected.value = s.state === 'connected'
    relayOn.value = s.relayActive
    if (s.localPort) localPort.value = s.localPort
  } catch {}
})

</script>

<template>
  <div class="win">
    <TitleBar title="SGFG" subtitle="偏好设置" @close="closeWindow" />
    <div class="opt-body">
      <header class="options-header">
        <div>
          <h1>偏好设置</h1>
          <p class="sub">{{ connected && section === 'general' ? '已连接 · 断开后才能修改代理设置' : section === 'general' ? '修改会自动保存' : section === 'tun' ? '规则改完需校验并保存' : '改完点「保存」后生效' }}</p>
        </div>
        <button type="button" class="btn plain sm" @click="openManagement().catch(e=>showToast('error',String(e)))">
          <svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><path d="M2.5 4.5h11M2.5 11.5h11"/><circle cx="6" cy="4.5" r="1.8" fill="currentColor" stroke="none"/><circle cx="10.5" cy="11.5" r="1.8" fill="currentColor" stroke="none"/></svg>
          桌面管理
        </button>
      </header>
      <SegTabs v-model="section" class="settings-nav" :items="tabItems" label="设置分区" />

      <Transition name="slide" mode="out-in">
      <section v-if="section === 'general'" key="general" class="card panel" aria-label="常规代理">
        <CandyToggle v-model="optSysProxy" label="系统代理" description="连接后自动设置 Windows 系统代理" :disabled="!ready || saving || connected || optProcessProxy" @change="onSysProxyChange" />
        <CandyToggle v-model="optAllowLan" label="允许局域网连入" description="监听 0.0.0.0，局域网设备可直接使用" :disabled="!ready || saving || connected" @change="save" />
        <CandyToggle v-model="optSocks5" label="使用 SOCKS5" description="与系统代理互斥" :disabled="!ready || saving || connected || optProcessProxy" @change="onSocks5Change" />
        <div class="port-setting"><label for="local-port"><strong>监听端口</strong><small>留空使用 7788，占用时自动顺延</small></label><CandyInput id="local-port" v-model="customPort" placeholder="7788" inputmode="numeric" :disabled="!ready || saving || connected" @blur="onPortCommit" @keyup.enter="onPortCommit" /></div>
        <div class="address-preview"><span class="tag">{{ optSocks5 ? 'SOCKS5' : 'HTTP' }}</span><code>{{ optAllowLan ? '0.0.0.0' : '127.0.0.1' }}:{{ connected ? localPort : displayPort }}</code></div>
        <Transition name="fade"><div v-if="unsaved && !saving" class="action-row"><button class="btn sm" :disabled="!ready || connected" @click="onPortCommit">保存设置</button><button class="btn quiet sm" @click="discardDraft">撤销修改</button></div></Transition>
        <div class="appearance"><span><strong>外观</strong><small>主界面与设置窗口同步，立即生效</small></span><SegTabs v-model="theme" class="theme-seg" :items="themeItems" label="外观" /></div>
      </section>

      <TunPanel v-else-if="section === 'tun'" key="tun" class="card panel" />
      <section v-else-if="section === 'process'" key="process" class="card panel" aria-label="进程代理">
        <CandyToggle v-model="optProcessProxy" label="启用进程代理" description="只让列表中的应用走代理，其余直连" :disabled="!ready || saving || connected" @change="onProcessProxyChange" />
        <label class="field-label" for="process-names">进程文件名 · 每行一个</label>
        <textarea id="process-names" v-model="processNames" class="field mono process-input"
          placeholder="chrome.exe&#10;firefox.exe" :disabled="!ready || connected" spellcheck="false" />
        <div class="action-row"><button class="btn sm" :disabled="!ready || saving || connected" @click="save"><span v-if="saving" class="spin" aria-hidden="true"></span>{{ saving ? '保存中…' : '保存' }}</button><button v-if="unsaved && !saving" class="btn quiet sm" @click="discardDraft">撤销</button></div>
        <details class="hint process-details">
          <summary>进程代理说明</summary>
          <p>列表中的应用走代理，其他应用直连；进程名不区分大小写。断开后自动卸载驱动。</p>
          <p>仅连接进程代理时为驱动助手请求管理员授权；主界面无需提权。同名进程均适用，其他名称的子进程需单独添加。</p>
          <p>DNS（UDP/TCP 53）通过节点使用 1.1.1.1（TCP）；系统 DNS 服务与加密 DNS 不改写。</p>
          <p>omhy-direct 与 omhy-turtleor 均使用 COPA 和 Blink，支持 TCP 与 UDP 转发。</p>
          <p>随附驱动为评估版，存在连接数量限制。断开或退出后不再限制应用直连。</p>
        </details>
      </section>

      <section v-else key="relay" class="card panel" aria-label="局域网中继">
        <CandyToggle v-model="relayOn" label="开启 SS 中继" :description="connected ? '让局域网设备经本机连接' : '建立连接后才可开启'" :disabled="!ready || !connected || relaySaving || relayBusy" @change="onRelayChange" />
        <div class="relay-row">
          <label class="field-label">端口<CandyInput v-model="relayPort" placeholder="8388" inputmode="numeric" :disabled="!ready || relayOn || relayBusy" @blur="saveRelay" @keyup.enter="saveRelay" /></label>
          <label class="field-label">连接密码<CandyInput v-model="relayPassword" placeholder="输入或生成密码" :disabled="!ready || relayOn || relayBusy" @blur="saveRelay" @keyup.enter="saveRelay" /></label>
          <button class="dice-btn" :class="{ rolling: diceSpin }" :disabled="!ready || relayOn || relayBusy || relaySaving || diceSpin" title="生成密码" aria-label="生成密码" @click="genPassword">
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="3" y="3" width="18" height="18" rx="4" /><circle cx="8.5" cy="8.5" r="1.3" fill="currentColor" stroke="none"/><circle cx="15.5" cy="15.5" r="1.3" fill="currentColor" stroke="none"/><circle cx="15.5" cy="8.5" r="1.3" fill="currentColor" stroke="none"/><circle cx="8.5" cy="15.5" r="1.3" fill="currentColor" stroke="none"/></svg>
          </button>
        </div>
        <div class="action-row"><button class="btn sm" :disabled="!ready || relayOn || relayBusy || relaySaving" @click="saveRelay">{{ relaySaving ? '保存中…' : '保存' }}</button><button v-if="relayUnsaved && !relaySaving && !relayOn" class="btn quiet sm" @click="discardRelay">撤销</button></div>
        <div class="relay-info"><span>加密方式</span><span class="tag">AES-128-GCM</span></div>
      </section>
      </Transition>
      <footer class="settings-footer">
        <span role="status" class="save-state" :class="{ busy: !ready || saving || relaySaving, dirty: unsaved || relayUnsaved }"><i aria-hidden="true"></i>{{ !ready ? '加载中…' : saving || relaySaving ? '保存中…' : unsaved || relayUnsaved ? '有未保存的修改' : '已保存' }}</span>
        <span v-if="connected">断开后可修改</span>
      </footer>
    </div>

    <ModalDialog :open="modal.open" :title="modal.title" :lines="modal.lines" :danger="modal.danger" @close="modal.open = false" />
  </div>
</template>

<style scoped>
.win {
  display: flex;
  flex-direction: column;
  height: 100%;
}

.opt-body {
  position: relative;
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-height: 0;
  overflow-y: auto;
  padding: 22px 22px 14px;
}

.panel {
  padding: 18px 20px;
  flex: none;
}

.options-header { display: flex; align-items: flex-end; justify-content: space-between; gap: 12px; flex: none; }
.options-header h1 { font-size: 20px; font-weight: 650; letter-spacing: -.02em; }
.options-header .sub { margin-top: 3px; font-size: 11.5px; color: var(--muted); }
.settings-nav { display: grid; flex: none; }
.tag { padding: 2px 7px; border-radius: 6px; font-size: 10px; font-weight: 600; color: var(--brand-ink); background: var(--brand-soft); }
.save-state { display: inline-flex; align-items: center; gap: 6px; }
.save-state i { width: 6px; height: 6px; border-radius: 50%; background: var(--green-500); transition: background .3s ease; }
.save-state.dirty i { background: #d9a441; }
.save-state.busy i { background: #d9a441; animation: pulse-amber 1.1s ease-in-out infinite; }
.panel :deep(.toggle-row) { min-height: 49px; border-radius: 0; padding: 12px 0; }
.panel :deep(.toggle-row + .toggle-row) { border-top: 1px solid var(--line); }
.port-setting { display: grid; grid-template-columns: 1fr 100px; gap: 16px; align-items: center; border-top: 1px solid var(--line); margin-top: 8px; padding-top: 16px; }
.port-setting label { display: flex; flex-direction: column; gap: 4px; }
.port-setting strong { font-size: 13px; font-weight: 400; }
.port-setting small { font-size: 10px; color: var(--muted); }
.address-preview { display: flex; align-items: center; gap: 10px; padding: 4px 0; margin-top: 16px; color: var(--muted); }

.address-preview code { font-size: 12px; user-select: text; }
.panel > .field-label { display: block; font-size: 12px; margin-top: 14px; }
.relay-row .field-label { gap: 8px; }
.action-row { display: flex; align-items: center; gap: 8px; margin-top: 12px; flex-wrap: wrap; }
.process-details { padding-top: 12px; border-top: 1px solid var(--line); }
.process-details summary { cursor: pointer; font-size: 11px; }
.process-details p { margin-top: 8px; font-weight: 400; }
.settings-footer { margin-top: auto; padding: 0 2px; display: flex; justify-content: space-between; gap: 10px; color: var(--muted); font-size: 10px; flex: none; }
.appearance { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-top: 14px; padding-top: 14px; border-top: 1px solid var(--line); }
.appearance > span { display: flex; flex-direction: column; gap: 4px; }
.appearance strong { font-size: 13px; font-weight: 400; }
.appearance small { font-size: 10px; color: var(--muted); }
.theme-seg { flex: none; }
.relay-info { display: flex; align-items: center; justify-content: space-between; padding: 16px 0 0; border-top: 1px solid var(--line); margin-top: 22px; font-size: 11px; color: var(--muted); }

.process-input { display: block; min-height: 114px; margin: 8px 0; }

.hint {
  margin-top: 14px;
  font-size: 11.5px;
  font-weight: 600;
  color: var(--muted);
  line-height: 1.6;
}

.relay-row {
  display: grid;
  grid-template-columns: 80px minmax(0, 1fr) 38px;
  gap: 8px;
  margin-top: 0;
  align-items: end;
}

.dice-btn {
  height: 38px;
  border: none;
  border-radius: 12px;
  cursor: pointer;
  color: #fff;
  display: grid;
  place-items: center;
  background: var(--sakura-soft);
  color: var(--sakura-strong);
  box-shadow: none;
  transition: transform 0.15s cubic-bezier(0.34, 1.56, 0.64, 1), filter 0.2s ease, opacity 0.4s ease;
}

.dice-btn:hover:not(:disabled) {
  filter: brightness(1.08);
  transform: translateY(-2px);
}

.dice-btn:active:not(:disabled) {
  transform: scale(0.88);
}

.dice-btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.dice-btn.rolling svg {
  animation: dice-wiggle 0.5s ease;
}

@media (max-width: 460px) {
  .opt-body { padding: 16px; }
  .panel { padding: 16px; }
  .settings-nav button { gap: 4px; font-size: 11px; }
  .relay-row { grid-template-columns: 65px minmax(0, 1fr) 36px; }
}

@media (max-height: 560px) {
  .opt-body { padding: 14px 16px; gap: 10px; }
  .options-header h1 { font-size: 19px; }
  .panel { padding: 14px 16px; }
  .panel :deep(.toggle-row) { padding-top: 9px; padding-bottom: 9px; }
  .port-setting { padding-top: 12px; }
  .address-preview { margin-top: 12px; }
  .process-input { min-height: 94px; }
  .relay-info { margin-top: 16px; }
}

@keyframes dice-wiggle {
  0% { transform: rotate(0); }
  25% { transform: rotate(-25deg) scale(1.15); }
  50% { transform: rotate(20deg) scale(1.15); }
  75% { transform: rotate(-10deg); }
  100% { transform: rotate(0); }
}
</style>
