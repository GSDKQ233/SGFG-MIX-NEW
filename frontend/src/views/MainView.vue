<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { Window } from '@wailsio/runtime'
import { api, onLog, onOptions, onScan, onState } from '../bridge'
import { showToast } from '../toast'
import { formatTraffic } from '../traffic'
import CandyButton from '../components/CandyButton.vue'
import StatusOrb from '../components/StatusOrb.vue'
import Sparkline from '../components/Sparkline.vue'
import SegTabs from '../components/SegTabs.vue'
import { candyBurst } from '../confetti'
import ModalDialog from '../components/ModalDialog.vue'
import TitleBar from '../components/TitleBar.vue'
import TurtleRunner from '../components/TurtleRunner.vue'
import { desktop, type State as DesktopState } from '../desktopBridge'

const emit = defineEmits<{(e:'manage'):void}>()
const desktopState = ref<DesktopState>({active:false})
let desktopTimer: number | undefined
let desktopReading = false
async function refreshDesktop() {
  if (desktopReading || document.hidden || location.hash === '#/manage') return
  desktopReading = true
  try { desktopState.value = await desktop<DesktopState>('status') } catch {} finally { desktopReading = false }
}
onMounted(() => { void refreshDesktop(); desktopTimer=window.setInterval(refreshDesktop,4000) })
onUnmounted(() => window.clearInterval(desktopTimer))

interface TransportItem {
  key: string
  title: string
}

const transports: TransportItem[] = [
  { key: 'omhy-direct', title: '直连' },
  { key: 'omhy-turtleor', title: 'Turtleor' },
]

const connected = ref(false)
const connecting = ref(false)
const activeTransport = ref('')
const nodeLabel = ref('未选择传输方式')
const nodeName = ref('')
const nodeHost = ref('')
const hopPort = ref(0)
const localPort = ref(7788)
const latency = ref(-1)
const latencyTick = ref(0)
const reachable = ref(true)
const scanning = ref(false)
const scanAttempt = ref(0)
const scanHost = ref('')
const version = ref('')
const traffic = ref({ upload: 0, download: 0 })
const uploadDisplay = computed(() => formatTraffic(traffic.value.upload).split(' '))
const downloadDisplay = computed(() => formatTraffic(traffic.value.download).split(' '))
let trafficTimer: number | undefined
let trafficRequest = 0

const HISTORY = 40
const downRates = ref<number[]>(Array(HISTORY).fill(0))
const upRates = ref<number[]>(Array(HISTORY).fill(0))
const rate = ref({ up: 0, down: 0 })
let lastSample: { t: number; up: number; down: number } | undefined
const rateText = (n: number) => formatTraffic(n) + '/s'

function sample(up: number, down: number) {
  const now = performance.now()
  if (lastSample && now > lastSample.t) {
    const dt = (now - lastSample.t) / 1000
    // A counter that went backwards means a new session; restart the graph.
    const du = up >= lastSample.up ? (up - lastSample.up) / dt : 0
    const dd = down >= lastSample.down ? (down - lastSample.down) / dt : 0
    rate.value = { up: du, down: dd }
    upRates.value = [...upRates.value.slice(1 - HISTORY), du]
    downRates.value = [...downRates.value.slice(1 - HISTORY), dd]
  }
  lastSample = { t: now, up, down }
}

async function refreshTraffic() {
  const request = ++trafficRequest
  try {
    const snapshot = await api.traffic()
    if (request === trafficRequest) {
      traffic.value = snapshot
      sample(snapshot.upload, snapshot.download)
    }
  } catch {}
}

const optSocks5 = ref(false)
const optAllowLan = ref(false)
const optCustomPort = ref(0)
const optSysProxy = ref(false)
const connectedAt = ref(0)
const nowTick = ref(Date.now())
let clockTimer: number | undefined
watch(connected, on => {
  window.clearInterval(clockTimer)
  connectedAt.value = on ? Date.now() : 0
  if (on) { nowTick.value = Date.now(); clockTimer = window.setInterval(() => { nowTick.value = Date.now() }, 1000) }
})
const uptime = computed(() => {
  const t = Math.max(0, Math.floor((nowTick.value - connectedAt.value) / 1000))
  const h = Math.floor(t / 3600), m = Math.floor(t / 60) % 60, sec = t % 60
  return (h ? `${h}:` : '') + `${String(m).padStart(h ? 2 : 1, '0')}:${String(sec).padStart(2, '0')}`
})
const heroChips = computed(() => [
  { key: 'sys', on: optSysProxy.value, text: optSysProxy.value ? '系统代理' : '系统代理关' },
  { key: 'lan', on: optAllowLan.value, text: optAllowLan.value ? '局域网共享' : '仅本机' },
  ...(processProxyActive.value ? [{ key: 'proc', on: true, text: '进程代理' }] : []),
])
const processProxyActive = ref(false)
const tunActive = ref(false)
const endpoint = computed(() => `${optAllowLan.value ? '0.0.0.0' : '127.0.0.1'}:${connected.value ? localPort.value : optCustomPort.value || 7788}`)
const orbState = computed(() => connecting.value || scanning.value ? 'busy' : connected.value ? 'on' : 'idle')
const transportTitle = computed(() => transports.find(t => t.key === activeTransport.value)?.title || '')
const subline = computed(() => {
  if (scanning.value) return scanHost.value ? `第 ${scanAttempt.value || 1} 次尝试 · ${scanHost.value}` : '正在为你挑选可用节点'
  if (!activeTransport.value) return '先选一种传输方式，再建立连接'
  if (connected.value) return `${transportTitle.value} · ${tunActive.value ? 'TUN 模式' : optSocks5.value ? 'SOCKS5 代理' : 'HTTP 代理'}${processProxyActive.value ? ' · 进程代理' : ''}`
  return `${transportTitle.value} · 已就绪，可以连接`
})
const latencyClass = computed(() => !reachable.value ? 'bad' : latency.value < 0 ? '' : latency.value < 150 ? 'good' : latency.value < 300 ? 'fair' : 'slow')
const statusText = computed(() => connecting.value ? (connected.value ? '正在断开' : '正在连接') : connected.value ? (tunActive.value ? 'TUN 已启动' : '已连接') : scanning.value ? '正在选择节点' : '未连接')

const copied = ref(false)
let copiedTimer: number | undefined
function selectEndpoint() {
  const el = document.querySelector('.copy-address span')
  const sel = window.getSelection()
  if (!el || !sel) return
  const range = document.createRange()
  range.selectNodeContents(el)
  sel.removeAllRanges()
  sel.addRange(range)
}
async function copyEndpoint() {
  try {
    await navigator.clipboard.writeText(endpoint.value)
    copied.value = true
    window.clearTimeout(copiedTimer)
    copiedTimer = window.setTimeout(() => (copied.value = false), 1400)
    showToast('ok', '代理地址已复制')
  } catch {
    selectEndpoint()
    showToast('error', '没能写入剪贴板，地址已选中，按 Ctrl+C 复制')
  }
}

const modal = reactive({ open: false, title: '', lines: [] as string[], danger: false })

interface LogLine {
  id: number
  level: string
  msg: string
  time: string
}
const logs = ref<LogLine[]>([])
let logId = 1

const logFilter = ref('all')
const shownLogs = computed(() => logFilter.value === 'all' ? logs.value : logs.value.filter(l => logFilter.value === 'error' ? l.level === 'error' : l.level === 'warn' || l.level === 'error'))
const problemCount = computed(() => logs.value.filter(l => l.level === 'warn' || l.level === 'error').length)
const logTabs = computed(() => [
  { key: 'all', label: '全部' },
  { key: 'warn', label: problemCount.value ? `提示 ${problemCount.value}` : '提示' },
  { key: 'error', label: '错误' },
])
async function copyLogs() {
  try {
    await navigator.clipboard.writeText(shownLogs.value.slice().reverse().map(l => `${l.time} [${l.level}] ${l.msg}`).join('\n'))
    showToast('ok', '日志已复制')
  } catch { showToast('error', '复制失败') }
}

function pushLog(level: string, msg: string) {
  logs.value.unshift({ id: logId++, level, msg, time: new Date().toLocaleTimeString('zh-CN', { hour12: false }) })
  if (logs.value.length > 60) logs.value.pop()
}

function showModal(title: string, lines: string[], danger = false) {
  modal.title = title
  modal.lines = lines
  modal.danger = danger
  modal.open = true
}

async function pickTransport(t: TransportItem) {
  if (connected.value) {
    showToast('warn', '请先断开连接再切换传输方式')
    return
  }
  if (scanning.value || connecting.value) return
  activeTransport.value = t.key
  nodeLabel.value = '正在分配节点...'
  nodeName.value = ''
  nodeHost.value = ''
  reachable.value = true
  hopPort.value = 0
  latency.value = -1
  scanning.value = true
  scanAttempt.value = 0
  scanHost.value = ''
  try {
    const res = await api.selectTransport(t.key)
    if (res.err) {
      nodeLabel.value = '未选择传输方式'
      activeTransport.value = ''
      showToast('error', res.err)
      return
    }
    nodeLabel.value = res.nodeLabel
    nodeName.value = res.nodeName
    nodeHost.value = res.host
    hopPort.value = res.port
    latency.value = res.latency
    reachable.value = res.reachable
    latencyTick.value++
    if (!res.reachable) {
      showToast('error', '节点 ping 不通', 1500)
      showModal('节点 ping 不通', [
        '可以按下面的顺序排查：',
        `1. 确认节点域名能解析：nslookup ${res.host}`,
        '2. 重新点一下传输方式，换一个节点',
        '3. 如果你的网络禁用了 ping，这条提示可以忽略',
      ])
    }
  } catch (e: any) {
    nodeLabel.value = '未选择传输方式'
    activeTransport.value = ''
    showToast('error', String(e))
  } finally {
    scanning.value = false
  }
}

const connectBtn = ref<InstanceType<typeof CandyButton> | null>(null)
function celebrate() {
  const el = (connectBtn.value as unknown as { $el?: HTMLElement } | null)?.$el
  if (!el) return
  const r = el.getBoundingClientRect()
  candyBurst(r.left + r.width / 2, r.top + r.height / 2)
}

async function toggleConnect() {
  if (connecting.value || scanning.value) return
  if (!connected.value) {
    if (!activeTransport.value) {
      showToast('error', '先选一种传输方式')
      return
    }
    connecting.value = true
    try {
      const err = await api.connect()
      if (err) {
        showToast('error', err, 3000)
      } else {
        connected.value = true
        celebrate()
      }
    } catch (e: unknown) {
      showToast('error', String(e), 3000)
    } finally {
      connecting.value = false
    }
  } else {
    connecting.value = true
    try {
      const err = await api.disconnect()
      if (err) {
        showToast('error', err)
      } else {
        connected.value = false
      }
    } catch (e: unknown) {
      showToast('error', String(e), 3000)
    } finally {
      connecting.value = false
    }
  }
}

function openTelegram() {
  window.open('https://t.me/sgfangun', '_blank')
}

function openOptions() {
  api.openOptions()
}

let pingTimer: number | undefined

async function refreshLatency() {
  if (!nodeName.value || tunActive.value) return
  try {
    const res = await api.pingSelected()
    if (res.err) return
    reachable.value = res.reachable
    latency.value = res.latency
    latencyTick.value++
  } catch {}
}

function onKey(ev: KeyboardEvent) {
  if (!(ev.ctrlKey || ev.metaKey) || location.hash === '#/manage') return
  if (ev.key === ',') { ev.preventDefault(); openOptions() }
  else if (ev.key === 'Enter') { ev.preventDefault(); void toggleConnect() }
}

onMounted(async () => {
  window.addEventListener('keydown', onKey)
  pingTimer = window.setInterval(refreshLatency, 10000)
  trafficTimer = window.setInterval(refreshTraffic, 1000)
  void refreshTraffic()
  onScan((e) => {
    if (scanning.value && scanHost.value && e.host && e.host !== scanHost.value) {
      showToast('warn', '节点无响应，自动切换节点')
    }
    scanAttempt.value = e.attempt
    scanHost.value = e.host
  })
  onLog((e) => pushLog(e.level, e.msg))
  onOptions((o) => {
    optSocks5.value = o.useSocks5
    optAllowLan.value = o.allowLan
    optCustomPort.value = o.localPort
    optSysProxy.value = !!o.sysProxy
  })
  onState((s) => {
    void refreshTraffic()
    connected.value = s.state === 'connected'
    processProxyActive.value = s.processProxy
    tunActive.value = s.transport === 'tun'
    if (s.localPort) localPort.value = s.localPort
    if (s.nodeLabel && connected.value) {
      nodeLabel.value = s.nodeLabel
      nodeName.value = s.nodeName
      hopPort.value = s.port
    }
  })
  try {
    version.value = await api.version()
  } catch {}
  try {
    const error = await api.settingsError()
    if (error) {
      pushLog('error', error)
      showModal('本地设置读取失败', [error, '这次先用默认设置运行，原文件没有改动。修好文件后重新打开应用即可。'], true)
    }
  } catch {}
  try {
    const o = await api.options()
    optSocks5.value = o.useSocks5
    optAllowLan.value = o.allowLan
    optCustomPort.value = o.localPort
    optSysProxy.value = !!o.sysProxy
  } catch {}
  try {
    const s = await api.status()
    connected.value = s.state === 'connected'
    processProxyActive.value = s.processProxy
    tunActive.value = s.transport === 'tun'
    if (s.localPort) localPort.value = s.localPort
    if (s.transport) {
      activeTransport.value = s.transport
      nodeLabel.value = s.nodeLabel
      nodeName.value = s.nodeName
      nodeHost.value = s.host
      hopPort.value = s.port
    }
  } catch {}
})

onUnmounted(() => {
  window.removeEventListener('keydown', onKey)
  window.clearTimeout(copiedTimer)
  if (pingTimer !== undefined) window.clearInterval(pingTimer)
  if (trafficTimer !== undefined) window.clearInterval(trafficTimer)
  window.clearInterval(clockTimer)
  trafficRequest++
})
</script>

<template>
  <div class="win">
    <TitleBar title="SGFG" :version="version" show-min show-max @close="Window.Close()" />
    <main class="dashboard">
      <header class="dashboard-header rise">
        <div class="brand">
          <h1>神龟翻滚</h1>
          <span class="brand-sub">SGFG NextGen</span>
        </div>
        <div class="header-trail" aria-hidden="true"><TurtleRunner /></div>
        <button class="manage-chip" aria-label="打开桌面管理" @click="emit('manage')">
          <span class="status-dot" :class="{ on: desktopState.active }"></span>
          桌面管理<span v-if="desktopState.active" class="chip-node">{{ desktopState.mode === 'tun' ? 'TUN' : '本机' }} · {{ desktopState.node }}</span>
          <svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="m6 4 4 4-4 4"/></svg>
        </button>
        <button class="btn plain icon settings-btn" title="偏好设置（Ctrl+,）" aria-label="偏好设置" @click="openOptions">
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><path d="M4 7h16M4 17h16"/><circle cx="9" cy="7" r="2.6" fill="currentColor" stroke="none"/><circle cx="15" cy="17" r="2.6" fill="currentColor" stroke="none"/></svg>
        </button>
      </header>

      <div class="top-grid">
        <section class="card hero rise" :class="{ live: connected, busy: connecting || scanning, pink: activeTransport === 'omhy-turtleor' }" aria-label="连接信息">
          <svg class="shell-mark" viewBox="0 0 240 220" aria-hidden="true"><g fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"><polygon points="120.0,72.0 152.9,91.0 152.9,129.0 120.0,148.0 87.1,129.0 87.1,91.0"/><polygon points="185.8,72.0 218.7,91.0 218.7,129.0 185.8,148.0 152.9,129.0 152.9,91.0"/><polygon points="54.2,72.0 87.1,91.0 87.1,129.0 54.2,148.0 21.3,129.0 21.3,91.0"/><polygon points="152.9,129.0 185.8,148.0 185.8,186.0 152.9,205.0 120.0,186.0 120.0,148.0"/><polygon points="87.1,129.0 120.0,148.0 120.0,186.0 87.1,205.0 54.2,186.0 54.2,148.0"/><polygon points="152.9,15.0 185.8,34.0 185.8,72.0 152.9,91.0 120.0,72.0 120.0,34.0"/><polygon points="87.1,15.0 120.0,34.0 120.0,72.0 87.1,91.0 54.2,72.0 54.2,34.0"/><polygon points="218.7,129.0 251.6,148.0 251.6,186.0 218.7,205.0 185.8,186.0 185.8,148.0"/><polygon points="218.7,15.0 251.6,34.0 251.6,72.0 218.7,91.0 185.8,72.0 185.8,34.0"/></g></svg>
          <div class="hero-main">
            <StatusOrb :state="orbState" :pink="activeTransport === 'omhy-turtleor'" />
            <div class="hero-copy">
              <h2 aria-live="polite">
                <Transition name="slide" mode="out-in"><span :key="statusText">{{ statusText }}</span></Transition>
              </h2>
              <p class="hero-sub">{{ subline }}</p>
              <div class="hero-chips">
                <span v-if="connected" class="hero-chip time" title="本次连接时长"><svg viewBox="0 0 16 16" width="11" height="11" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="8" cy="8" r="6"/><path d="M8 5v3l2 1.5"/></svg>{{ uptime }}</span>
                <span v-for="c in heroChips" :key="c.key" class="hero-chip" :class="{ on: c.on }">{{ c.text }}</span>
              </div>
            </div>
          </div>

          <div class="stats" role="list">
            <div class="stat" role="listitem"><span class="stat-label">节点</span><strong :title="nodeHost || nodeLabel">{{ nodeName || '—' }}</strong></div>
            <div class="stat" role="listitem"><span class="stat-label">端口</span><strong>{{ hopPort || '—' }}</strong></div>
            <div class="stat" role="listitem">
              <span class="stat-label" title="ICMP 延迟，每 10 秒刷新">延迟</span>
              <strong :key="latencyTick" class="latency" :class="latencyClass"><i class="lat-dot" aria-hidden="true"></i>{{ !reachable ? '超时' : latency >= 0 ? latency : '—' }}<small v-if="reachable && latency >= 0"> ms</small></strong>
            </div>
          </div>

          <div class="hero-actions" role="group" aria-label="连接操作">
            <div class="endpoint">
              <span class="protocol-tag">{{ optSocks5 ? 'SOCKS5' : 'HTTP' }}</span>
              <button class="copy-address" :class="{ copied }" title="复制代理地址" aria-label="复制代理地址" @click="copyEndpoint">
                <span>{{ endpoint }}</span>
                <svg v-if="!copied" viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.3"><rect x="5" y="5" width="8" height="8" rx="2"/><path d="M10 3V2H2v8h1"/></svg>
                <svg v-else viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m3.5 8.5 3 3 6-7"/></svg>
              </button>
            </div>
            <CandyButton ref="connectBtn" class="connect-btn" size="lg" :variant="connected ? 'danger' : 'primary'" :loading="connecting"
              :disabled="(!activeTransport && !connected) || scanning" :title="scanning ? '正在探测节点，探测完成后可连接' : activeTransport || connected ? 'Ctrl+Enter' : '先选一种传输方式'"
              :aria-label="connecting ? statusText : connected ? '断开连接' : '建立连接'" @click="toggleConnect">
              <svg v-if="!connecting" viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><path d="M12 3v9M6.3 5.8a8 8 0 1 0 11.4 0"/></svg>
              {{ connecting ? (connected ? '正在断开…' : '正在连接…') : connected ? '断开连接' : '建立连接' }}
            </CandyButton>
          </div>
        </section>

        <div class="side rise">
          <section class="card transports" aria-label="传输方式">
            <div class="card-title">传输方式</div>
            <div class="transport-list">
              <button v-for="(t, index) in transports" :key="t.key" class="transport"
                :class="{ selected: activeTransport === t.key, turtleor: index === 1, searching: scanning && activeTransport === t.key }"
                :aria-pressed="activeTransport === t.key" :aria-busy="scanning && activeTransport === t.key"
                :title="connected ? '断开后可切换' : scanning && activeTransport === t.key ? `${scanHost} · ${scanAttempt}` : t.key"
                :disabled="connected || connecting || scanning" @click="pickTransport(t)">
                <span class="transport-icon" aria-hidden="true">
                  <svg v-if="index === 0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="m13 3-9 11h7l-1 7 10-12h-7l1-6Z"/></svg>
                  <svg v-else viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M4 16a8 8 0 0 1 16 0H4ZM8 16l-2 3m10-3 2 3M12 8v8M5 12h14M20 14h1a2 2 0 0 1 0 4h-1M2 16h2"/></svg>
                </span>
                <span class="transport-copy"><strong>{{ t.title }}</strong><small>{{ (connected || connecting) && activeTransport !== t.key ? '断开后可切换' : index === 0 ? '节点直接出网' : '节点经 WARP 出网' }}</small></span>
                <span class="selection-mark" aria-hidden="true"><svg v-if="activeTransport === t.key && !scanning" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m4 8 3 3 5-6"/></svg></span>
              </button>
            </div>
          </section>

          <section class="card traffic" aria-labelledby="traffic-heading" title="累计代理流量，下次连接清零">
            <div class="card-title" id="traffic-heading">流量</div>
            <div class="traffic-values">
              <div class="traffic-item up"><span class="traffic-label">↑ 上传</span><strong>{{ uploadDisplay[0] }}<small>{{ uploadDisplay[1] }}</small></strong><span class="traffic-rate">{{ rateText(rate.up) }}</span></div>
              <div class="traffic-item down"><span class="traffic-label">↓ 下载</span><strong>{{ downloadDisplay[0] }}<small>{{ downloadDisplay[1] }}</small></strong><span class="traffic-rate">{{ rateText(rate.down) }}</span></div>
            </div>
            <Sparkline class="traffic-spark" :down="downRates" :up="upRates" />
          </section>
        </div>
      </div>

      <section class="card log-panel rise" aria-labelledby="log-heading">
        <div class="log-heading">
          <div class="card-title" id="log-heading">日志</div>
          <SegTabs v-model="logFilter" class="log-filter" :items="logTabs" label="日志筛选" />
          <div class="log-tools">
            <button class="btn quiet sm" :disabled="!shownLogs.length" @click="copyLogs">复制</button>
            <button class="btn quiet sm" :disabled="!logs.length" @click="logs = []">清空</button>
          </div>
        </div>
        <div class="log-list" tabindex="0" aria-label="运行日志列表">
          <TransitionGroup name="list-anim">
            <div v-for="l in shownLogs" :key="l.id" class="log-line" :class="l.level"><i class="prompt" aria-hidden="true">›</i><time>{{ l.time }}</time><span class="log-message"><span v-if="l.level === 'error' || l.level === 'warn'" class="log-level">{{ l.level === 'error' ? '错误' : '提示' }}</span>{{ l.msg }}</span></div>
          </TransitionGroup>
          <div v-if="!shownLogs.length" class="empty">{{ logs.length ? '没有符合筛选的日志' : connected ? '已连接，暂时没有新日志' : connecting ? '正在连接，日志马上就到…' : '暂无日志，连接后会在这里显示运行情况' }}</div>
        </div>
      </section>
      <footer class="dashboard-footer"><span class="hint"><kbd class="kbd">Ctrl</kbd> + <kbd class="kbd">Enter</kbd> 连接/断开</span><button class="btn quiet sm" @click="openTelegram">Telegram ↗</button></footer>
    </main>

    <ModalDialog :open="modal.open" :title="modal.title" :lines="modal.lines" :danger="modal.danger" @close="modal.open = false" />
  </div>
</template>

<style scoped>
.win { height: 100%; display: flex; flex-direction: column; }
.dashboard { flex: 1; min-height: 0; display: flex; flex-direction: column; gap: 14px; padding: 16px 22px 10px; overflow-y: auto; width: 100%; max-width: 1160px; margin: 0 auto; }

.dashboard-header { display: flex; align-items: center; gap: 14px; flex: none; }
.brand { display: flex; align-items: baseline; gap: 10px; flex: none; }
.brand h1 { font-size: 20px; font-weight: 650; letter-spacing: -0.02em; }
.brand-sub { font-size: 11px; letter-spacing: 0.08em; color: var(--faint); text-transform: uppercase; }
.header-trail { flex: 1; min-width: 60px; max-width: 280px; height: 40px; display: flex; margin-left: auto; opacity: 0.85; }
.manage-chip {
  flex: none; display: inline-flex; align-items: center; gap: 7px; height: 32px; padding: 0 10px 0 12px;
  border: 1px solid var(--line-strong); border-radius: 999px; background: var(--glass); color: var(--ink-2);
  font-size: 12px; font-weight: 550; cursor: pointer;
  transition: background var(--dur) ease, border-color var(--dur) ease, color var(--dur) ease, transform var(--dur-fast) var(--ease-spring);
}
.manage-chip:hover { background: var(--surface-solid); color: var(--brand-ink); border-color: #3a9d7240; }
.manage-chip:active { transform: scale(0.97); }
.manage-chip svg { opacity: 0.55; transition: transform var(--dur) var(--ease-out); }
.manage-chip:hover svg { transform: translateX(2px); opacity: 0.9; }
.chip-node { padding: 2px 7px; border-radius: 999px; font-size: 10.5px; color: var(--brand-ink); background: var(--brand-soft); }
.settings-btn { flex: none; border-radius: 50%; }

.top-grid { display: grid; grid-template-columns: minmax(0, 1.55fr) minmax(250px, 1fr); gap: 14px; flex: none; }
.side { display: flex; flex-direction: column; gap: 14px; min-width: 0; animation-delay: 0.06s; }

/* hero: a stage whose wash follows the connection state */
.hero {
  --stage: var(--idle-dot); --stage-soft: transparent;
  position: relative; overflow: hidden; display: flex; flex-direction: column; padding: 20px 22px 0;
  background: linear-gradient(160deg, var(--stage-soft), transparent 58%), var(--card);
}
.hero.live { --stage: var(--brand); --stage-soft: color-mix(in srgb, var(--brand) 16%, transparent); }
.hero.live.pink { --stage: var(--sakura); --stage-soft: color-mix(in srgb, var(--sakura) 18%, transparent); }
.hero.busy { --stage: var(--amber); --stage-soft: color-mix(in srgb, var(--amber) 12%, transparent); }
.hero::after { content: ''; position: absolute; left: 0; top: 0; bottom: 0; width: 3px; background: var(--stage); opacity: 0.9; transition: background 0.6s ease; }
.hero::before { content: none; }
.shell-mark { position: absolute; right: -70px; top: -40px; width: 260px; height: 238px; color: var(--stage); opacity: 0.16; pointer-events: none; transition: color 0.6s ease, transform 1.2s var(--ease-out); }
.hero.live .shell-mark { opacity: 0.22; transform: rotate(-6deg) scale(1.04); }
.hero.busy .shell-mark { animation: shell-breathe 2.4s ease-in-out infinite; }
@keyframes shell-breathe { 50% { opacity: 0.3; transform: scale(1.03); } }
.hero-main { position: relative; flex: 1; display: flex; align-items: center; gap: 20px; min-height: 96px; }
.hero-copy { min-width: 0; }
.hero-copy h2 { position: relative; font-size: 30px; font-weight: 760; letter-spacing: -0.04em; line-height: 1.2; min-height: 36px; }
.hero.live .hero-copy h2 { color: color-mix(in srgb, var(--stage) 70%, var(--ink)); }
.hero-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
.hero-chip { display: inline-flex; align-items: center; gap: 5px; height: 22px; padding: 0 9px; border-radius: 6px; font-size: 10.5px; color: var(--muted); background: var(--surface-2); border: 1px solid var(--line); font-variant-numeric: tabular-nums; }
.hero-chip.on { color: var(--brand-ink); background: var(--brand-soft); border-color: transparent; }
.hero-chip.time { color: var(--ink-2); font-family: var(--font-mono); }
.hero.pink .hero-chip.on { color: var(--sakura-strong); background: var(--sakura-soft); }
.hero-sub { margin-top: 4px; font-size: 12px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

.stats { position: relative; display: grid; grid-template-columns: 1.2fr 1fr 1fr; margin: 12px -22px 0; border-top: 1px solid var(--line); }
.stat { display: flex; flex-direction: column; gap: 5px; min-width: 0; padding: 12px 22px 14px; }
.stat + .stat { border-left: 1px solid var(--line); }
.stat-label { font-size: 10px; font-weight: 700; letter-spacing: 0.14em; color: var(--faint); }
.stat strong { font-size: 19px; font-weight: 700; letter-spacing: -0.02em; font-variant-numeric: tabular-nums; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; animation: tick 0.4s var(--ease-out); }
.stat small { font-weight: 500; font-size: 10.5px; color: var(--muted); letter-spacing: 0; }
.latency { display: inline-flex; align-items: center; gap: 7px; }
.lat-dot { width: 7px; height: 8px; clip-path: polygon(50% 0, 100% 25%, 100% 75%, 50% 100%, 0 75%, 0 25%); background: var(--idle-dot); flex: none; }
.latency.good .lat-dot { background: var(--green-500); }
.latency.fair .lat-dot { background: #d9a441; }
.latency.slow .lat-dot, .latency.bad .lat-dot { background: var(--danger); }
.latency.bad { color: var(--danger); }
@keyframes tick { from { opacity: 0.35; transform: translateY(3px); } to { opacity: 1; transform: none; } }

.hero-actions { position: relative; display: grid; grid-template-columns: minmax(0, 1fr) 168px; align-items: center; gap: 16px; margin: 0 -22px; padding: 12px 22px; border-top: 1px solid var(--line); background: var(--wash); }
.endpoint { display: flex; align-items: center; gap: 8px; min-width: 0; }
.protocol-tag { flex: none; padding: 3px 8px; border-radius: 5px; font-size: 10px; font-weight: 700; letter-spacing: 0.08em; color: #fff; background: var(--stage); transition: background 0.6s ease; }
.hero:not(.live) .protocol-tag { color: var(--brand-ink); background: var(--brand-soft); }
.copy-address {
  display: inline-flex; align-items: center; gap: 8px; min-width: 0; border: 0; background: none; color: var(--ink-2);
  font-family: var(--font-mono); font-size: 12px; cursor: pointer; padding: 4px 6px; border-radius: 6px; user-select: text;
  transition: background var(--dur-fast) ease, color var(--dur-fast) ease;
}
.copy-address span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.copy-address svg { flex: none; opacity: 0.5; }
.copy-address:hover { color: var(--ink); background: var(--surface-3); }
.copy-address.copied { color: var(--brand-ink); }
.copy-address.copied svg { opacity: 1; animation: pop-in 0.35s var(--ease-spring); }
@keyframes pop-in { from { transform: scale(0.4); } to { transform: scale(1); } }
.connect-btn { width: 100%; }

/* transports */
.transports, .traffic { padding: 14px 16px; }
.transport-list { display: grid; gap: 8px; margin-top: 10px; }
.transport {
  --accent: var(--brand); --accent-soft: var(--brand-soft);
  position: relative; overflow: hidden; display: flex; align-items: center; gap: 11px; text-align: left; padding: 10px 12px;
  border: 1px solid var(--line); border-radius: var(--radius-md); background: var(--glass-soft); cursor: pointer;
  transition: border-color var(--dur) ease, background var(--dur) ease, transform var(--dur-fast) var(--ease-spring), box-shadow var(--dur) ease;
}
.transport.turtleor { --accent: var(--sakura); --accent-soft: var(--sakura-soft); }
.transport:hover:not(:disabled) { background: var(--surface-solid); box-shadow: var(--shadow-sm); transform: translateY(-1px); }
.transport:active:not(:disabled) { transform: scale(0.985); }
.transport.selected { border-color: color-mix(in srgb, var(--accent) 45%, transparent); background: linear-gradient(90deg, var(--accent-soft), transparent 140%); box-shadow: inset 3px 0 0 var(--accent); }
.transport:disabled { cursor: default; }
.transport:disabled:not(.selected) { opacity: 0.62; filter: saturate(0.6); }
:global([data-theme='dark']) .transport:disabled:not(.selected) { opacity: 0.78; }
.transport.searching::after {
  content: ''; position: absolute; inset: 0; pointer-events: none;
  background: linear-gradient(100deg, transparent 30%, var(--glass) 50%, transparent 70%); background-size: 220% 100%;
  animation: sheen 1.2s linear infinite;
}
@keyframes sheen { from { background-position: 120% 0; } to { background-position: -120% 0; } }
.transport-icon { width: 34px; height: 38px; display: grid; place-items: center; flex: none; clip-path: polygon(50% 0, 100% 25%, 100% 75%, 50% 100%, 0 75%, 0 25%); color: var(--accent); background: var(--accent-soft); transition: background var(--dur) ease, color var(--dur) ease; }
.transport.selected .transport-icon { color: #fff; background: var(--accent); }
.transport-icon svg { width: 19px; height: 19px; }
.transport-copy { min-width: 0; display: flex; flex-direction: column; gap: 2px; }
.transport-copy strong { font-size: 13.5px; font-weight: 700; letter-spacing: -0.01em; }
.transport-copy small { font-size: 10.5px; color: var(--muted); }
.selection-mark { width: 18px; height: 18px; margin-left: auto; flex: none; border: 1.5px solid var(--line-strong); border-radius: 50%; display: grid; place-items: center; transition: background var(--dur) ease, border-color var(--dur) ease; }
.selected .selection-mark { color: #fff; background: var(--accent); border-color: var(--accent); }
.selection-mark svg { width: 12px; height: 12px; animation: pop-in 0.35s var(--ease-spring); }
.searching .selection-mark { background: transparent; border-color: var(--line-strong); border-top-color: var(--accent); animation: spin-anim 0.8s linear infinite; }

/* traffic */
.traffic { display: flex; flex-direction: column; flex: 1; min-height: 0; }
.traffic-values { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; margin-top: 10px; }
.traffic-item { min-width: 0; display: flex; flex-direction: column; gap: 3px; }
.traffic-label { font-size: 10px; font-weight: 700; letter-spacing: 0.12em; color: var(--muted); }
.traffic-item.up .traffic-label { color: #51a580; }
.traffic-item.down .traffic-label { color: #c17c9c; }
.traffic-item strong { font-size: 24px; font-weight: 750; letter-spacing: -0.03em; font-variant-numeric: tabular-nums; white-space: nowrap; }
.traffic-item strong small { font-size: 10.5px; font-weight: 400; color: var(--muted); letter-spacing: 0; margin-left: 3px; }
.traffic-rate { font-size: 10.5px; color: var(--faint); font-variant-numeric: tabular-nums; }
.traffic-spark { margin-top: auto; padding-top: 8px; }

/* logs: a small terminal */
.log-panel { flex: 1; min-height: 120px; display: flex; flex-direction: column; overflow: hidden; background: var(--term-bg); border-color: #00000030; box-shadow: var(--shadow), inset 0 1px 0 #ffffff0a; animation-delay: 0.1s; }
.log-heading { display: flex; align-items: center; gap: 12px; padding: 9px 12px 8px 16px; border-bottom: 1px solid var(--term-line); }
.log-panel .card-title { color: var(--term-dim); }
.log-filter { background: #ffffff0a !important; border-color: #ffffff10 !important; }
.log-filter :deep(button) { min-height: 24px; padding: 0 10px; font-size: 11px; color: var(--term-dim); }
.log-filter :deep(button[aria-selected='true']), .log-filter :deep(button.selected), .log-filter :deep(.active) { color: var(--term-ink); }
.log-filter :deep(.seg-thumb) { background: #ffffff16; box-shadow: none; }
.log-tools { margin-left: auto; display: flex; gap: 2px; }
.log-tools .btn.quiet { color: var(--term-dim); }
.log-tools .btn.quiet:hover:not(:disabled) { color: var(--term-ink); background: #ffffff10; }
.log-list { position: relative; flex: 1; min-height: 0; overflow-y: auto; padding: 6px 16px 10px; user-select: text; }
.log-line { display: grid; grid-template-columns: 10px 58px minmax(0, 1fr); gap: 10px; padding: 3px 0; font: 11px/1.7 var(--font-mono); border-bottom: 0; }
.prompt { font-style: normal; color: #4fbb8b; }
.log-line time { color: var(--term-dim); font-size: 10.5px; font-variant-numeric: tabular-nums; }
.log-message { overflow-wrap: anywhere; color: var(--term-ink); }
.log-level { display: inline-block; margin-right: 6px; padding: 0 5px; border-radius: 3px; font-size: 10px; line-height: 1.6; }
.log-line.warn .prompt, .log-line.warn .log-message { color: #e3b65f; }
.log-line.warn .log-level { color: #1b1408; background: #e3b65f; }
.log-line.error .prompt, .log-line.error .log-message { color: #f09bb1; }
.log-line.error .log-level { color: #2a0d15; background: #f09bb1; }
.log-list .empty { display: flex; align-items: center; justify-content: center; gap: 0; height: 100%; min-height: 50px; color: var(--term-dim); font-family: var(--font-mono); font-size: 11px; }
.log-list .empty::before { content: '$'; margin-right: 8px; color: #4fbb8b; }
.log-list .empty::after { content: ''; display: inline-block; width: 7px; height: 13px; margin-left: 4px; vertical-align: -2px; background: #4fbb8b; animation: caret 1.1s steps(1) infinite; }
@keyframes caret { 50% { opacity: 0; } }

.dashboard-footer { display: flex; align-items: center; justify-content: space-between; flex: none; margin-top: -6px; color: var(--faint); font-size: 10.5px; }
.hint { display: inline-flex; align-items: center; gap: 4px; }

@media (max-height: 640px) {
  .dashboard { gap: 10px; padding-top: 8px; padding-bottom: 6px; }
  .dashboard-header .manage-chip, .dashboard-header .settings-btn { height: 30px; }
  .hero { padding-top: 12px; }
  .hero-main { min-height: 0; gap: 14px; }
  .stats { margin-top: 8px; }
  .stat { padding: 8px 22px 10px; gap: 3px; }
  .stat strong { font-size: 17px; }
  .hero-copy h2 { font-size: 26px; }
  .orb-wrap, .hero-main :deep(.orb) { transform: scale(0.85); margin: -7px; }
  .hero-actions { padding: 9px 22px; }
  .transports, .traffic { padding: 11px 14px; }
  .transport-list { gap: 6px; margin-top: 8px; }
  .transport { padding: 7px 10px; }
  .transport-icon { width: 28px; height: 28px; }
  .traffic-values { margin-top: 6px; }
  .traffic-item strong { font-size: 17px; }
  .traffic .traffic-spark { height: 28px; padding-top: 0; margin-top: 6px; }
  .transport-copy small { font-size: 10px; }
  .log-panel { min-height: 96px; }
  .log-heading { padding-top: 7px; padding-bottom: 6px; }
  .dashboard-footer { margin-top: -4px; }
}
@media (max-width: 800px) {
  .dashboard { padding-left: 16px; padding-right: 16px; }
  .header-trail { display: none; }
  .manage-chip { margin-left: auto; }
  .top-grid { grid-template-columns: minmax(0, 1.4fr) minmax(230px, 1fr); }
  .hero-copy h2 { font-size: 24px; }
  .hero-actions { grid-template-columns: minmax(0, 1fr) 140px; gap: 10px; }
  .protocol-tag { padding: 3px 6px; }
}
@media (max-width: 640px) {
  .top-grid { grid-template-columns: 1fr; }
  .log-panel { flex: none; height: 200px; }
}
</style>
