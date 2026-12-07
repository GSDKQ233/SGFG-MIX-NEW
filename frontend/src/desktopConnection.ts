import type { State, StopIdentity } from './desktopBridge'

const protectedGuards = ['ARMING', 'ACTIVE', 'STOPPING']
const faults = ['LOCKED', 'UNAVAILABLE', 'OFFLINE']
const sessionId = (s: State) => /^[a-f0-9]{32}$/.test(s.session || '') ? s.session : undefined
const generationKnown = (s: State) => /^[a-f0-9]{32}$/.test(s.generation || '')
const transitions = ['starting', 'switching', 'reloading']
const localPhases = [...transitions, 'running', 'stopping']
const quiescent = (s: State) => s.guard === 'IDLE' && s.active === false
  && ![...transitions, 'stopping'].includes(s.phase || '')

type Tone = 'idle' | 'online' | 'pending' | 'fault' | 'unknown'
type Mode = 'tun' | 'proxy'
type StopResult = 'cancelled' | 'succeeded' | 'failed'
type StopRequest = ({mode: 'tun'} & StopIdentity) | {mode: 'proxy'; session: string}
interface ProxyFault {
  session: string
  generation?: string
  error: string
}
interface StopAttempt {
  target: StopIdentity
  outcome: 'requested' | 'succeeded' | 'failed'
  priorProxyFault?: ProxyFault
}
function inactiveProxyFault(s?: State): ProxyFault | undefined {
  if (!s || s.guard !== 'IDLE' || s.active !== false || s.localProxyActive !== false
      || s.authenticated !== false || s.mode !== 'proxy' || s.phase !== 'error'
      || typeof s.error !== 'string' || !s.error) return
  const session = sessionId(s)
  if (!session || (s.generation !== undefined && !generationKnown(s))) return
  return {session,generation:s.generation,error:s.error}
}
const sameProxyFault = (a?: ProxyFault, b?: ProxyFault) => !!a && !!b
  && a.session === b.session && a.generation === b.generation && a.error === b.error
const sameStop = (a: StopIdentity | undefined, b: StopIdentity) =>
  a?.session === b.session && a.generation === b.generation
function retainsPriorProxyFault(s: State, prior: ProxyFault, receipt: StopIdentity) {
  if (!sameStop(s.lastProtectedStop,receipt) || s.guard !== 'IDLE' || s.active !== false
      || s.authenticated !== false || s.localProxyActive !== false) return false
  const fault = inactiveProxyFault(s)
  if (fault) return sameProxyFault(fault,prior)
  if (s.error) return false
  // The independently read user file may be absent, or show a settled
  // version of one of the two known sessions. Neither is a newer fault.
  if (s.mode === undefined && s.phase === undefined)
    return s.session === undefined && s.generation === undefined
  if (s.phase !== 'stopped') return false
  if (s.mode === 'tun') return s.session === receipt.session && s.generation === receipt.generation
  return s.mode === 'proxy' && s.session === prior.session && s.generation === prior.generation
}
interface Observation {
  tone: Tone
  text: string
  short: string
  canStart: boolean
  canStop: boolean
  canSelectNode: boolean
  canRecover: boolean
  mode?: Mode
  node?: string
  awaitingStop: boolean
  stopNotice?: string
  connectionError?: string
}

// One timeline per application window. "active" only means the Windows event
// exists. It does not identify which mode owns it or prove an authenticated connection.
export function createDesktopConnection(read: () => Promise<State>, changed: (s: State | undefined, v: Observation) => void) {
  let state: State | undefined
  let latestRequest = 0
  let stop: StopAttempt | undefined
  let stopBeforeRequest: StopAttempt | undefined
  let protectedFence = false
  let lastIdleProxyFault: ProxyFault | undefined
  let confirmedPriorProxyFault: {fault: ProxyFault; receipt: StopIdentity} | undefined
  function isCurrentLocal(s: State) {
    return s.mode === 'proxy' && s.guard === 'IDLE' && s.active === true
      && s.localProxyActive === true && !!sessionId(s) && localPhases.includes(s.phase || '')
  }
  function stopRequest(): StopRequest | undefined {
    const s = state
    if (!s || s.active !== true || stop?.outcome === 'requested') return
    const session = sessionId(s)
    if (!session) return
    if (isCurrentLocal(s)) return {mode:'proxy',session}
    if (s.mode === 'tun' && (s.guard === 'ACTIVE' || s.guard === 'ARMING')
        && localPhases.includes(s.phase || '') && generationKnown(s) && s.generation)
      return {mode:'tun',session,generation:s.generation}
  }
  function observe(s?: State) {
    state = s
    if (!s) return
    // ARMING/STOPPING can coexist with user-scope status left by an earlier proxy.
    if (protectedGuards.includes(s.guard || '')) protectedFence = true
    const receipt = s.lastProtectedStop
    const fault = inactiveProxyFault(s)
    if (confirmedPriorProxyFault && !retainsPriorProxyFault(s,confirmedPriorProxyFault.fault,confirmedPriorProxyFault.receipt))
      confirmedPriorProxyFault = undefined
    if (s.guard === 'IDLE' && stop?.outcome === 'succeeded' && receipt && sameStop(receipt,stop.target)) {
      // Remember the known prior fault even if the first receipt arrives
      // without its user mirror. Rendering still needs the exact fault again.
      const prior = stop.priorProxyFault
      if (prior && prior.session !== receipt.session && retainsPriorProxyFault(s,prior,receipt))
        confirmedPriorProxyFault = {fault:prior,receipt:{...receipt}}
      stop = undefined
      protectedFence = false
    }
    if (!confirmedPriorProxyFault && s.guard === 'IDLE' && s.mode === 'proxy'
        && (s.active === false || s.localProxyActive === true)) lastIdleProxyFault = fault
    // Quiescence or an exact local Event can settle the current mode without
    // confirming the historical protected Stop (the receipt is checked above).
    if ((quiescent(s) || isCurrentLocal(s)) && stop?.outcome !== 'requested') protectedFence = false
  }
  function view(): Observation {
    const s = state
    const guard = s?.guard || ''
    const canRecover = faults.includes(guard)
    const awaitingStop = !!stop
    const proxyFault = inactiveProxyFault(s)
    const oldProxyFault = !!confirmedPriorProxyFault && sameProxyFault(proxyFault,confirmedPriorProxyFault.fault)
    const connectionError = s?.phase === 'error' && typeof s.error === 'string' && !oldProxyFault
      && (!awaitingStop || s.mode === 'tun' || s.localProxyActive === true
        || (proxyFault && !sameProxyFault(proxyFault,stop?.priorProxyFault))) ? s.error : undefined
    const stopNotice = stop?.outcome === 'failed' ? '上次 TUN 断开请求失败，没能确认已经停止。'
      : stop?.outcome === 'succeeded' ? '没有收到这次 TUN 断开的确认，请刷新状态后再看。' : undefined
    // Node selection is only a preference while idle. With a live generic
    // Event it would switch the active connection, so demand a known scope.
    const canSelectNode = !!s && stop?.outcome !== 'requested' && (s.active === false || (
      s.active === true && s.phase === 'running' && (isCurrentLocal(s) ||
        (s.mode === 'tun' && guard === 'ACTIVE' && !!sessionId(s) && generationKnown(s)))))
    const result = (tone: Tone, text: string, options: Partial<Observation> = {}): Observation =>
      ({tone, text, short:text, canStart:false, canStop:!!stopRequest(), canSelectNode, canRecover, awaitingStop, stopNotice, connectionError, ...options})
    if (guard === 'LOCKED') return result('fault','网络已隔离')
    if (guard === 'UNAVAILABLE' || guard === 'OFFLINE') {
      return result('fault', awaitingStop ? 'TUN 停止未确认，守护服务不可用' : '守护服务不可用，连接状态未知',
        {short: awaitingStop ? '断开待确认' : '状态未知'})
    }
    if (stop?.outcome === 'requested' || guard === 'STOPPING' || (guard === 'ACTIVE' && s?.mode === 'tun' && s.phase === 'stopping'))
      return result('pending','正在断开受保护 TUN',{short:'正在断开',canStop:false})
    if (stop && guard !== 'IDLE')
      return result('unknown','TUN 停止尚未确认',{short:'断开待确认'})
    if (guard === 'ARMING')
      return result('pending','正在启用 TUN 保护',{short:'启用保护中'})
    if (!s) return result('unknown','连接状态未知',{short:'状态未知'})
    const id = sessionId(s)
    const local = isCurrentLocal(s)
    const tun = s.mode === 'tun' && guard === 'ACTIVE'
    if (s.phase === 'error' && !oldProxyFault)
      return result('fault',quiescent(s) && stop ? '已断开 · 等待确认' : '连接异常',
        {canStart:quiescent(s),short:stop ? '断开待确认' : '连接异常'})
    if ((tun || local) && s.active === true && s.phase === 'running' && s.authenticated === true
        && id && generationKnown(s) && typeof s.node === 'string' && s.node) {
      const mode: Mode = tun ? 'tun' : 'proxy'
      return result('online', (tun ? '受保护 TUN' : '本机代理') + ' · ' + s.node,
        {short:(tun ? 'TUN' : '本机') + ' · ' + s.node,mode,node:s.node})
    }
    if ((tun || local) && s.active === true && transitions.includes(s.phase || ''))
      return result('pending',tun ? '正在确认受保护 TUN' : '正在确认本机代理',{short:'连接确认中'})
    if (local)
      return result('unknown','本机代理状态未确认',{short:'本机待确认'})
    if (guard === 'ACTIVE')
      return result('unknown','受保护 TUN 状态待确认',{short:'TUN 待确认'})
    if (quiescent(s) && !protectedFence) {
      if (stop) return result('unknown','已断开 · 等待确认',{short:'断开待确认',canStart:true})
      return result('idle','已断开',{short:'',canStart:true})
    }
    return result('unknown',protectedFence || stop ? 'TUN 停止尚未确认' : '连接状态未知',
      {short:protectedFence || stop ? '断开待确认' : '状态未知'})
  }
  function publish() { changed(state, view()) }
  return {
    async refresh() {
      const request = ++latestRequest
      let s: State | undefined
      try { s = await read() } catch { /* Never keep an old green indicator after a status read fails. */ }
      if (request !== latestRequest) return
      observe(s)
      publish()
    },
    beginProtectedStop(target: StopIdentity) {
      const current = stopRequest()
      if (current?.mode !== 'tun' || current.session !== target.session || current.generation !== target.generation) return false
      ++latestRequest // A poll started before the click can no longer update the display.
      protectedFence = true
      stopBeforeRequest = stop
      stop = {target:{...target},outcome:'requested',priorProxyFault:lastIdleProxyFault}
      publish()
      return true
    },
    beginLocalStart() {
      ++latestRequest
      lastIdleProxyFault = undefined
      confirmedPriorProxyFault = undefined
      if (stop) stop = {...stop,priorProxyFault:undefined}
    },
    finishProtectedStop(outcome: StopResult) {
      ++latestRequest // Require a new observation after the command settles.
      if (stop) stop = outcome === 'cancelled' ? stopBeforeRequest : {...stop,outcome}
      stopBeforeRequest = undefined
      publish()
    },
    stopRequest,
    view,
  }
}
