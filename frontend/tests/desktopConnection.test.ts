import { expect, test } from 'bun:test'
import { createDesktopConnection } from '../src/desktopConnection'
import type { State } from '../src/desktopBridge'

const local: State = {active:true, localProxyActive:true, mode:'proxy', phase:'running', authenticated:true,
  guard:'IDLE', session:'1'.repeat(32), generation:'2'.repeat(32), node:'B'}
const tun: State = {...local, localProxyActive:false, mode:'tun', guard:'ACTIVE', session:'3'.repeat(32), generation:'4'.repeat(32)}
const closed: State = {...tun, active:false, authenticated:false, guard:'IDLE', phase:'stopped'}
const receipt = {session:tun.session!,generation:tun.generation!}
const priorProxyError: State = {...local,active:false,localProxyActive:false,authenticated:false,
  phase:'error',error:'OMHY: timeout'}
const receiptWithoutMirror: State = {active:false,localProxyActive:false,authenticated:false,
  guard:'IDLE',lastProtectedStop:receipt}

function fixture() {
  let answer = async () => closed
  let snapshot: State | undefined
  const ui = createDesktopConnection(() => answer(), s => { snapshot = s })
  return {
    ui,
    snapshot: () => snapshot,
    observe: async (state: State) => { answer = async () => state; await ui.refresh() },
    reject: async () => { answer = async () => { throw Error('desktop status unavailable') }; await ui.refresh() },
    hold: () => {
      let resolve!: (state: State) => void
      answer = () => new Promise(r => { resolve = r })
      return {pending:ui.refresh(), resolve}
    },
  }
}

test('healthy authenticated TUN B is green, not a proxy when Guard says ACTIVE', async () => {
  const f = fixture()
  await f.observe(tun)
  expect(f.ui.view()).toMatchObject({tone:'online', text:'受保护 TUN · B', mode:'tun', canStart:false, canStop:true})
  await f.observe({...local, guard:'ACTIVE'})
  expect(f.ui.view()).toMatchObject({tone:'unknown', text:'受保护 TUN 状态待确认', canStart:false})
})

test('protected Stop invalidates a pre-click poll and does not reuse local session B', async () => {
  const f = fixture()
  await f.observe(local)
  expect(f.ui.view().text).toBe('本机代理 · B')
  await f.observe(tun)
  const old = f.hold()
  expect(f.ui.beginProtectedStop(receipt)).toBe(true)
  old.resolve(local)
  await old.pending
  expect(f.ui.view()).toMatchObject({tone:'pending', text:'正在断开受保护 TUN', canStart:false})
  await f.observe(local)
  expect(f.ui.view().tone).toBe('pending')
  f.ui.finishProtectedStop('succeeded')
  await f.observe({...local,localProxyActive:false})
  expect(f.ui.view()).toMatchObject({tone:'unknown', text:'TUN 停止尚未确认', canStop:false, canStart:false, canSelectNode:false})
  // The bar never turns green for the old Local event, including the real timeout shape.
  await f.observe({...local, guard:'UNAVAILABLE'})
  expect(f.ui.view()).toMatchObject({tone:'fault', awaitingStop:true, canRecover:true, canStart:false})
  await f.observe({...tun, active:false, phase:'error', guard:'UNAVAILABLE', authenticated:true})
  expect(f.ui.view()).toMatchObject({tone:'fault', text:'TUN 停止未确认，守护服务不可用', canRecover:true, canStop:false})
  await f.observe(closed)
  expect(f.ui.view()).toMatchObject({tone:'unknown', text:'已断开 · 等待确认', awaitingStop:true, canStart:true})
  await f.observe({...local, generation:'9'.repeat(32),localProxyActive:false})
  expect(f.ui.view()).toMatchObject({tone:'unknown', canStart:false, canStop:false})
  await f.observe({...closed,lastProtectedStop:receipt})
  expect(f.ui.view()).toMatchObject({tone:'idle', text:'已断开', awaitingStop:false, canStart:true})
  await f.observe({...local, session:'5'.repeat(32), generation:'6'.repeat(32)})
  expect(f.ui.view()).toMatchObject({tone:'online', mode:'proxy', text:'本机代理 · B'})
})

test('canceling elevation does not mark the still authenticated TUN disconnected', async () => {
  const f = fixture()
  await f.observe(tun)
  expect(f.ui.beginProtectedStop(receipt)).toBe(true)
  const old = f.hold()
  f.ui.finishProtectedStop('cancelled')
  await f.observe(tun)
  old.resolve({...local, guard:'UNAVAILABLE'})
  await old.pending
  expect(f.ui.view()).toMatchObject({tone:'online', mode:'tun', awaitingStop:false, canStop:true})
})

test('a stale status loses its green LED on read error and does not default unknown modes to proxy', async () => {
  const f = fixture()
  await f.observe(local)
  expect(f.ui.view().tone).toBe('online')
  await f.reject()
  expect(f.ui.view()).toMatchObject({tone:'unknown', canStart:false})
  for (const ambiguous of [{mode:'anything'},{phase:'stopped'},{authenticated:false},{session:'not a session'}, {generation:undefined}]) {
    await f.observe({...local,...ambiguous})
    expect(f.ui.view().tone).not.toBe('online')
  }
})

test('a protected Stop outside this view disarms local badges before Guard is confirmed idle', async () => {
  const f = fixture()
  await f.observe(tun)
  await f.observe({...local, guard:'STOPPING'})
  expect(f.ui.view()).toMatchObject({tone:'pending', canStart:false, canStop:false})
  await f.observe({...tun,phase:'stopping'})
  expect(f.ui.view().tone).toBe('pending')
  await f.observe({...local, guard:'IDLE',localProxyActive:false})
  expect(f.ui.view().tone).toBe('unknown')
  await f.observe({...local, guard:'LOCKED'})
  expect(f.ui.view()).toMatchObject({tone:'fault', text:'网络已隔离', canRecover:true, canStop:false})
  await f.observe({...closed,phase:'stopping'})
  expect(f.ui.view().tone).toBe('unknown')
  await f.observe(closed)
  expect(f.ui.view()).toMatchObject({tone:'idle', canStart:true})
})

test('only a successful command plus fresh IDLE and the exact machine receipt confirms this stop', async () => {
  const f = fixture()
  await f.observe(tun)
  expect(f.ui.beginProtectedStop(receipt)).toBe(true)
  await f.observe({...closed,lastProtectedStop:receipt})
  expect(f.ui.view()).toMatchObject({awaitingStop:true,tone:'pending'})
  f.ui.finishProtectedStop('succeeded')
  for (const sample of [
    closed,
    {...closed,mode:'tun',authenticated:false,phase:'stopped'},
    {...closed,lastProtectedStop:{...receipt,session:'e'.repeat(32)}},
    {...closed,lastProtectedStop:{...receipt,generation:'e'.repeat(32)}},
    {...closed,guard:'LOCKED',lastProtectedStop:receipt},
  ]) {
    await f.observe(sample)
    expect(f.ui.view().awaitingStop).toBe(true)
  }
  await f.observe({...closed,lastProtectedStop:receipt})
  expect(f.ui.view()).toMatchObject({awaitingStop:false,tone:'idle',text:'已断开'})
})

test('a confirmed protected Stop does not promote the previously observed inactive proxy error', async () => {
  const f = fixture()
  await f.observe(priorProxyError)
  expect(f.ui.view()).toMatchObject({tone:'fault',connectionError:'OMHY: timeout',canStart:true})
  await f.observe(tun)
  expect(f.ui.beginProtectedStop(receipt)).toBe(true)
  const sameOldMirror = {...priorProxyError,lastProtectedStop:receipt}
  await f.observe(sameOldMirror)
  expect(f.ui.view()).toMatchObject({tone:'pending',awaitingStop:true})
  f.ui.finishProtectedStop('succeeded')
  for (const sample of [sameOldMirror,{...sameOldMirror}]) {
    await f.observe(sample)
    expect(f.ui.view()).toMatchObject({tone:'idle',text:'已断开',short:'',awaitingStop:false,canStart:true,canStop:false})
    expect(f.ui.view().connectionError).toBeUndefined()
  }
})

test('a confirmed Stop remembers the earlier proxy error through an empty or clean user mirror', async () => {
  for (const first of [
    receiptWithoutMirror,
    {...closed,lastProtectedStop:receipt},
    {...priorProxyError,phase:'stopped',error:undefined,lastProtectedStop:receipt},
  ]) {
    const f = fixture()
    await f.observe(priorProxyError)
    await f.observe(tun)
    expect(f.ui.beginProtectedStop(receipt)).toBe(true)
    f.ui.finishProtectedStop('succeeded')
    await f.observe(first)
    expect(f.ui.view()).toMatchObject({tone:'idle',text:'已断开',awaitingStop:false})
    await f.observe(receiptWithoutMirror)
    await f.reject()
    expect(f.ui.view()).toMatchObject({tone:'unknown',canStart:false})
    await f.observe({...priorProxyError,lastProtectedStop:receipt})
    expect(f.ui.view()).toMatchObject({tone:'idle',text:'已断开',awaitingStop:false})
    expect(f.ui.view().connectionError).toBeUndefined()
    // This is a display-only decision, not cleanup of the underlying diagnostics.
    expect(f.snapshot()).toEqual({...priorProxyError,lastProtectedStop:receipt})
  }
})

test('a new proxy fault, changed receipt, or lost Guard invalidates the stored failure attribution', async () => {
  const replay = {...priorProxyError,lastProtectedStop:receipt}
  for (const next of [
    {...replay,session:'e'.repeat(32)},
    {...replay,generation:'f'.repeat(32)},
    {...replay,active:true,localProxyActive:true},
    {...replay,lastProtectedStop:{...receipt,generation:'f'.repeat(32)}},
    {...replay,lastProtectedStop:undefined},
    {...replay,guard:'UNAVAILABLE'},
  ]) {
    const f = fixture()
    await f.observe(priorProxyError)
    await f.observe(tun)
    expect(f.ui.beginProtectedStop(receipt)).toBe(true)
    f.ui.finishProtectedStop('succeeded')
    await f.observe(receiptWithoutMirror)
    await f.observe(next)
    expect(f.ui.view()).toMatchObject({tone:'fault',connectionError:'OMHY: timeout'})
    await f.observe(replay)
    expect(f.ui.view()).toMatchObject({tone:'fault',connectionError:'OMHY: timeout'})
  }
})

test('a mismatched receipt or cancelled command cannot dismiss the older proxy error', async () => {
  const f = fixture()
  await f.observe(priorProxyError)
  await f.observe(tun)
  expect(f.ui.beginProtectedStop(receipt)).toBe(true)
  f.ui.finishProtectedStop('succeeded')
  await f.observe({...priorProxyError,lastProtectedStop:{...receipt,generation:'e'.repeat(32)}})
  expect(f.ui.view()).toMatchObject({tone:'fault',awaitingStop:true,text:'已断开 · 等待确认'})
  await f.observe({...priorProxyError,lastProtectedStop:receipt})
  expect(f.ui.view()).toMatchObject({tone:'idle',awaitingStop:false})

  const cancelled = fixture()
  await cancelled.observe(priorProxyError)
  await cancelled.observe(tun)
  expect(cancelled.ui.beginProtectedStop(receipt)).toBe(true)
  cancelled.ui.finishProtectedStop('cancelled')
  await cancelled.observe({...priorProxyError,lastProtectedStop:receipt})
  expect(cancelled.ui.view()).toMatchObject({tone:'fault',awaitingStop:false,connectionError:'OMHY: timeout'})
})

test('a new inactive proxy error is visible even next to the same valid protected Stop receipt', async () => {
  const f = fixture()
  await f.observe(priorProxyError)
  await f.observe(tun)
  expect(f.ui.beginProtectedStop(receipt)).toBe(true)
  f.ui.finishProtectedStop('succeeded')
  // A second window can start and fail before the first status read returns.
  const current = {...priorProxyError,session:'a'.repeat(32),generation:'b'.repeat(32),lastProtectedStop:receipt}
  await f.observe(current)
  expect(f.ui.view()).toMatchObject({tone:'fault',awaitingStop:false,connectionError:'OMHY: timeout'})

  // A receipt alone is not evidence that an error was observed before the Stop.
  const other = fixture()
  await other.observe(tun)
  expect(other.ui.beginProtectedStop(receipt)).toBe(true)
  other.ui.finishProtectedStop('succeeded')
  await other.observe({...priorProxyError,lastProtectedStop:receipt})
  expect(other.ui.view()).toMatchObject({tone:'fault',awaitingStop:false,connectionError:'OMHY: timeout'})
})

test('an explicit local start or a live fault invalidates stale-proxy suppression', async () => {
  for (const cause of ['start','live','new-generation','new-error'] as const) {
    const f = fixture()
    await f.observe(priorProxyError)
    await f.observe(tun)
    expect(f.ui.beginProtectedStop(receipt)).toBe(true)
    f.ui.finishProtectedStop('succeeded')
    const old = {...priorProxyError,lastProtectedStop:receipt}
    await f.observe(old)
    expect(f.ui.view()).toMatchObject({tone:'idle',awaitingStop:false})
    if (cause==='start') {
      const beforeStart=f.hold()
      f.ui.beginLocalStart()
      beforeStart.resolve(tun)
      await beforeStart.pending
    }
    const next = cause==='live' ? {...old,active:true,localProxyActive:true}
      : cause==='new-generation' ? {...old,generation:'a'.repeat(32)}
      : cause==='new-error' ? {...old,error:'OMHY: certificate'}
      : old
    await f.observe(next)
    expect(f.ui.view()).toMatchObject({tone:'fault',connectionError:next.error})
  }
})

test('a same-cohort TUN fault or genuine Guard fault remains visible after a protected Stop', async () => {
  for (const guard of ['IDLE','UNAVAILABLE'] as const) {
    const f = fixture()
    await f.observe(priorProxyError)
    await f.observe(tun)
    expect(f.ui.beginProtectedStop(receipt)).toBe(true)
    f.ui.finishProtectedStop('succeeded')
    await f.observe({...priorProxyError,lastProtectedStop:receipt})
    await f.observe({...closed,lastProtectedStop:receipt,phase:'error',guard,error:'TUN diagnostic'})
    expect(f.ui.view()).toMatchObject({tone:'fault',connectionError:'TUN diagnostic',canRecover:guard!=='IDLE'})
  }
})

test('a failed command stays unconfirmed without blocking an identified fresh local Event', async () => {
  const f = fixture()
  await f.observe(local)
  await f.observe(tun)
  expect(f.ui.beginProtectedStop(receipt)).toBe(true)
  f.ui.finishProtectedStop('failed')
  const fresh: State = {...local, session:'e'.repeat(32), generation:'a'.repeat(32), authenticated:false}
  // A genuine new Event may arrive before this window ever observes an
  // idle gap. Local Stop becomes available; the historical TUN failure stays.
  await f.observe(fresh)
  expect(f.ui.view()).toMatchObject({awaitingStop:true,tone:'unknown',canStop:true,canSelectNode:true})
  expect(f.ui.stopRequest()).toEqual({mode:'proxy',session:fresh.session})
  await f.observe({...closed,lastProtectedStop:receipt})
  expect(f.ui.view()).toMatchObject({awaitingStop:true,text:'已断开 · 等待确认',canStart:true})
  expect(f.ui.view().stopNotice).toContain('请求失败')
  await f.observe(fresh)
  expect(f.ui.view()).toMatchObject({awaitingStop:true,tone:'unknown',canStop:true})
  expect(f.ui.stopRequest()).toEqual({mode:'proxy',session:fresh.session})
  await f.observe({...fresh,authenticated:true})
  expect(f.ui.view()).toMatchObject({awaitingStop:true,tone:'online',mode:'proxy',canStop:true})
  await f.observe({...local,localProxyActive:false})
  expect(f.ui.view()).toMatchObject({awaitingStop:true,tone:'unknown',canStop:false,canSelectNode:false})
})

test('a generic Event and a stale running proxy mirror never prove local admission', async () => {
  const f = fixture()
  for (const witness of [undefined, false, 'true' as unknown as boolean]) {
    await f.observe({...local,localProxyActive:witness})
    expect(f.ui.view()).toMatchObject({tone:'unknown',canStart:false,canStop:false,canSelectNode:false})
    expect(f.ui.stopRequest()).toBeUndefined()
  }
  await f.observe(local)
  expect(f.ui.view()).toMatchObject({tone:'online',canStop:true,canSelectNode:true})
  await f.observe(closed)
  expect(f.ui.view()).toMatchObject({tone:'idle',canStart:true,canSelectNode:true})
})

test('a verified local Event is stoppable while still authenticating', async () => {
  const f = fixture()
  await f.observe({...local, phase:'starting', authenticated:false, generation:undefined})
  expect(f.ui.view()).toMatchObject({tone:'pending',canStop:true,canStart:false})
  expect(f.ui.stopRequest()).toEqual({mode:'proxy',session:local.session})
})

test('a TUN Stop is not actionable without both current IDs and cannot borrow a historical receipt', async () => {
  const f = fixture()
  await f.observe({...tun,generation:undefined})
  expect(f.ui.stopRequest()).toBeUndefined()
  expect(f.ui.view().canStop).toBe(false)
  expect(f.ui.beginProtectedStop(receipt)).toBe(false)
  await f.observe({...closed,lastProtectedStop:receipt})
  expect(f.ui.view()).toMatchObject({awaitingStop:false,tone:'idle'})
})

test('a displayed Stop target cannot silently follow a legitimate replacement generation', async () => {
  const f = fixture()
  await f.observe(tun)
  expect(f.ui.stopRequest()).toEqual({mode:'tun',...receipt})
  const replacement = {...receipt,generation:'a'.repeat(32)}
  await f.observe({...tun,...replacement})
  expect(f.ui.beginProtectedStop(receipt)).toBe(false)
  expect(f.ui.view()).toMatchObject({awaitingStop:false,tone:'online'})
  expect(f.ui.stopRequest()).toEqual({mode:'tun',...replacement})
})
