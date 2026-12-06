import { expect, test } from 'bun:test'
import { createDesktopConnection } from '../src/desktopConnection'
import type { State } from '../src/desktopBridge'

const local: State = {active:true, localProxyActive:true, mode:'proxy', phase:'running', authenticated:true,
  guard:'IDLE', session:'1'.repeat(32), generation:'2'.repeat(32), node:'B'}
const tun: State = {...local, localProxyActive:false, mode:'tun', guard:'ACTIVE', session:'3'.repeat(32), generation:'4'.repeat(32)}
const closed: State = {...tun, active:false, authenticated:false, guard:'IDLE', phase:'stopped'}
const receipt = {session:tun.session!,generation:tun.generation!}

function fixture() {
  let answer = async () => closed
  const ui = createDesktopConnection(() => answer(), () => {})
  return {
    ui,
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
  expect(f.ui.view()).toMatchObject({tone:'unknown', text:'当前未连接', awaitingStop:true, canStart:true})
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
  expect(f.ui.view()).toMatchObject({awaitingStop:true,text:'当前未连接',canStart:true})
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
