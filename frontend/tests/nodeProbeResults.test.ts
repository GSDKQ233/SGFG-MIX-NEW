import { expect, test } from 'bun:test'
import { createNodeProbeResults } from '../src/nodeProbeResults'

const ok = { handshake:'8 ms', https:'HTTP 200', udp:'OK', ipv6:'未测试' }

test('a rejected retest removes its old result, not another node’s', async () => {
  const p = createNodeProbeResults()
  p.observe('v1')
  await p.test('B', async () => ok)
  await p.test('A', async () => ok)
  await expect(p.test('A', async () => { throw Error('guard active') })).rejects.toThrow('guard active')
  expect(p.reports.has('A')).toBe(false)
  expect(p.reports.get('B')).toEqual(ok)
})

test('editing, deleting, or changing vault revision invalidates even a late success', async () => {
  const p = createNodeProbeResults()
  p.observe('v1')
  for (const invalidate of [() => p.invalidate('A'), () => p.observe('v2')]) {
    let release!: () => void
    const first = p.test('A', () => new Promise(r => { release = () => r(ok) }))
    invalidate()
    release()
    await first
    expect(p.reports.has('A')).toBe(false)
  }
  await p.test('B',async () => ok)
  p.observe('v2')
  expect(p.reports.get('B')).toEqual(ok)
  p.observe('v3')
  expect(p.reports.size).toBe(0)
})

test('out-of-order completions cannot replace the latest attempt for the same ID', async () => {
  const p = createNodeProbeResults()
  let release!: () => void
  const first = p.test('B',() => new Promise(r => { release = () => r(ok) }))
  const last = { ...ok, https:'失败' }
  await p.test('B',async () => last)
  release()
  await first
  expect(p.reports.get('B')).toEqual(last)
})
