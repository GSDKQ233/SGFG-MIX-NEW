import { shallowReactive } from 'vue'

export type NodeProbeReport = Record<string, string>

// Results describe an attempt against a particular vault, not the identity of
// an ID forever. The vault revision also changes for a credentials-only edit.
export function createNodeProbeResults() {
  const reports = shallowReactive(new Map<string, NodeProbeReport>())
  const pending = new Map<string, symbol>()
  let revision: string | undefined

  function observe(next: string) {
    if (revision === next) return
    revision = next
    pending.clear()
    reports.clear()
  }
  function invalidate(id: string) {
    pending.delete(id)
    reports.delete(id)
  }
  async function test(id: string, load: () => Promise<NodeProbeReport>) {
    invalidate(id)
    const attempt = Symbol()
    pending.set(id, attempt)
    try {
      const report = await load()
      if (pending.get(id) === attempt) reports.set(id, report)
    } finally {
      if (pending.get(id) === attempt) pending.delete(id)
    }
  }
  return { reports, observe, invalidate, test }
}
