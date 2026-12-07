import { Call } from '@wailsio/runtime'

export class DesktopElevationCancelled extends Error {
  constructor() { super('已取消 Windows 授权，本次操作未执行。') }
}

// Wails method IDs for main.DesktopService.Dispatch and OpenManagement.
export async function desktop<T>(action: string, data: unknown = {}): Promise<T> {
  const reply = await Call.ByID(2574230763, action, JSON.stringify(data)) as string
  const result = JSON.parse(reply)
  if (['start-tun','stop-tun','recover','sync-protected'].includes(action) && result?.outcome === 'elevation-cancelled')
    throw new DesktopElevationCancelled()
  return result as T
}
export const openManagement = () => Call.ByID(6584506)

export interface Rule { action: string; outbound?: string; server?: string; [field: string]: string | string[] | undefined }
export interface Policy { rules: Rule[]; final: string }
export interface Node { id: string; server: string; port: number; sni: string }
export interface Geo { active: string; previous: string; checked: number; retry: number; auto: boolean; hours: number; error: string; used: string; fallbacks: string[]; source: string }
export interface Preferences { logon: boolean; autoConnect: boolean; loginNode: string; nextNode: string }
export interface Summary { policy: Policy; revision: string; nodes: { revision: string; default: string; items: Node[] }; geo: Geo; machineGeo: string; machinePolicy: string; preferences: Preferences }
// Presence of lastProtectedStop means the installed backend verified a completed
// protected receipt in its machine-owned store, not an observation from the user mirror.
export interface StopIdentity { session: string; generation: string }
// Unlike active, localProxyActive confirms the exact local proxy session's Event.
export interface State { active: boolean; localProxyActive?: boolean; phase?: string; authenticated?: boolean; error?: string; node?: string; mode?: string; guard?: string; policyVersion?: string; policyError?: string; session?: string; generation?: string; lastProtectedStop?: StopIdentity }
export const fields = ['domain', 'domain_suffix', 'domain_keyword', 'domain_regex', 'ip_cidr', 'process_name', 'process_path_regex', 'rule_set']
export const fieldLabels: Record<string,string> = {domain:'完整域名',domain_suffix:'域名后缀',domain_keyword:'域名关键词',domain_regex:'域名正则',ip_cidr:'IP 网段',process_name:'进程名',process_path_regex:'进程路径正则',rule_set:'Geo 规则集'}
export const ruleField = (r: Rule) => fields.find(k => Array.isArray(r[k])) || ''
export const ruleValues = (r: Rule) => (r[ruleField(r)] as string[] | undefined) || []
export const shortVersion = (s?: string) => s === 'packaged' ? '随安装提供' : s?.slice(0,12) || '—'
export function dateValue(epoch?: number) { return epoch ? new Date(epoch * 1000).toLocaleString() : '尚无记录' }

