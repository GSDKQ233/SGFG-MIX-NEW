import { TunService } from '../bindings/sgfg-ng'
// The generated Windows service bindings, including the method IDs, are the
// source of truth. No raw names, dynamic OS commands or remote service URL.
export function tunCall<T>(method:keyof typeof TunService,...args:unknown[]): Promise<T> {
 const invoke=TunService[method] as (...a:unknown[])=>Promise<unknown>
 return invoke(...args) as Promise<T>
}
