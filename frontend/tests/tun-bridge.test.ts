import {expect,test} from 'bun:test'
import {readFileSync} from 'node:fs'
test('TUN workbench uses only registered Wails methods; no user-specified runner',()=>{
 const ui=readFileSync(new URL('../src/components/TunPanel.vue',import.meta.url),'utf8')
 const backend=readFileSync(new URL('../../tun_service.go',import.meta.url),'utf8')
 const methods=[...ui.matchAll(/tunCall(?:<[^>]+>)?\('([A-Za-z]+)'/g)].map(x=>x[1])
 for(const name of methods){expect(backend).toMatch(new RegExp('\\)\\s*'+name+'\\('))}
 expect(methods).toContain('Start');expect(methods).toContain('Recover');expect(methods).toContain('Validate');expect(methods).toContain('Preview')
 expect(ui).toContain('!state.lab');expect(ui).toContain('!consent')
})
