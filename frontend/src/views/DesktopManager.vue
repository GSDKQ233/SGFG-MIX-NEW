<script setup lang="ts">
import { computed, nextTick, ref, watch, onUnmounted } from 'vue'
import { Window } from '@wailsio/runtime'
import TitleBar from '../components/TitleBar.vue'
import CandyToggle from '../components/CandyToggle.vue'
import { desktop, DesktopElevationCancelled, fields, fieldLabels, ruleField, ruleValues, shortVersion, dateValue } from '../desktopBridge'
import type { Summary, Rule, Preferences, Node } from '../desktopBridge'
import { createNodeProbeResults } from '../nodeProbeResults'
import { desktopStatus, desktopSnapshot as state, desktopVisible as visible } from '../desktopStatus'

const props=defineProps<{active:boolean; showBack:boolean}>()
defineEmits<{(e:'back'):void}>()
const sections=['连接','规则','节点','分流诊断','Geo 更新']
const icons:Record<string,string>={
 '连接':'M12 3v8M7 6.3a7 7 0 1 0 10 0',
 '规则':'M5 6h14M5 12h10M5 18h6',
 '节点':'M6 12a2 2 0 1 0 0 .01M18 6a2 2 0 1 0 0 .01M18 18a2 2 0 1 0 0 .01M8 11l8-4M8 13l8 4',
 '分流诊断':'M3 12h4l3-7 4 14 3-7h4',
 'Geo 更新':'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9s1.3-6.4 3.8-9Z'}
const tab=ref('连接'), summary=ref<Summary>()
const busy=ref(false), message=ref(''), notice=ref<'info'|'success'|'error'>('info')
const failed=computed(()=>notice.value==='error')
const rules=ref<Rule[]>([]), final=ref('omhy'), dirty=ref(false), revision=ref('')
const sel=ref(-1), filter=ref(''), dialog=ref(''), confirmText=ref('')
let confirmAction:(()=>void)|undefined
const ruleEdit=ref({kind:'domain_suffix',values:'',action:'omhy',add:false})
const selectedNode=ref('B'), nodeEdit=ref({id:'',server:'',port:'443',sni:'',auth:'',transportPassword:'',default:false,add:true})
const prefs=ref<Preferences>({autoConnect:true,logon:true,loginNode:'B',nextNode:'B'})
const geoEdit=ref({auto:true,hours:24,source:'auto'})
const sources=[['auto','自动择源'],['github-api','优先 GitHub API'],['github-raw','优先 GitHub Raw'],['jsdelivr','优先 jsDelivr CDN']]
const actionName=(a:string)=>({omhy:'代理',route:'代理',direct:'直连',reject:'拒绝',block:'拒绝',resolve:'经节点解析'}[a]||a)
const sourceName=(s:string)=>({'github-api':'GitHub API','github-raw':'GitHub Raw','jsdelivr':'jsDelivr CDN'}[s.trim()]||s)
const probes=createNodeProbeResults()
const selectedProbe=computed(()=>probes.reports.get(selectedNode.value))
const input=ref({target:'',process:'',ips:'',tun:false}), diagnosis=ref(''), trace=ref('')
type Flow={id:string;time:string;process:string;target:string;rule:string;outbound:string;result:string}
const flows=ref<Flow[]>([])
const flowErr=ref(''), flowReason=ref('')
const displayed=computed(()=>{
 const seen=new Map<string,number>(), term=filter.value.trim().toLowerCase()
 return rules.value.map((rule,index)=>{
   const key=ruleField(rule),value=ruleValues(rule).join(', '),signature=key+'\n'+value, earlier=seen.get(signature)
   if(earlier===undefined)seen.set(signature,index+1)
   return {index,key,value,earlier,action:rule.outbound||rule.action}
 }).filter(r=>!term||[r.key,r.value,r.action,String(r.index+1)].join(' ').toLowerCase().includes(term))
})
const chosen=computed(()=>summary.value?.nodes.items.find(n=>n.id===selectedNode.value))
const guardText:Record<string,string>={IDLE:'就绪',ACTIVE:'TUN 保护中',ARMING:'启用保护中',STOPPING:'正在断开',LOCKED:'网络已隔离',OFFLINE:'未运行',UNAVAILABLE:'不可用'}
const updateGeoText=computed(()=>summary.value?.geo.used?.split(',').map(sourceName).join(' + ')||'安装时提供')
let timer:number|undefined, reading=false
const dialogEl=ref<HTMLFormElement|null>(null)
watch(dialog,v=>{if(v)void nextTick(()=>dialogEl.value?.querySelector<HTMLElement>('input:not([readonly]),textarea,select,button')?.focus())})
const liveClass=computed(()=>visible.value.tone==='fault'?'bad':visible.value.tone==='online'?'ok':'')
function tell(text:string,bad=false){message.value=text;notice.value=bad?'error':'info'}
async function refresh(force=false){
 const data=await desktop<Summary>('summary')
 probes.observe(data.nodes.revision)
 summary.value=data
 if(force||!dirty.value){rules.value=structuredClone(data.policy.rules);final.value=data.policy.final;revision.value=data.revision;dirty.value=false;sel.value=-1}
 if(!data.nodes.items.some(n=>n.id===selectedNode.value))selectedNode.value=data.nodes.default
 prefs.value={...(data.preferences||{logon:true,autoConnect:true,nextNode:'B',loginNode:'B'})}
 geoEdit.value={auto:data.geo.auto,hours:data.geo.hours,source:data.geo.source}
}
async function run<T>(title:string,fn:()=>Promise<T>,reload=false,force=false):Promise<T|undefined>{
 if(busy.value)return
 busy.value=true;tell(title+'…')
 try{const result=await fn();if(reload)await refresh(force);tell(title+'完成');notice.value='success';return result}
 catch(e){tell(String(e instanceof Error?e.message:e),!(e instanceof DesktopElevationCancelled))}
 finally{busy.value=false}
}
async function poll(){
 if(reading||!props.active)return;reading=true
 try{await desktopStatus.refresh()
   if(tab.value==='分流诊断'){
     const snapshot=await desktop<{rows:Flow[];reason?:string}>('flows')
     flows.value=snapshot.rows;flowReason.value=snapshot.reason||'';flowErr.value=''
   }
 }catch(e){flows.value=[];flowReason.value='';flowErr.value=String(e)}finally{reading=false}
}
watch(()=>props.active,on=>{window.clearInterval(timer);if(on){void run('读取桌面设置',()=>refresh());void poll();timer=window.setInterval(poll,2700)}},{immediate:true})
watch(tab,v=>{if(v==='分流诊断')void poll()})
onUnmounted(()=>window.clearInterval(timer))
function confirmDo(label:string,fn:()=>void){confirmText.value=label;confirmAction=fn;dialog.value='confirm'}
function close(){dialog.value='';nodeEdit.value.auth='';nodeEdit.value.transportPassword=''}
function accept(){const fn=confirmAction;confirmAction=undefined;close();fn?.()}
function editRule(add:boolean){
 const item=rules.value[sel.value]
 if(!add&&!item)return
 ruleEdit.value=add?{kind:'domain_suffix',values:'',action:'omhy',add:true}:{kind:ruleField(item),values:ruleValues(item).join('\n'),action:item.outbound||item.action,add:false}
 dialog.value='rule'
}
function putRule(){
 const d=ruleEdit.value, values=d.values.split(/\r?\n/).map(x=>x.trim()).filter(Boolean)
 if(!values.length){tell('请至少填一个匹配值',true);return}
 const r:Rule={[d.kind]:values,action:d.action}
 if(['direct','omhy'].includes(d.action)){r.action='route';r.outbound=d.action}
 if(d.action==='resolve')r.server='via-node'
 const i=sel.value<0?0:sel.value
 rules.value.splice(i,d.add?0:1,r);sel.value=i;dirty.value=true;close()
}
function move(delta:number){const i=sel.value,j=i+delta;if(i<0||j<0||j>=rules.value.length)return;const [r]=rules.value.splice(i,1);rules.value.splice(j,0,r);sel.value=j;dirty.value=true}
function saveRules(){void run('校验并应用规则',()=>desktop('rules-save',{revision:revision.value,policy:{rules:rules.value,final:final.value}}),true,true)}
function sync(){if(dirty.value){tell('请先保存规则草稿',true);return}confirmDo('把已保存的规则和 Geo 设置同步到受保护 TUN？Windows 将请求管理员权限。',()=>void run('同步受保护策略',()=>desktop('sync-protected'),true))}
function editNode(n?:Node){nodeEdit.value={id:n?.id||'',server:n?.server||'',sni:n?.sni||'',port:String(n?.port||443),auth:'',transportPassword:'',default:!!n&&n.id===summary.value?.nodes.default,add:!n};dialog.value='node'}
async function saveNode(){
 const n=nodeEdit.value,id=n.id.trim().toUpperCase()
 if(!/^[A-Z0-9][A-Z0-9_-]{0,23}$/.test(id)||!n.server.trim()||!Number.isInteger(Number(n.port))||Number(n.port)<1||Number(n.port)>65535){tell('请填写服务器；节点名称只能用字母、数字、- 和 _，端口在 1 到 65535 之间',true);return}
 if(n.add&&summary.value?.nodes.items.some(x=>x.id===id)){tell('这个节点名称已经有了',true);return}
 await run('保存节点',async()=>{await changeNode('node-save',{...n,id});selectedNode.value=id;close()})
}
async function changeNode(action:'node-save'|'node-delete', data:{id:string}) {
 // Called inside run(), after its busy check. A write can commit before a later
 // read fails. Drop ambiguous results first; use the mutation's own node list.
 probes.invalidate(data.id)
 const nodes=await desktop<Summary['nodes']>(action,{...data,revision:summary.value?.nodes.revision})
 probes.observe(nodes.revision)
 if(summary.value)summary.value.nodes=nodes
 if(!nodes.items.some(n=>n.id===selectedNode.value))selectedNode.value=nodes.default
}
function deleteNode(){const id=selectedNode.value;confirmDo('删除节点 '+id+'？',()=>void run('删除节点',()=>changeNode('node-delete',{id})))}
function testNode(){const id=selectedNode.value;void run('测试节点 '+id,()=>probes.test(id,()=>desktop<Record<string,string>>('node-test',{id})))}
async function inspect(real:boolean){
 const q={...input.value};if(!q.target.trim()){tell('请填写域名或 IP',true);return}
 await run(real?'经本地 SOCKS 测试 HTTPS':'预演已保存规则',async()=>{
   if(real){const r=await desktop<{result:string;outbound:string;reason:string;id:string}>('test-route',q);diagnosis.value='本地 SOCKS：'+r.result+'  →  '+r.outbound;trace.value=[r.reason,r.id?'连接 '+r.id:''].filter(Boolean).join(' · ');await poll()}
   else{const r=await desktop<{outbound:string;reason:string;steps:string[];geo:string;policy:string}>('diagnose',q);diagnosis.value=r.reason+'  →  '+r.outbound;trace.value=[...r.steps,'策略 '+r.policy+'  ·  Geo '+shortVersion(r.geo)].join('\n')}
 })
}
function connection(action:string) {
 if ((action==='start'||action==='start-tun')&&!chosen.value) {
   tab.value='节点';tell('请先添加并选择桌面节点。',true);return
 }
 const stop=action==='stop'?desktopStatus.stopRequest():undefined
 if(action==='stop'&&!stop){
   tell('无法确认要断开的连接，未发送断开请求。',true);void desktopStatus.refresh();return
 }
 const protectedStop=stop?.mode==='tun'
 void run('更新连接状态',async()=>{
   let outcome:'cancelled'|'failed'|'succeeded'='failed'
   if(stop?.mode==='tun'&&!desktopStatus.beginProtectedStop(stop)){
     void desktopStatus.refresh();throw new Error('连接会话已改变，未发送断开请求。')
   }
   if(action==='start')desktopStatus.beginLocalStart()
   try{
     if(stop?.mode==='tun')await desktop('stop-tun',{session:stop.session,generation:stop.generation})
     else if(stop)await desktop('stop',{session:stop.session})
     else await desktop(action,{id:selectedNode.value})
     outcome='succeeded'
   }
   catch(e){if(e instanceof DesktopElevationCancelled)outcome='cancelled';throw e}
   finally{
     if(protectedStop)desktopStatus.finishProtectedStop(outcome)
     // Do not skip this read merely because the regular poll is still in flight.
     if(outcome==='cancelled')void desktopStatus.refresh();else await desktopStatus.refresh()
   }
   return true
 }).then(done=>{
   if(done&&protectedStop&&visible.value.awaitingStop)tell('已发送 TUN 断开请求。')
 })
}
</script>

<template>
<div class="win desktop-management">
  <TitleBar title="SGFG" subtitle="桌面管理" show-min show-max @close="Window.Close()" />
  <header class="manage-head">
    <button v-if="props.showBack" class="btn plain sm back" @click="$emit('back')"><svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="m10 4-4 4 4 4"/></svg>主界面</button>
    <h1>桌面管理</h1>
    <span class="pill state" :class="liveClass" aria-live="polite"><i class="status-dot" :class="{on:visible.tone==='online',bad:visible.tone==='fault'}"></i>{{visible.text}}</span>
  </header>
  <div class="manage-layout">
    <nav aria-label="桌面管理分区">
      <button v-for="name in sections" :key="name" :class="{selected:tab===name}" :aria-label="name" :aria-current="tab===name?'page':undefined" @click="tab=name">
        <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path :d="icons[name]"/></svg>
        <span>{{name}}</span><i v-if="name==='规则'&&dirty" class="dirty" aria-label="未保存"></i>
      </button>
    </nav>
    <main>
    <fieldset :disabled="busy" class="contents">
    <Transition name="slide" mode="out-in">
    <div v-if="tab==='连接'" key="conn" class="pane">
      <div class="heading"><h2>连接</h2></div>
      <div class="facts"><div><small>当前连接</small><strong>{{visible.text}}</strong></div><div><small>守护服务</small><strong :class="{bad:visible.canRecover}">{{guardText[state?.guard||'']||'状态未知'}}</strong></div><div><small>本机代理地址</small><code>127.0.0.1:17888</code></div><div><small>运行中的规则 / Geo</small><code>{{visible.tone==='online' ? (state?.policyVersion?.split('/').map(shortVersion).join(' / ')||'读取中') : '—'}}</code></div></div>
      <p v-if="visible.stopNotice" class="callout" role="status">{{visible.stopNotice}}</p>
      <p v-if="visible.tone==='online' && state?.policyError" class="callout bad">{{state.policyError}}</p>
      <p v-if="visible.connectionError" class="callout bad" role="alert">{{visible.connectionError}}</p>
      <p v-if="summary && !summary.nodes.items.length" class="callout">尚未配置桌面节点。请先去<button class="btn plain sm" @click="tab='节点'">节点</button>添加。</p>
      <div class="panel">
        <div class="actions"><label class="inline">节点<select class="field" aria-label="连接节点" v-model="selectedNode"><option v-for="n in summary?.nodes.items" :key="n.id">{{n.id}}</option></select></label><button class="btn sm" :disabled="!visible.canStart" @click="connection('start')">连接本机代理</button><button class="btn soft sm" :disabled="!visible.canStart" @click="connection('start-tun')">启动受保护 TUN…</button><button class="btn danger sm" :disabled="!visible.canStop" @click="connection('stop')">断开</button><button v-if="visible.canRecover" class="btn danger sm" @click="connection('recover')">恢复网络…</button></div>
      </div>
      <h3>登录行为</h3>
      <div class="panel settings"><CandyToggle v-model="prefs.logon" label="登录时显示托盘" @change="v=>{if(!v)prefs.autoConnect=false}"/><CandyToggle v-model="prefs.autoConnect" label="登录时自动连接本机代理" @change="v=>{if(v)prefs.logon=true}"/>
        <div class="actions"><label class="inline">登录节点<select class="field" v-model="prefs.loginNode"><option v-for="n in summary?.nodes.items" :key="n.id">{{n.id}}</option><option value="@last">上次连接的节点</option></select></label><button class="btn soft sm" @click="run('保存登录设置',()=>desktop('prefs-save',prefs),true)">保存登录设置</button></div>
      </div>
    </div>
    <div v-else-if="tab==='规则'" key="rules" class="pane fill">
      <div class="heading"><h2>分流规则</h2><span class="pill" :class="{warn:dirty}">{{rules.length}} 条{{dirty?' · 有未应用的修改':''}}</span></div>
      <div class="actions toolbar"><input class="field search" v-model="filter" type="search" placeholder="筛选域名、进程或规则集" aria-label="筛选规则"/><button class="btn soft sm" @click="editRule(true)">新增</button><button class="btn plain sm" :disabled="sel<0" :title="sel<0?'先选中一行':''" @click="editRule(false)">编辑</button><button class="btn plain sm" :disabled="sel<0" :title="sel<0?'先选中一行':''" @click="rules.splice(sel,1);sel=-1;dirty=true">移除</button><span class="seg-pair"><button class="btn plain sm icon" :title="sel<0?'先选中一行':'上移'" aria-label="上移" :disabled="sel<1" @click="move(-1)"><svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m4 10 4-4 4 4"/></svg></button><button class="btn plain sm icon" :title="sel<0?'先选中一行':'下移'" aria-label="下移" :disabled="sel<0||sel>=rules.length-1" @click="move(1)"><svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m4 6 4 4 4-4"/></svg></button></span></div>
      <div class="table-wrap rules-table"><table><thead><tr><th>#</th><th>条件</th><th>匹配值</th><th>动作</th></tr></thead><tbody><tr v-for="r in displayed" :key="r.index" :class="{picked:r.index===sel}" tabindex="0" @click="sel=r.index" @keydown.enter="sel=r.index;editRule(false)" @dblclick="sel=r.index;editRule(false)"><td class="num">{{r.index+1}}</td><td>{{fieldLabels[r.key]||r.key}}</td><td class="val">{{r.value}}<small v-if="r.earlier">同条件也见 #{{r.earlier}}</small></td><td><span class="act" :class="r.action" :title="r.action">{{actionName(r.action)}}</span></td></tr><tr v-if="!displayed.length"><td colspan="4" class="empty">{{filter?'没有匹配的规则':'还没有规则'}}</td></tr></tbody></table></div>
      <div class="actions rule-bar"><label class="inline">兜底<select class="field" v-model="final" @change="dirty=true"><option value="omhy">代理</option><option value="direct">直连</option></select></label><button class="btn sm" :disabled="!dirty" :title="dirty?'':'修改规则后可应用'" @click="saveRules">校验并应用</button><button class="btn quiet sm" :disabled="!dirty" @click="confirmDo('撤销还没应用的修改？',()=>void run('重新载入规则',()=>refresh(true)))">撤销修改</button><button class="btn quiet sm" @click="confirmDo('回滚到上一次应用的规则？',()=>void run('回滚规则',()=>desktop('rules-undo',{revision}),true,true))">回滚</button><button class="btn soft sm push" @click="sync">同步到受保护 TUN…</button></div>
      <p class="meta">本机代理 <code>{{shortVersion(summary?.revision)}}</code>　受保护 TUN <code>{{shortVersion(summary?.machinePolicy)}}</code>　{{sel<0?'选中一行后可编辑、移除和排序，双击直接编辑':'双击行可编辑'}}</p>
    </div>
    <div v-else-if="tab==='节点'" key="nodes" class="pane">
      <div class="heading"><h2>节点</h2><span class="pill">OMHY · Mariner / BBR</span></div>
      <div class="table-wrap nodes-table"><table><thead><tr><th>节点</th><th>服务器</th><th>端口</th><th>TLS 域名</th></tr></thead><tbody><tr v-for="n in summary?.nodes.items" :key="n.id" :class="{picked:n.id===selectedNode}" tabindex="0" @click="selectedNode=n.id" @keydown.enter="selectedNode=n.id" @dblclick="editNode(n)"><td><b>{{n.id}}</b><small v-if="visible.tone==='online'&&visible.node===n.id" class="tag ok">已连接</small><small v-else-if="n.id===summary?.nodes.default" class="tag">默认</small></td><td class="val">{{n.server}}</td><td class="num">{{n.port}}</td><td class="val">{{n.sni}}</td></tr></tbody></table></div>
      <div class="actions"><button class="btn sm" :disabled="!chosen||!visible.canSelectNode" @click="run('选用节点 '+selectedNode,async()=>{await desktop('select-node',{id:selectedNode});await poll()},true)">选用节点</button><button class="btn soft sm" @click="editNode()">新增</button><button class="btn plain sm" :disabled="!chosen" @click="editNode(chosen)">编辑</button><button class="btn plain sm" :disabled="!chosen" @click="testNode">测试节点</button><button class="btn danger sm" :disabled="!chosen" @click="deleteNode">删除</button></div>
      <p v-if="selectedProbe" class="meta">上次独立节点检测（非 TUN）；握手成功不代表各项转发均可用。</p>
      <Transition name="pop"><div v-if="selectedProbe" class="facts probe"><div v-for="[k,v] in [['handshake','节点握手'],['https','HTTPS'],['udp','UDP DNS'],['ipv6','IPv6 HTTPS']]" :key="k"><small>{{v}}</small><strong>{{selectedProbe[k]}}</strong></div></div></Transition>
    </div>
    <div v-else-if="tab==='分流诊断'" key="diag" class="pane">
      <div class="heading"><h2>分流诊断</h2></div>
      <form class="panel diag" @submit.prevent="inspect(false)"><label class="field-label">域名或 IP<input class="field" v-model.trim="input.target" required placeholder="例如 223.5.5.5" /></label><label class="field-label">进程路径（可选）<input class="field" v-model="input.process" placeholder="例如 chrome.exe"/></label><label class="field-label">指定解析结果（可选）<input class="field" v-model="input.ips" placeholder="多个地址用逗号分隔"/></label><label class="check-row tun-check"><input type="checkbox" v-model="input.tun"/>预演受保护 TUN 策略</label><div class="actions"><button class="btn sm" type="submit">预演已保存规则</button><button class="btn soft sm" type="button" :disabled="visible.tone!=='online'" @click="inspect(true)">经本地 SOCKS 测试 HTTPS</button></div></form>
      <p class="meta">这个测试通过 127.0.0.1:17888 发出 HTTPS 请求。即使已启用 TUN，也不能用它确认未设置应用代理的系统流量是否经过虚拟网卡。</p>
      <Transition name="pop"><div v-if="diagnosis" :key="diagnosis" class="result" aria-live="polite"><strong>{{diagnosis}}</strong><pre>{{trace}}</pre></div></Transition>
      <div class="heading"><h3>最近真实连接</h3><button class="btn quiet sm" @click="poll">刷新</button></div><p v-if="flowErr" class="callout bad">{{flowErr}}</p>
      <div class="table-wrap"><table><thead><tr><th>时间 / 进程</th><th>目标</th><th>命中规则</th><th>出口 / 状态</th></tr></thead><tbody><tr v-for="f in flows" :key="f.id"><td>{{f.time}}<small>{{f.process}}</small></td><td class="val">{{f.target}}</td><td class="val">{{f.rule||'—'}}</td><td><span class="act" :class="f.outbound" :title="f.outbound">{{f.outbound?actionName(f.outbound):'—'}}</span><small>{{f.result}}</small></td></tr><tr v-if="!flows.length"><td colspan="4" class="empty">{{flowErr?'无法读取当前会话的连接记录':flowReason||'当前会话尚无连接记录'}}</td></tr></tbody></table></div>
    </div>
    <div v-else key="geo" class="pane">
      <div class="heading"><h2>Geo 更新</h2></div>
      <div class="facts"><div><small>本机代理</small><code :title="summary?.geo.active">{{shortVersion(summary?.geo.active)}}</code></div><div><small>受保护 TUN</small><code :title="summary?.machineGeo">{{shortVersion(summary?.machineGeo)}}</code></div><div><small>上次成功检查</small><strong>{{dateValue(summary?.geo.checked)}}</strong></div><div><small>实际下载线路</small><strong>{{updateGeoText}}</strong></div></div>
      <div class="panel settings"><CandyToggle v-model="geoEdit.auto" label="自动联网更新"/><div class="actions"><label class="inline">检查间隔<select class="field" v-model.number="geoEdit.hours"><option v-for="n in [6,12,24,72,168]" :key="n" :value="n">{{n}} 小时</option></select></label><label class="inline">下载线路<select class="field" v-model="geoEdit.source"><option v-for="[key,name] in sources" :key="key" :value="key">{{name}}</option></select></label><button class="btn soft sm" @click="run('保存更新设置',()=>desktop('geo-settings',geoEdit),true)">保存设置</button></div></div>
      <p class="meta">Geo 数据来自 MetaCubeX，整组下载并校验通过后才会替换。</p>
      <div class="actions"><button class="btn sm" @click="run('检查 Geo 更新',()=>desktop('geo-now'),true)">立即检查更新</button><button class="btn plain sm" :disabled="!summary?.geo.previous" @click="confirmDo('回滚 Geo 并暂停自动更新？',()=>void run('回滚 Geo',()=>desktop('geo-undo'),true))">回滚并暂停</button><button class="btn soft sm" @click="sync">同步到受保护 TUN…</button></div>
      <p v-if="summary?.geo.error" class="callout bad">{{summary.geo.error}}　重试 {{dateValue(summary.geo.retry)}}</p><ul v-if="summary?.geo.fallbacks?.length" class="meta"><li v-for="e in summary.geo.fallbacks" :key="e">{{e}}</li></ul>
    </div>
    </Transition>
    </fieldset></main>
  </div>
  <footer :class="{error:failed,busy}" role="status"><span v-if="busy" class="spin" aria-hidden="true"></span><svg v-else-if="notice==='success'" viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m3.5 8.5 3 3 6-7"/></svg><span>{{message||'就绪'}}</span></footer>
  <Transition name="fade"><div v-if="dialog" class="overlay" @keydown.esc="close" @click.self="close">
  <Transition name="pop" appear><form ref="dialogEl" class="edit-card" role="dialog" aria-modal="true" :aria-label="dialog==='rule'?'编辑规则':dialog==='node'?'编辑节点':'确认操作'" @submit.prevent="dialog==='rule'?putRule():dialog==='node'?saveNode():accept()">
    <template v-if="dialog==='rule'"><h2>{{ruleEdit.add?'新增':'编辑'}}规则</h2><label class="field-label">匹配条件<select class="field" v-model="ruleEdit.kind"><option v-for="f in fields" :key="f" :value="f">{{fieldLabels[f]}} · {{f}}</option></select></label><label class="field-label">匹配值（每行一个）<textarea class="field mono" v-model="ruleEdit.values" required rows="4"/></label><label class="field-label">动作<select class="field" v-model="ruleEdit.action"><option v-for="a in ['omhy','direct','reject','resolve']" :key="a" :value="a">{{actionName(a)}}</option></select></label></template>
    <template v-else-if="dialog==='node'"><h2>{{nodeEdit.add?'新增':'编辑'}}节点</h2><div class="node-fields"><label class="field-label">节点名称<input class="field" v-model="nodeEdit.id" :readonly="!nodeEdit.add" required maxlength="24"/></label><label class="field-label">端口<input class="field" v-model="nodeEdit.port" type="number" min="1" max="65535" required/></label><label class="field-label">服务器<input class="field" v-model.trim="nodeEdit.server" required/></label><label class="field-label">TLS 域名<input class="field" v-model.trim="nodeEdit.sni" placeholder="留空时与服务器相同"/></label><label class="field-label">认证密码<input class="field" type="password" v-model="nodeEdit.auth" autocomplete="new-password" :required="nodeEdit.add" :placeholder="nodeEdit.add?'':'留空则不修改'"/></label><label class="field-label">Mariner 密码<input class="field" type="password" v-model="nodeEdit.transportPassword" autocomplete="new-password" :required="nodeEdit.add" :placeholder="nodeEdit.add?'':'留空则不修改'"/></label></div><label class="check-row"><input type="checkbox" v-model="nodeEdit.default"/>设为默认节点</label></template>
    <template v-else><h2>确认操作</h2><p class="confirm">{{confirmText}}</p></template>
    <p v-if="failed" class="callout bad">{{message}}</p><div class="actions end"><button type="button" class="btn quiet" :disabled="busy" @click="close">取消</button><button type="submit" class="btn" :disabled="busy"><span v-if="busy" class="spin" aria-hidden="true"></span>{{dialog==='rule'?'加入草稿':dialog==='node'?'保存节点':'确认'}}</button></div>
  </form></Transition></div></Transition>
</div>
</template>

<style scoped>
.desktop-management{display:flex;flex-direction:column;height:100%;overflow:hidden;color:var(--ink)}
.manage-head{flex:none;display:flex;align-items:center;gap:12px;padding:12px 18px}
.manage-head h1{font-size:19px;font-weight:650;letter-spacing:-.02em}
.manage-head .state{margin-left:auto}
.manage-head .state .status-dot{width:6px;height:6px}
.back svg{transition:transform var(--dur) var(--ease-out)}
.back:hover svg{transform:translateX(-2px)}
.manage-layout{display:flex;flex:1;min-height:0;padding:0 14px 0 10px;gap:10px}
.manage-layout nav{width:132px;flex:none;padding:4px 0;display:flex;flex-direction:column;gap:3px}
.manage-layout nav button{position:relative;display:flex;align-items:center;gap:9px;height:36px;padding:0 10px;border:0;border-radius:10px;background:transparent;color:var(--ink-2);font-size:12.5px;cursor:pointer;text-align:left;transition:background var(--dur) ease,color var(--dur) ease}
.manage-layout nav button svg{flex:none;color:var(--muted);transition:color var(--dur) ease,transform var(--dur) var(--ease-spring)}
.manage-layout nav button:hover:not(.selected){background:var(--glass-soft)}
.manage-layout nav button:hover svg{transform:scale(1.08)}
.manage-layout nav .selected{color:var(--brand-ink);font-weight:600;background:var(--surface-solid);box-shadow:var(--shadow-sm),0 0 0 1px var(--line)}
.manage-layout nav .selected::before{content:'';position:absolute;left:-10px;top:9px;bottom:9px;width:3px;border-radius:0 3px 3px 0;background:var(--brand)}
.manage-layout nav .selected svg{filter:drop-shadow(0 0 6px var(--brand-glow))}
.manage-layout nav .selected svg{color:var(--brand)}
.dirty{width:6px;height:6px;margin-left:auto;border-radius:50%;background:var(--amber);box-shadow:0 0 0 2px var(--amber-soft)}
.manage-layout main{flex:1;min-width:0;padding:16px 18px;overflow:auto;background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow);backdrop-filter:blur(14px)}
.contents{border:0;min-width:0}
.pane{display:flex;flex-direction:column;gap:12px}
.heading{display:flex;align-items:center;justify-content:space-between;gap:10px}
.desktop-management h2{font-size:18px;font-weight:760;letter-spacing:-.03em}
.desktop-management h3{font-size:12.5px;font-weight:600;color:var(--ink-2);margin-top:4px}
.actions{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.actions.end{justify-content:flex-end;margin-top:4px}
.toolbar .search{flex:1;min-width:160px;max-width:320px}
.inline{display:inline-flex;align-items:center;gap:7px;font-size:12px;color:var(--muted)}
.inline .field{width:auto;min-width:90px}
.panel{padding:12px 14px;border-radius:var(--radius-md);background:var(--surface-2);border:1px solid var(--line)}
.settings{display:grid;gap:4px}
.settings :deep(.toggle-row){padding:9px 2px}
.settings .actions{padding-top:8px;border-top:1px solid var(--line)}
.facts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.facts>div{padding:10px 12px 10px 14px;border-radius:var(--radius-md);background:var(--surface-2);min-width:0;display:grid;gap:4px;box-shadow:inset 2px 0 0 var(--brand-soft-2)}
.facts small{font-size:10px;font-weight:700;letter-spacing:.12em;color:var(--faint)}
.facts code,.facts strong{font-size:12.5px;font-weight:600;overflow-wrap:anywhere}
.facts .bad{color:var(--danger)}
.probe{grid-template-columns:repeat(4,minmax(0,1fr))}
.contents{height:100%}
.pane.fill{min-height:100%}
.table-wrap.rules-table{flex:1;min-height:120px;max-height:none}
.rule-bar{padding-top:10px;border-top:1px solid var(--line)}
.push{margin-left:auto}
.seg-pair{display:inline-flex;gap:2px}
.toolbar{gap:6px}
.table-wrap{max-height:260px}
.nodes-table th:first-child,.nodes-table td:first-child{min-width:7em;white-space:nowrap}
.nodes-table th:nth-child(3),.nodes-table td:nth-child(3){min-width:6.5ch;white-space:nowrap}
.nodes-table .val{overflow-wrap:anywhere}
.num{font-variant-numeric:tabular-nums;color:var(--muted)}
.val{font-family:var(--font-mono);font-size:11.5px}
.act{display:inline-block;padding:1px 7px;border-radius:6px;font-family:var(--font-mono);font-size:11px;background:var(--surface-3);color:var(--ink-2)}
.act.omhy,.act.route{background:var(--brand-soft);color:var(--brand-ink)}
.act.direct{background:var(--info-soft);color:var(--info-ink)}
.act.reject,.act.block{background:var(--danger-soft);color:var(--danger)}
.tag{display:inline-block;margin:0 0 0 6px;padding:0 6px;border-radius:5px;font-size:10px;background:var(--surface-3);color:var(--muted)}
.tag.ok{background:var(--brand-soft);color:var(--brand-ink)}
.table-wrap td small.tag{display:inline-block}
.diag{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px 14px}
.diag .actions,.tun-check{grid-column:1/-1}
.result{padding:12px 14px;border-radius:var(--radius-md);background:var(--brand-soft);color:var(--brand-ink)}
.result pre{white-space:pre-wrap;font:11.5px/1.6 var(--font-mono);margin:6px 0 0;color:var(--ink-2);user-select:text}
.meta{font-size:11.5px;color:var(--muted);line-height:1.6}
.meta code{font-size:11px;color:var(--ink-2)}
ul.meta{padding-left:18px}
.callout{padding:9px 12px;border-radius:var(--radius-md);background:var(--brand-soft);color:var(--brand-ink);line-height:1.5;overflow-wrap:anywhere}
.callout.bad{background:var(--danger-soft);color:var(--danger-ink)}
.desktop-management>footer{flex:none;display:flex;align-items:center;gap:7px;margin:8px 14px 10px 152px;padding:6px 12px;min-height:30px;border-radius:999px;font-size:11.5px;color:var(--brand-ink);background:var(--glass-soft);border:1px solid var(--line);overflow-wrap:anywhere;transition:background var(--dur) ease,color var(--dur) ease}
.desktop-management>footer.busy{color:var(--ink-2)}
.desktop-management>footer.error{color:var(--danger-ink);background:var(--danger-soft);border-color:#c2557020}
.overlay{position:fixed;inset:0;display:grid;place-items:center;background:var(--overlay);backdrop-filter:blur(4px);z-index:10}
.edit-card{display:grid;gap:12px;width:440px;max-width:calc(100vw - 40px);max-height:calc(100vh - 60px);overflow:auto;padding:20px 22px;background:var(--dialog-bg);border:1px solid var(--dialog-border);border-radius:var(--radius-lg);box-shadow:var(--shadow-lg)}
.edit-card h2{font-size:15px}
.node-fields{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px 12px}
.confirm{font-size:13px;line-height:1.7;color:var(--ink-2)}
@media (max-width:820px){.manage-layout nav{width:46px}.manage-layout nav button span{display:none}.manage-layout nav button{justify-content:center;padding:0}.dirty{position:absolute;top:6px;right:6px}.desktop-management>footer{margin-left:66px}.probe{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>
