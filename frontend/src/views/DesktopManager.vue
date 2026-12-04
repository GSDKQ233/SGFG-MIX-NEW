<script setup lang="ts">
import { computed, ref, watch, onUnmounted } from 'vue'
import { Window } from '@wailsio/runtime'
import TitleBar from '../components/TitleBar.vue'
import CandyToggle from '../components/CandyToggle.vue'
import { desktop, fields, fieldLabels, ruleField, ruleValues, shortVersion, dateValue } from '../desktopBridge'
import type { Summary, Rule, State, Preferences, Node } from '../desktopBridge'

const props=defineProps<{active:boolean}>()
defineEmits<{(e:'back'):void}>()
const sections=['连接','规则','节点','分流诊断','Geo 更新']
const tab=ref('连接'), summary=ref<Summary>(), state=ref<State>({active:false})
const busy=ref(false), message=ref(''), failed=ref(false)
const rules=ref<Rule[]>([]), final=ref('omhy'), dirty=ref(false), revision=ref('')
const sel=ref(-1), filter=ref(''), dialog=ref(''), confirmText=ref('')
let confirmAction:(()=>void)|undefined
const ruleEdit=ref({kind:'domain_suffix',values:'',action:'omhy',add:false})
const selectedNode=ref('B'), nodeEdit=ref({id:'',server:'',port:'443',sni:'',auth:'',transportPassword:'',default:false,add:true})
const prefs=ref<Preferences>({autoConnect:true,logon:true,loginNode:'B',nextNode:'B'})
const geoEdit=ref({auto:true,hours:24,source:'auto'})
const sources=[['auto','自动择源'],['github-api','优先 GitHub API'],['github-raw','优先 GitHub Raw'],['jsdelivr','优先 jsDelivr CDN']]
const sourceName=(s:string)=>({'github-api':'GitHub API','github-raw':'GitHub Raw','jsdelivr':'jsDelivr CDN'}[s.trim()]||s)
const probeResults=ref<Record<string,Record<string,string>>>({})
const input=ref({target:'',process:'',ips:'',tun:false}), diagnosis=ref(''), trace=ref('')
type Flow={id:string;time:string;process:string;target:string;rule:string;outbound:string;result:string}
const flows=ref<Flow[]>([])
const flowErr=ref('')
const displayed=computed(()=>{
 const seen=new Map<string,number>(), term=filter.value.trim().toLowerCase()
 return rules.value.map((rule,index)=>{
   const key=ruleField(rule),value=ruleValues(rule).join(', '),signature=key+'\n'+value, earlier=seen.get(signature)
   if(earlier===undefined)seen.set(signature,index+1)
   return {index,key,value,earlier,action:rule.outbound||rule.action}
 }).filter(r=>!term||[r.key,r.value,r.action,String(r.index+1)].join(' ').toLowerCase().includes(term))
})
const chosen=computed(()=>summary.value?.nodes.items.find(n=>n.id===selectedNode.value))
const live=computed(()=>state.value.active ? ((state.value.mode==='tun'?'受保护 TUN':'回环代理')+' · '+(state.value.node||'连接中')) : '已断开')
const guardText:Record<string,string>={IDLE:'就绪',ACTIVE:'TUN 保护中',ARMING:'启用保护中',STOPPING:'正在断开',LOCKED:'故障阻断',OFFLINE:'未运行',UNAVAILABLE:'不可用'}
const updateGeoText=computed(()=>summary.value?.geo.used?.split(',').map(sourceName).join(' + ')||'安装时提供')
let timer:number|undefined, reading=false
function tell(text:string,bad=false){message.value=text;failed.value=bad}
async function refresh(force=false){
 const data=await desktop<Summary>('summary')
 summary.value=data
 if(force||!dirty.value){rules.value=structuredClone(data.policy.rules);final.value=data.policy.final;revision.value=data.revision;dirty.value=false;sel.value=-1}
 if(!data.nodes.items.some(n=>n.id===selectedNode.value))selectedNode.value=data.nodes.default
 prefs.value={...(data.preferences||{logon:true,autoConnect:true,nextNode:'B',loginNode:'B'})}
 geoEdit.value={auto:data.geo.auto,hours:data.geo.hours,source:data.geo.source}
}
async function run<T>(title:string,fn:()=>Promise<T>,reload=false,force=false):Promise<T|undefined>{
 if(busy.value)return
 busy.value=true;tell(title+'…')
 try{const result=await fn();if(reload)await refresh(force);tell(title+'完成');return result}
 catch(e){tell(String(e instanceof Error?e.message:e),true)}
 finally{busy.value=false}
}
async function poll(){
 if(reading||!props.active)return;reading=true
 try{state.value=await desktop<State>('status')
   if(tab.value==='分流诊断'){flows.value=(await desktop<{rows:Flow[]}>('flows')).rows;flowErr.value=''}
 }catch(e){flowErr.value=String(e)}finally{reading=false}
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
 if(!values.length){tell('请填写匹配值',true);return}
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
 if(!/^[A-Z0-9][A-Z0-9_-]{0,23}$/.test(id)||!n.server.trim()||!Number.isInteger(Number(n.port))||Number(n.port)<1||Number(n.port)>65535){tell('请核对节点标识、服务器和端口',true);return}
 if(n.add&&summary.value?.nodes.items.some(x=>x.id===id)){tell('该节点标识已存在',true);return}
 const result=await run('保存加密节点',()=>desktop('node-save',{...n,id,revision:summary.value?.nodes.revision}),true)
 if(result){selectedNode.value=id;close()}
}
function testNode(){const id=selectedNode.value;void run('检测节点 '+id,async()=>{probeResults.value[id]=await desktop<Record<string,string>>('node-test',{id})})}
async function inspect(real:boolean){
 const q={...input.value};if(!q.target.trim()){tell('请输入域名或 IP',true);return}
 await run(real?'经当前会话测试 HTTPS':'预演已保存规则',async()=>{
   if(real){const r=await desktop<{result:string;outbound:string;reason:string;id:string}>('test-route',q);diagnosis.value=r.result+'  →  '+r.outbound;trace.value=[r.reason,r.id?'连接 '+r.id:''].filter(Boolean).join(' · ');await poll()}
   else{const r=await desktop<{outbound:string;reason:string;steps:string[];geo:string;policy:string}>('diagnose',q);diagnosis.value=r.reason+'  →  '+r.outbound;trace.value=[...r.steps,'策略 '+r.policy+'  ·  Geo '+shortVersion(r.geo)].join('\n')}
 })
}
function connection(action:string){void run('更新连接状态',async()=>{await desktop(action,{id:selectedNode.value});await poll()})}
</script>

<template>
<div class="win desktop-management">
  <TitleBar title="SGFG" subtitle="桌面管理" show-min show-max @close="Window.Close()" />
  <header class="manage-head"><button class="return" @click="$emit('back')">‹ 主界面</button><h1>桌面管理</h1><span class="state" :class="{on:state.active}">{{live}}</span></header>
  <div class="manage-layout">
    <nav aria-label="桌面管理分区"><button v-for="name in sections" :key="name" :class="{selected:tab===name}" :aria-current="tab===name?'page':undefined" @click="tab=name">{{name}}<span v-if="name==='规则'&&dirty" aria-label="未保存"> •</span></button></nav>
    <main>
    <fieldset :disabled="busy" class="contents">
    <template v-if="tab==='连接'">
      <h2>连接</h2><div class="facts"><div><small>当前连接</small><strong>{{live}}</strong></div><div><small>守护服务</small><strong>{{guardText[state.guard||'']||'读取中'}}</strong></div><div><small>应用代理</small><code>127.0.0.1:17888</code></div><div><small>运行中的规则 / Geo</small><code>{{state.active ? (state.policyVersion?.split('/').map(shortVersion).join(' / ')||'读取中') : '—'}}</code></div></div>
      <p v-if="state.policyError" class="error">{{state.policyError}}</p>
      <div class="actions"><select aria-label="连接节点" v-model="selectedNode"><option v-for="n in summary?.nodes.items" :key="n.id">{{n.id}}</option></select><button class="primary" :disabled="state.active" @click="connection('start')">连接回环代理</button><button :disabled="!state.active" @click="connection('stop')">断开</button><button :disabled="state.active" @click="connection('start-tun')">启动受保护 TUN…</button><button v-if="['LOCKED','UNAVAILABLE','OFFLINE'].includes(state.guard||'')" @click="connection('recover')">恢复网络…</button></div>
      <h3>登录行为</h3><div class="settings"><CandyToggle v-model="prefs.logon" label="登录时显示托盘" @change="v=>{if(!v)prefs.autoConnect=false}"/><CandyToggle v-model="prefs.autoConnect" label="登录时自动连接回环代理" @change="v=>{if(v)prefs.logon=true}"/></div>
      <div class="actions"><label>登录节点 <select v-model="prefs.loginNode"><option v-for="n in summary?.nodes.items" :key="n.id">{{n.id}}</option><option value="@last">上次连接的节点</option></select></label><button @click="run('保存登录设置',()=>desktop('prefs-save',prefs),true)">保存登录设置</button></div>
    </template>
    <template v-else-if="tab==='规则'">
      <div class="heading"><h2>分流规则</h2><span>{{rules.length}} 条{{dirty?' · 草稿未应用':''}}</span></div>
      <div class="actions"><input v-model="filter" type="search" placeholder="筛选域名、进程或规则集" aria-label="筛选规则"/><button @click="editRule(true)">新增</button><button :disabled="sel<0" @click="editRule(false)">编辑</button><button :disabled="sel<0" @click="rules.splice(sel,1);sel=-1;dirty=true">移除</button><button :disabled="sel<1" @click="move(-1)">上移</button><button :disabled="sel<0||sel>=rules.length-1" @click="move(1)">下移</button></div>
      <div class="tablebox rules-table"><table><thead><tr><th>顺序</th><th>条件</th><th>匹配值</th><th>动作</th></tr></thead><tbody><tr v-for="r in displayed" :key="r.index" :class="{picked:r.index===sel}" tabindex="0" @click="sel=r.index" @keydown.enter="sel=r.index;editRule(false)" @dblclick="sel=r.index;editRule(false)"><td>{{r.index+1}}</td><td>{{fieldLabels[r.key]||r.key}}</td><td class="val">{{r.value}}<small v-if="r.earlier">同条件也见 #{{r.earlier}}</small></td><td><code>{{r.action}}</code></td></tr></tbody></table></div>
      <div class="actions"><label>兜底 <select v-model="final" @change="dirty=true"><option>omhy</option><option>direct</option></select></label><button class="primary" :disabled="!dirty" @click="saveRules">校验并应用</button><button :disabled="!dirty" @click="confirmDo('放弃未保存的规则？',()=>void run('重新载入规则',()=>refresh(true)))">放弃草稿</button><button @click="confirmDo('还原上次保存的规则？',()=>void run('回滚规则',()=>desktop('rules-undo',{revision}),true,true))">回滚</button><button @click="sync">同步到受保护 TUN…</button></div>
      <p class="meta">回环 {{shortVersion(summary?.revision)}}　受保护 TUN {{shortVersion(summary?.machinePolicy)}}</p>
    </template>
    <template v-else-if="tab==='节点'">
      <div class="heading"><h2>节点</h2><span>OMHY · Mariner / BBR</span></div>
      <div class="tablebox"><table><thead><tr><th>节点</th><th>服务器</th><th>端口</th><th>TLS 域名</th></tr></thead><tbody><tr v-for="n in summary?.nodes.items" :key="n.id" :class="{picked:n.id===selectedNode}" tabindex="0" @click="selectedNode=n.id" @keydown.enter="selectedNode=n.id" @dblclick="editNode(n)"><td><b>{{n.id}}</b><small v-if="state.active&&state.node===n.id">已连接</small><small v-else-if="n.id===summary?.nodes.default">默认</small></td><td>{{n.server}}</td><td>{{n.port}}</td><td>{{n.sni}}</td></tr></tbody></table></div>
      <div class="actions"><button class="primary" :disabled="!chosen" @click="run('选用节点 '+selectedNode,async()=>{await desktop('select-node',{id:selectedNode});await poll()},true)">选用节点</button><button @click="editNode()">新增</button><button :disabled="!chosen" @click="editNode(chosen)">编辑</button><button :disabled="!chosen" @click="confirmDo('删除节点 '+selectedNode+'？',()=>void run('删除节点',()=>desktop('node-delete',{id:selectedNode,revision:summary?.nodes.revision}),true))">删除</button><button :disabled="!chosen" @click="testNode">独立连通性检测</button></div>
      <div v-if="probeResults[selectedNode]" class="facts"><div v-for="[k,v] in [['handshake','节点握手'],['https','HTTPS'],['udp','UDP DNS'],['ipv6','IPv6 HTTPS']]" :key="k"><small>{{v}}</small><strong>{{probeResults[selectedNode][k]}}</strong></div></div>
    </template>
    <template v-else-if="tab==='分流诊断'">
      <h2>分流诊断</h2><form class="diag" @submit.prevent="inspect(false)"><label>域名或 IP<input v-model.trim="input.target" required placeholder="例如 223.5.5.5" /></label><label>进程路径（可选）<input v-model="input.process" placeholder="例如 chrome.exe"/></label><label>供解析步骤使用的 IP（可选）<input v-model="input.ips" placeholder="多个地址用逗号分隔"/></label><label class="check"><input type="checkbox" v-model="input.tun"/>预演受保护 TUN 策略</label><div class="actions"><button class="primary" type="submit">预演已保存规则</button><button type="button" :disabled="!state.active" @click="inspect(true)">经当前会话实测 HTTPS</button></div></form>
      <div v-if="diagnosis" class="result" aria-live="polite"><strong>{{diagnosis}}</strong><pre>{{trace}}</pre></div><div class="heading"><h3>最近真实连接</h3><button @click="poll">刷新</button></div><p v-if="flowErr" class="error">{{flowErr}}</p>
      <div class="tablebox"><table><thead><tr><th>时间 / 进程</th><th>目标</th><th>命中规则</th><th>出口 / 状态</th></tr></thead><tbody><tr v-for="f in flows" :key="f.id"><td>{{f.time}}<small>{{f.process}}</small></td><td>{{f.target}}</td><td class="val">{{f.rule||'—'}}</td><td>{{f.outbound||'—'}}<small>{{f.result}}</small></td></tr><tr v-if="!flows.length"><td colspan="4">当前会话尚无连接记录</td></tr></tbody></table></div>
    </template>
    <template v-else>
      <h2>Geo 更新</h2><div class="facts"><div><small>回环版本</small><code :title="summary?.geo.active">{{shortVersion(summary?.geo.active)}}</code></div><div><small>受保护 TUN</small><code :title="summary?.machineGeo">{{shortVersion(summary?.machineGeo)}}</code></div><div><small>上次成功检查</small><strong>{{dateValue(summary?.geo.checked)}}</strong></div><div><small>实际下载线路</small><strong>{{updateGeoText}}</strong></div></div>
      <div class="settings"><CandyToggle v-model="geoEdit.auto" label="自动联网更新"/></div><div class="actions"><label>检查间隔 <select v-model.number="geoEdit.hours"><option v-for="n in [6,12,24,72,168]" :key="n" :value="n">{{n}} 小时</option></select></label><label>下载线路 <select v-model="geoEdit.source"><option v-for="[key,name] in sources" :key="key" :value="key">{{name}}</option></select></label><button @click="run('保存更新设置',()=>desktop('geo-settings',geoEdit),true)">保存设置</button></div>
      <p class="meta">GeoIP 国内、私网、Cloudflare 与 GeoSite 国内、私网来自 MetaCubeX 同一次提交。整组通过校验后生效。</p>
      <div class="actions"><button class="primary" @click="run('联网检查规则',()=>desktop('geo-now'),true)">立即检查更新</button><button :disabled="!summary?.geo.previous" @click="confirmDo('回滚 Geo 并暂停自动更新？',()=>void run('回滚 Geo',()=>desktop('geo-undo'),true))">回滚并暂停</button><button @click="sync">同步到受保护 TUN…</button></div>
      <p v-if="summary?.geo.error" class="error">{{summary.geo.error}}　重试 {{dateValue(summary.geo.retry)}}</p><ul v-if="summary?.geo.fallbacks?.length" class="meta"><li v-for="e in summary.geo.fallbacks" :key="e">{{e}}</li></ul>
    </template>
    </fieldset></main>
  </div>
  <footer :class="{error:failed}" role="status">{{message}}</footer>
  <div v-if="dialog" class="overlay" @keydown.esc="close"><form class="edit-card" role="dialog" aria-modal="true" :aria-label="dialog==='rule'?'编辑规则':dialog==='node'?'节点配置':'确认操作'" @submit.prevent="dialog==='rule'?putRule():dialog==='node'?saveNode():accept()">
    <template v-if="dialog==='rule'"><h2>{{ruleEdit.add?'新增':'编辑'}}规则</h2><label>匹配条件<select v-model="ruleEdit.kind"><option v-for="f in fields" :key="f" :value="f">{{fieldLabels[f]}} · {{f}}</option></select></label><label>匹配值（每行一个）<textarea v-model="ruleEdit.values" required rows="4"/></label><label>动作<select v-model="ruleEdit.action"><option v-for="a in ['omhy','direct','reject','resolve']" :key="a">{{a}}</option></select></label></template>
    <template v-else-if="dialog==='node'"><h2>{{nodeEdit.add?'新增':'编辑'}}节点</h2><div class="node-fields"><label>节点标识<input v-model="nodeEdit.id" :readonly="!nodeEdit.add" required maxlength="24"/></label><label>端口<input v-model="nodeEdit.port" type="number" min="1" max="65535" required/></label><label>服务器域名或 IP<input v-model.trim="nodeEdit.server" required/></label><label>TLS 域名<input v-model.trim="nodeEdit.sni" placeholder="默认沿用服务器"/></label><label>认证密码<input type="password" v-model="nodeEdit.auth" autocomplete="new-password" :required="nodeEdit.add" :placeholder="nodeEdit.add?'':'留空沿用'"/></label><label>Mariner 密码<input type="password" v-model="nodeEdit.transportPassword" autocomplete="new-password" :required="nodeEdit.add" :placeholder="nodeEdit.add?'':'留空沿用'"/></label></div><label class="check"><input type="checkbox" v-model="nodeEdit.default"/>设为命令行默认节点</label></template>
    <template v-else><h2>确认操作</h2><p>{{confirmText}}</p></template>
    <p v-if="failed" class="error">{{message}}</p><div class="actions"><button type="submit" class="primary" :disabled="busy">{{dialog==='rule'?'加入草稿':dialog==='node'?'保存节点':'确认'}}</button><button type="button" :disabled="busy" @click="close">取消</button></div>
  </form></div>
</div>
</template>

<style scoped>
.desktop-management{display:flex;flex-direction:column;height:100%;overflow:hidden;color:var(--ink);background:var(--candy-bg-1)}
.manage-head,.heading,.actions{display:flex;align-items:center;gap:9px;flex-wrap:wrap}.manage-head{flex:none;padding:14px 22px 12px;border-bottom:1px solid #cce6d5}.manage-head h1{font-size:21px}.state{margin-left:auto;font-weight:600;color:#56675c}.state.on{color:#047857}.manage-layout{display:flex;flex:1;min-height:0}.manage-layout nav{width:112px;flex:none;padding:16px 8px 16px 12px;display:flex;flex-direction:column;gap:5px}.manage-layout nav button{text-align:left;background:transparent;border-color:transparent}.manage-layout nav .selected,.actions .primary,.edit-card .primary{color:#fff;background:#087b55;border-color:#087b55}.manage-layout main{flex:1;min-width:0;margin:12px 14px 0 0;padding:16px 18px;overflow:auto;background:var(--card);border:1px solid #d4e9da;border-radius:15px}.contents{border:0;min-width:0}.desktop-management h2{font-size:18px;margin-bottom:11px}.desktop-management h3{font-size:14px;margin:17px 0 7px}.heading{justify-content:space-between}.heading span,.meta,small{color:#506657;font-size:12px}.desktop-management button,.desktop-management select,.desktop-management input,.desktop-management textarea{font:inherit}.desktop-management button{background:white;color:var(--green-800);border:1px solid #bddac7;border-radius:8px;padding:6px 10px;cursor:pointer}.desktop-management button:disabled{opacity:.48;cursor:default}.desktop-management button:focus-visible,.desktop-management input:focus-visible,.desktop-management select:focus-visible,.desktop-management tr:focus-visible{outline:2px solid #07885a;outline-offset:1px}.desktop-management input:not([type=checkbox]),.desktop-management select,.desktop-management textarea{border:1px solid #bcd3c5;border-radius:7px;padding:5px 7px;background:white;min-width:0}.actions{margin:9px 0}.facts,.diag,.node-fields{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:9px 14px}.facts>div,.result{background:#f0f8f2;border-radius:10px;padding:9px 11px}.facts small,.tablebox small{display:block}.facts code,.facts strong{font-size:12px;overflow-wrap:anywhere}.settings{margin:12px 0;max-width:500px}.diag label,.node-fields label,.edit-card>label{display:grid;gap:4px;color:#45604e;font-size:12px}.diag .actions{grid-column:1/-1}.desktop-management label.check{display:flex;align-items:center;gap:6px}.tablebox{max-height:245px;overflow:auto;border:1px solid #d1e3d6;border-radius:9px}.rules-table{max-height:clamp(130px,38vh,540px)}table{width:100%;border-collapse:collapse;text-align:left;font-size:12px}td,th{padding:6px 8px;border-bottom:1px solid #e3eee6;overflow-wrap:anywhere}th{position:sticky;top:0;background:#e7f3ea;color:#305b40}.picked{background:#d2efe0}.val{font-family:Consolas,'Microsoft YaHei UI',monospace}.meta{margin:8px 0}.desktop-management footer{padding:6px 18px;min-height:29px;font-size:12px;color:#3d6549;overflow-wrap:anywhere}.error,.desktop-management footer.error{color:#9c2525}.result pre{white-space:pre-wrap;font-size:12px;margin:5px 0 0}.overlay{position:fixed;inset:0;display:grid;place-items:center;background:#17352455;z-index:10}.edit-card{display:grid;gap:10px;min-width:310px;max-width:90vw;padding:22px;background:white;border-radius:16px;box-shadow:0 12px 40px #143a241f}.edit-card textarea{resize:vertical}.edit-card .actions{justify-content:flex-end}.return{font-weight:600}
</style>

