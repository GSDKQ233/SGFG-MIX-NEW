<script setup lang="ts">
import {computed,onMounted,onUnmounted,ref} from 'vue'
import {tunCall} from '../tunBridge'
import SegTabs from './SegTabs.vue'
type State={lab:boolean,active:boolean,recoverySuggested:boolean,upstream:string,tcp:string,udp:string}
type Floor={requirePQC:boolean,pqcGroup:string,requireMLDSA:boolean}
const state=ref<State>({lab:false,active:false,recoverySuggested:false,upstream:'未核验',tcp:'未实测',udp:'未实测'})
const policy=ref(''),saved=ref(''),busy=ref(false),message=ref(''),warning=ref(false),step=ref('policy')
const domain=ref('www.example.org'),ip=ref(''),port=ref(443),net=ref('tcp'),proc=ref(''),preview=ref('')
const tlsHost=ref(''),endpoint=ref(''),auth=ref(''),tp=ref(''),mode=ref('omhy-direct')
const pqc=ref(false),group=ref(''),mldsa=ref(false),unlock=ref(false),consent=ref(false),confirmRecovery=ref(false)
const dirty=computed(()=>policy.value!==saved.value)
const tabs=[{key:'policy',label:'规则'},{key:'preview',label:'命中预演'},{key:'node',label:'节点与运行'}]
let timer:number|undefined
async function status(){state.value=await tunCall<State>('State')}
async function go(job:()=>Promise<void>){if(busy.value)return;busy.value=true;warning.value=false;message.value='';try{await job()}catch(e){message.value=String(e);warning.value=true}finally{busy.value=false}}
onMounted(()=>{void go(async()=>{saved.value=policy.value=await tunCall<string>('Policy');await status();const f=await tunCall<Floor>('Floor');pqc.value=!!f.requirePQC;group.value=f.pqcGroup??'';mldsa.value=!!f.requireMLDSA});timer=window.setInterval(()=>{void status().catch(()=>{})},3000)})
onUnmounted(()=>{clearInterval(timer);auth.value='';tp.value=''})
async function readFile(ev:Event){const input=ev.target as HTMLInputElement;const f=input.files?.[0];input.value='';if(!f)return;await go(async()=>{if(f.size>28672)throw Error('文件不能超过 28 KiB');policy.value=await tunCall<string>('Validate',await f.text());message.value='格式没问题。保存后，下次启动 TUN 时使用。'})}
function rows():{rules:unknown[];[k:string]:unknown}{const p=JSON.parse(policy.value);if(!Array.isArray(p.rules))throw Error('规则文件里缺少 rules 列表');return p}
const ruleList=computed(()=>{try{return rows().rules.map((r:any)=>String(r.id??'?'))}catch{return []}})
function move(i:number,delta:number){const p=rows();const j=i+delta;if(j<0||j>=p.rules.length)return;[p.rules[i],p.rules[j]]=[p.rules[j],p.rules[i]];policy.value=JSON.stringify(p,null,2)}
function example(){void go(async()=>{policy.value=await tunCall<string>('Example');message.value='示例已放进编辑区，还没有保存。'})}
function validate(){void go(async()=>{policy.value=await tunCall<string>('Validate',policy.value);message.value='规则检查通过。'})}
function save(){void go(async()=>{policy.value=saved.value=await tunCall<string>('Save',policy.value);message.value='已保存。需要时可以回滚到上一版。'})}
function rollback(){void go(async()=>{policy.value=saved.value=await tunCall<string>('Rollback');message.value='已回滚到上一版规则。'})}
function decide(){void go(async()=>{const d=await tunCall<{id:string,action:string,reason:string}>('Preview',policy.value,{domain:domain.value,ip:ip.value,port:Number(port.value),network:net.value,process:proc.value});preview.value=d.id+' → '+d.action+'：'+d.reason})}
function floor(){void go(async()=>{await tunCall('SetFloor',{requirePQC:pqc.value,pqcGroup:group.value,requireMLDSA:mldsa.value},unlock.value);unlock.value=false;message.value='安全锁已保存。导入规则不会改动它。'})}
function start(){void go(async()=>{if(dirty.value)throw Error('请先保存规则');if(!consent.value)throw Error('请先勾选「我在测试机上操作」');await tunCall('Start',{transport:mode.value,tlsHost:tlsHost.value,endpoint:endpoint.value,auth:auth.value,transportPassword:tp.value,requirePQC:pqc.value,pqcGroup:group.value,requireMLDSA:mldsa.value,consent:consent.value});auth.value='';tp.value='';consent.value=false;await status();message.value='TUN 已启动，TCP 和 UDP 还没有实测。'})}
function stop(){void go(async()=>{await tunCall('Stop');await status();message.value='TUN 已停止。'})}
function recover(){void go(async()=>{if(!confirmRecovery.value)throw Error('请先勾选确认');await tunCall('Recover',true);confirmRecovery.value=false;await status();message.value='已解除 SGFG 的网络隔离。'})}
</script>

<template><section class="tun-pane" aria-label="TUN 分流">
<div class="tun-head">
  <span class="pill" :class="state.active?'ok':state.lab?'warn':''"><i class="status-dot" :class="{on:state.active}"></i>{{state.active?'TUN 已启动':state.lab?'测试功能 · 默认关闭':'只编辑规则 · 不接管网络'}}</span>
  <span v-if="dirty" class="pill warn">草稿未保存</span>
</div>
<p v-if="state.recoverySuggested" class="callout bad" role="alert">上次 TUN 操作待恢复，系统隔离状态尚未核实。可在「节点与运行」中清理 SGFG 的隔离规则。</p>
<SegTabs v-model="step" class="tun-tabs" :items="tabs" label="TUN 分区" />
<Transition name="slide" mode="out-in">
<div v-if="step==='policy'" key="policy" class="tun-body">
<p class="note">从上到下首条命中，所有规则在本地处理。</p><details class="fold note-fold"><summary>规则怎么写</summary><div class="fold-body note">没写规则的流量只会走代理或被拒绝，想直连要单独写一条。兜底设为 block 时，记得加一条「端口 53 → proxy」，否则 DNS 会被拦下；53 和 853 端口不能直连。按域名匹配需要先经过系统 DNS 解析，应用自带的加密 DNS 识别不了域名。</div></details>
<label class="field-label">规则 JSON（版本 1）<textarea class="field mono" v-model="policy" spellcheck="false" :disabled="state.active||busy" rows="7"/></label>
<div class="actions"><button class="btn plain sm" :disabled="busy||state.active" @click="example">载入示例</button><label class="btn plain sm file" :class="{off:busy||state.active}">导入 JSON<input type="file" accept=".json,application/json" :disabled="busy||state.active" @change="readFile"></label><button class="btn soft sm" :disabled="busy" @click="validate">校验</button><button class="btn sm" :disabled="busy||!dirty||state.active" @click="save">保存</button><button class="btn quiet sm" :disabled="busy||state.active" @click="rollback">回滚</button></div>
<TransitionGroup v-if="ruleList.length" tag="ol" name="list-anim" class="rule-list"><li v-for="(r,i) in ruleList" :key="r+'-'+i"><span class="idx">{{i+1}}</span><code>{{r}}</code><span class="moves"><button class="btn quiet sm icon" :disabled="busy||state.active||!i" aria-label="上移规则" title="上移" @click="move(i,-1)"><svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m4 10 4-4 4 4"/></svg></button><button class="btn quiet sm icon" :disabled="busy||state.active||i===ruleList.length-1" aria-label="下移规则" title="下移" @click="move(i,1)"><svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m4 6 4 4 4-4"/></svg></button></span></li></TransitionGroup></div>
<div v-else-if="step==='preview'" key="preview" class="tun-body"><p class="note">预演只在本地计算，不联网。信息不够判断时按拒绝处理，不会退回直连。</p>
<div class="grid2"><label class="field-label">域名<input class="field" v-model="domain" placeholder="example.org"></label><label class="field-label">目标 IP<input class="field" v-model="ip" placeholder="可选"></label><label class="field-label">端口<input class="field" v-model="port" type="number" min="1" max="65535"></label><label class="field-label">协议<select class="field" v-model="net"><option>tcp</option><option>udp</option><option>icmp</option></select></label><label class="field-label span2">进程完整路径（可选）<input class="field" v-model="proc"></label></div>
<div class="actions"><button class="btn sm" :disabled="busy" @click="decide">预演当前草稿</button></div><Transition name="pop"><output v-if="preview" :key="preview" class="result">{{preview}}</output></Transition></div>
<div v-else key="node" class="tun-body">
<p class="note">节点信息只保存在内存里，关闭后需要重新填写。换了网络要重新启动一次 TUN。</p>
<div class="grid2">
<label class="field-label span2">传输方式<select class="field" v-model="mode"><option>omhy-direct</option><option>omhy-turtleor</option></select></label>
<label class="field-label">证书域名<input class="field" v-model.trim="tlsHost" autocomplete="off" spellcheck="false"></label><label class="field-label">固定 IP:端口<input class="field" v-model.trim="endpoint" placeholder="例如 192.0.2.1:10520" autocomplete="off"></label><label class="field-label">认证密码<input class="field" v-model="auth" type="password" autocomplete="off"></label><label class="field-label">Mariner 密码<input class="field" v-model="tp" type="password" autocomplete="off"></label>
</div>
<details class="fold"><summary>TUN 连接的加密要求</summary><div class="fold-body"><label class="check-row"><input v-model="pqc" type="checkbox">要求 PQC 密钥交换</label><label class="field-label">指定密钥交换组（可选）<input class="field" v-model.trim="group"></label><label class="check-row"><input v-model="mldsa" type="checkbox">要求 ML-DSA 证书</label><label class="check-row"><input v-model="unlock" type="checkbox">我确认要修改安全锁</label><div class="actions"><button class="btn plain sm" :disabled="busy||state.active" @click="floor">保存安全锁</button></div></div></details>
<div class="facts"><div><small>TUN</small><strong>{{state.active?'已启动':'未启动'}}</strong></div><div><small>上游</small><strong>{{state.upstream}}</strong></div><div><small>TCP</small><strong>{{state.tcp}}</strong></div><div><small>UDP</small><strong>{{state.udp}}</strong></div></div>
<label class="check-row consent" :class="{off:!state.lab}"><input v-model="consent" type="checkbox" :disabled="!state.lab">我在测试机上操作</label><p class="note consent-note">TUN 运行时退出 SGFG，系统可能保留隔离规则。退出前请先点「停止并恢复网络」。</p>
<div class="actions"><button class="btn" :disabled="!state.lab||busy||state.active||!consent||dirty" @click="start"><span v-if="busy" class="spin" aria-hidden="true"></span>启动 TUN</button><button class="btn danger" :disabled="!state.active||busy" @click="stop">停止并恢复网络</button></div>
<details class="fold"><summary>异常退出后恢复网络</summary><div class="fold-body"><label class="check-row"><input v-model="confirmRecovery" type="checkbox">我确认解除隔离，解除后直连流量不再受保护</label><div class="actions"><button class="btn danger sm" :disabled="!confirmRecovery||busy||state.active" @click="recover">解除 SGFG 隔离</button></div></div></details></div>
</Transition>
<Transition name="fade"><p v-if="message" class="callout" :class="{bad:warning}" :role="warning?'alert':'status'">{{message}}</p></Transition></section></template>
<style scoped>
.tun-pane{padding:16px 18px;overflow:auto;font-size:12.5px;color:var(--ink)}
.tun-head{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px}
.tun-head .status-dot{width:6px;height:6px}
.tun-tabs{display:grid;margin-bottom:12px}
.tun-body{display:grid;gap:10px}
.note{font-size:11.5px;line-height:1.65;color:var(--muted)}
.actions{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.span2{grid-column:1/-1}
.file{position:relative;overflow:hidden}
.file input{position:absolute;inset:0;opacity:0;cursor:pointer}
.file.off{opacity:.5;pointer-events:none}
.rule-list{list-style:none;display:grid;gap:4px;max-height:180px;overflow:auto;padding:4px;border:1px solid var(--line);border-radius:var(--radius-md);background:var(--glass-soft)}
.rule-list li{display:flex;align-items:center;gap:8px;padding:4px 6px;border-radius:8px;transition:background var(--dur-fast) ease}
.rule-list li:hover{background:var(--surface-2)}
.rule-list .idx{width:20px;text-align:right;color:var(--faint);font-size:10.5px;font-variant-numeric:tabular-nums}
.rule-list code{font-size:11.5px;overflow-wrap:anywhere}
.moves{margin-left:auto;display:flex;gap:2px}
.result{display:block;padding:10px 12px;border-radius:var(--radius-md);background:var(--brand-soft);color:var(--brand-ink);font-weight:600;overflow-wrap:anywhere}
.fold{border:1px solid var(--line);border-radius:var(--radius-md);background:var(--glass-soft)}
.note-fold{margin-top:-4px}
.consent-note{margin:-6px 0 0 24px}
.fold summary{padding:9px 12px;cursor:pointer;font-size:12px;color:var(--ink-2);list-style-position:inside}
.fold[open] summary{border-bottom:1px solid var(--line)}
.fold-body{display:grid;gap:8px;padding:10px 12px}
.facts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px}
.facts>div{padding:7px 9px;border-radius:9px;background:var(--surface-2);min-width:0}
.facts small{display:block;font-size:10px;color:var(--muted)}
.facts strong{font-size:12px;font-weight:600;overflow-wrap:anywhere}
.consent{padding:9px 11px;border-radius:var(--radius-md);background:var(--amber-soft);color:var(--amber-ink)}
.consent.off{opacity:.6}
.callout{margin-top:10px;padding:9px 12px;border-radius:var(--radius-md);background:var(--brand-soft);color:var(--brand-ink);line-height:1.5;overflow-wrap:anywhere}
.callout.bad{background:var(--danger-soft);color:var(--danger-ink)}
@media (max-width:460px){.grid2,.facts{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>
