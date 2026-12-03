<script setup lang="ts">
import {computed,onMounted,onUnmounted,ref} from 'vue'
import {tunCall} from '../tunBridge'
type State={lab:boolean,active:boolean,recoverySuggested:boolean,upstream:string,tcp:string,udp:string}
type Floor={requirePQC:boolean,pqcGroup:string,requireMLDSA:boolean}
const state=ref<State>({lab:false,active:false,recoverySuggested:false,upstream:'未核验',tcp:'未实测',udp:'未实测'})
const policy=ref(''),saved=ref(''),busy=ref(false),message=ref(''),warning=ref(false),step=ref('policy')
const domain=ref('www.example.org'),ip=ref(''),port=ref(443),net=ref('tcp'),proc=ref(''),preview=ref('')
const tlsHost=ref(''),endpoint=ref(''),auth=ref(''),tp=ref(''),mode=ref('omhy-direct')
const pqc=ref(false),group=ref(''),mldsa=ref(false),unlock=ref(false),consent=ref(false),confirmRecovery=ref(false)
const dirty=computed(()=>policy.value!==saved.value)
const tabs=[['policy','规则'],['preview','命中预演'],['node','节点与运行']]
let timer:number|undefined
async function status(){state.value=await tunCall<State>('State')}
async function go(job:()=>Promise<void>){if(busy.value)return;busy.value=true;warning.value=false;message.value='';try{await job()}catch(e){message.value=String(e);warning.value=true}finally{busy.value=false}}
onMounted(()=>{void go(async()=>{saved.value=policy.value=await tunCall<string>('Policy');await status();const f=await tunCall<Floor>('Floor');pqc.value=!!f.requirePQC;group.value=f.pqcGroup??'';mldsa.value=!!f.requireMLDSA});timer=window.setInterval(()=>{void status().catch(()=>{})},3000)})
onUnmounted(()=>{clearInterval(timer);auth.value='';tp.value=''})
async function readFile(ev:Event){const input=ev.target as HTMLInputElement;const f=input.files?.[0];input.value='';if(!f)return;await go(async()=>{if(f.size>28672)throw Error('文件超过 28 KiB');policy.value=await tunCall<string>('Validate',await f.text());message.value='本地校验通过，尚未保存或启用。'})}
function rows():{rules:unknown[];[k:string]:unknown}{const p=JSON.parse(policy.value);if(!Array.isArray(p.rules))throw Error('缺少 rules 数组');return p}
const ruleList=computed(()=>{try{return rows().rules.map((r:any)=>String(r.id??'?'))}catch{return []}})
function move(i:number,delta:number){const p=rows();const j=i+delta;if(j<0||j>=p.rules.length)return;[p.rules[i],p.rules[j]]=[p.rules[j],p.rules[i]];policy.value=JSON.stringify(p,null,2)}
function example(){void go(async()=>{policy.value=await tunCall<string>('Example');message.value='示例只载入编辑区，未更改网络。'})}
function validate(){void go(async()=>{policy.value=await tunCall<string>('Validate',policy.value);message.value='规则格式和可执行条件已校验。'})}
function save(){void go(async()=>{policy.value=saved.value=await tunCall<string>('Save',policy.value);message.value='已保存；上一个有效版本可回滚。'})}
function rollback(){void go(async()=>{policy.value=saved.value=await tunCall<string>('Rollback');message.value='已还原上一份规则。'})}
function decide(){void go(async()=>{const d=await tunCall<{id:string,action:string,reason:string}>('Preview',policy.value,{domain:domain.value,ip:ip.value,port:Number(port.value),network:net.value,process:proc.value});preview.value=d.id+' → '+d.action+'：'+d.reason})}
function floor(){void go(async()=>{await tunCall('SetFloor',{requirePQC:pqc.value,pqcGroup:group.value,requireMLDSA:mldsa.value},unlock.value);unlock.value=false;message.value='安全要求单独保存，不随导入的分流规则而改变。'})}
function start(){void go(async()=>{if(dirty.value)throw Error('请先保存规则');if(!consent.value)throw Error('请先确认使用隔离验收机');await tunCall('Start',{transport:mode.value,tlsHost:tlsHost.value,endpoint:endpoint.value,auth:auth.value,transportPassword:tp.value,requirePQC:pqc.value,pqcGroup:group.value,requireMLDSA:mldsa.value,consent:consent.value});auth.value='';tp.value='';consent.value=false;await status();message.value='引擎已就绪，不等于 TCP/UDP 已经实测。'})}
function stop(){void go(async()=>{await tunCall('Stop');await status();message.value='此次会话已停止。'})}
function recover(){void go(async()=>{if(!confirmRecovery.value)throw Error('须先确认解除隔离');await tunCall('Recover',true);confirmRecovery.value=false;await status();message.value='已请求并完成 SGFG 自有隔离清理。'})}
</script>
<template><section class="tun-pane" aria-label="虚拟网卡分流">
<p class="badge">{{state.active?'TUN 已启动':state.lab?'隔离验收构建 · 默认关闭':'规则工作台 · 此构建不会接管网络'}}</p>
<p v-if="state.recoverySuggested" role="alert">上次未正常结束。检查物理网卡后再决定是否解除 SGFG 隔离，不会自动回到直连。</p>
<nav><button v-for="t in tabs" :key="t[0]" :aria-pressed="step===t[0]" @click="step=t[0]">{{t[1]}}</button></nav>
<div v-if="step==='policy'">
<p>从上到下首条命中。默认只能代理或拒绝；直连必须由明确规则授权。所有规则在本地处理。默认 block 时，如需 DNS，请另加端口 53 → proxy；端口 53/853 不允许直连。域名要求先由本系统 DNS 建立映射；同一局域网外的加密 DNS 无法还原域名。</p>
<label>规则 JSON（版本 1）<textarea v-model="policy" spellcheck="false" :disabled="state.active||busy" rows="6"/></label>
<div class="actions"><button :disabled="busy||state.active" @click="example">载入示例</button><label class="file">导入 JSON<input type="file" accept=".json,application/json" :disabled="busy||state.active" @change="readFile"></label><button :disabled="busy" @click="validate">校验</button><button :disabled="busy||!dirty||state.active" @click="save">保存</button><button :disabled="busy||state.active" @click="rollback">回滚</button></div>
<ol v-if="ruleList.length"><li v-for="(r,i) in ruleList" :key="i">{{r}} <button :disabled="busy||state.active||!i" aria-label="上移规则" @click="move(i,-1)">↑</button> <button :disabled="busy||state.active||i===ruleList.length-1" aria-label="下移规则" @click="move(i,1)">↓</button></li></ol></div>
<div v-else-if="step==='preview'"><p>预演不发 DNS 或网络请求。缺少判断保护规则所需的属性时会拒绝，绝不尝试后面的直连。</p>
<label>域名<input v-model="domain" placeholder="example.org"></label><label>目标 IP<input v-model="ip" placeholder="可留空"></label><label>端口<input v-model="port" type="number" min="1" max="65535"></label><label>协议<select v-model="net"><option>tcp</option><option>udp</option><option>icmp</option></select></label><label>进程完整路径（仅预演）<input v-model="proc"></label><button :disabled="busy" @click="decide">预演当前草稿</button><output>{{preview}}</output></div>
<div v-else>
<p>节点只在内存中使用。每次选一个出口；证书名称与固定 IP 分开，换网后须手动重新启动。确认使用隔离 Windows 测试机，且拥有本机恢复途径。</p>
<label>现有 SGFG 节点模式<select v-model="mode"><option>omhy-direct</option><option>omhy-turtleor</option></select></label>
<label>TLS 证书主机名<input v-model.trim="tlsHost" autocomplete="off" spellcheck="false"></label><label>固定 IP:端口<input v-model.trim="endpoint" placeholder="例如 192.0.2.1:10520" autocomplete="off"></label><label>节点认证<input v-model="auth" type="password" autocomplete="off"></label><label>传输凭据<input v-model="tp" type="password" autocomplete="off"></label>
<details><summary>仅 TUN 会话的证书与密钥交换要求（并非已协商状态）</summary><label><input v-model="pqc" type="checkbox">要求 PQC 密钥交换</label><label>指定密钥交换组（可空）<input v-model.trim="group"></label><label><input v-model="mldsa" type="checkbox">要求 ML-DSA 证书</label><label><input v-model="unlock" type="checkbox">明确同意更改已有本地安全锁</label><button :disabled="busy||state.active" @click="floor">保存本地安全锁</button></details>
<p>内核：{{state.active?'已启动':'未启动'}} · 上游：{{state.upstream}} · TCP：{{state.tcp}} · UDP：{{state.udp}}</p>
<label><input v-model="consent" type="checkbox" :disabled="!state.lab">我在隔离验收机；关闭窗口或异常退出可保持整机断网；请先点正常停止或显式恢复</label>
<div class="actions"><button :disabled="!state.lab||busy||state.active||!consent||dirty" @click="start">启动 TUN 验收</button><button :disabled="!state.active||busy" @click="stop">正常停止并恢复</button></div>
<details><summary>异常退出后恢复</summary><label><input v-model="confirmRecovery" type="checkbox">允许解除 SGFG 自己的隔离，之后不再保护直连</label><button :disabled="!confirmRecovery||busy||state.active" @click="recover">仅恢复 SGFG 自有状态</button></details></div>
<p v-if="message" :role="warning?'alert':'status'" :class="{warning}">{{message}}</p></section></template>
<style scoped>.tun-pane{padding:10px 12px;overflow:auto;font-size:13px;color:#243a34}.tun-pane p{margin:.5rem 0;line-height:1.45}.tun-pane nav,.actions{display:flex;gap:5px;flex-wrap:wrap;margin:6px 0}.tun-pane input:not([type=checkbox]),.tun-pane select,.tun-pane textarea{display:block;width:100%;min-height:27px;padding:4px 6px;color:#203830;background:white;border:1px solid #a6beb0;border-radius:5px;box-sizing:border-box}.tun-pane label{display:block;margin:5px 0}.tun-pane button,.file{font:inherit;border:1px solid #a6beb0;padding:3px 7px;border-radius:6px;background:#fafdfb;cursor:pointer}.tun-pane button:disabled{opacity:.55;cursor:default}.tun-pane nav button[aria-pressed=true],.badge{font-weight:700;color:#205d4a}.tun-pane output{display:block;margin:6px 0;font-weight:600}.warning{color:#8e321b}.file input{max-width:150px}.tun-pane textarea{font-family:monospace}.tun-pane ol{padding-left:22px}</style>
