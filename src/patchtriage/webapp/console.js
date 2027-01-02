// Shell: navigation, routing and data loading.
const root=$('#monitor main'),statusBox=$('#monitor-status')
const routes={'Overview':'/','Intelligence':'/intelligence','Assets':'/assets','Triage':'/triage','Agent Activity':'/activity','Settings':'/settings'}
let current='Overview',generation=0,rendered=''

async function send(payload){
 const r=await fetch('/api/monitor',{method:'POST',headers:{'Content-Type':'application/json','X-PatchTriage':'local'},body:JSON.stringify(payload)})
 if(!r.ok)throw Error('Not saved. Check the evidence and settings, and reload if the finding has changed.')
 return r.json()
}
function visit(path){
 historySize=0
 if(location.pathname+(location.search||'')!==path||location.hash)window.history.pushState(null,'',path)
 showRoute()
}
const navigate=name=>visit(routes[name])
function openAsset(id){navigate('Assets');selectTarget(id)}

const reachOrder=['reachable','possible','unknown','unreachable']
// The server sends the order. The rules below match it for a single asset or CVE.
const byPriority=(a,b)=>a.rank!=null&&b.rank!=null?a.rank-b.rank:priorities.indexOf(a.decision)-priorities.indexOf(b.decision)||
 focusOrder.indexOf(a.policy?.focus)-focusOrder.indexOf(b.policy?.focus)||b.kev-a.kev||b.poc-a.poc||
 reachOrder.indexOf(a.reach)-reachOrder.indexOf(b.reach)||(a.cve<b.cve?1:a.cve>b.cve?-1:0)
const findings=data=>data.decisions.filter(r=>r.latest&&!r.excluded).sort(byPriority)
// Excluded, but something happened that a person should look at.
const rechecks=data=>data.decisions.filter(r=>r.latest&&r.excluded&&r.review).sort(byPriority)

for(const name of Object.keys(routes)){
 const b=el($('nav'),'button');b.type='button';b.dataset.name=name
 b.onclick=()=>navigate(name)
 icon(b,name.split(' ')[0]==='Agent'?'Activity':name,24)
 el(b,'span',name)
 if(name==='Agent Activity'){const n=el(b,'span',null,'live');n.id='agents-live';n.hidden=true;n.setAttribute('role','img')}
 if(name==='Triage'){const n=el(b,'span',null,'urgent num');n.id='urgent';n.hidden=true}
}
$('.brand').onclick=e=>{e.preventDefault();navigate('Overview')}

// The asset workspace is shared with the public page. Move its existing
// controls into the common page header instead of duplicating their logic.
function assetHeader(){
 const head=el($('#assets-header'),'div',null,'page-header')
 el(head,'h1','Assets')
 const tools=el(head,'div',null,'tools')
 button(tools,'Evidence and VEX',()=>openEvidence()).id='evidence-open'
 for(const id of ['demo','fleet-open','new-target','runall'])tools.append($('#'+id))
 $('#demo').textContent='Run the offline demo';$('#fleet-open').textContent='Import organization'
 $('#new-target').textContent='Add target';$('#runall').textContent='Run triage'
 $('#new-target').className='btn';$('#runall').className='btn primary'
 $('#assets-header').append($('.kpis'))
}
const header=document.createElement('div');header.id='assets-header'
$('#workspace').prepend(header)
assetHeader()

// The agents run in the background, so every page shows whether one is working.
let agentState=null,asking=false
function agentIndicator(a){
 agentState=a
 const n=$('#agents-live'),text=a?.running.length?agentLine(a):''
 n.hidden=!text;n.title=text;n.setAttribute('aria-label',text)
}
async function watchAgents(){
 if(!agentState||asking||document.hidden)return
 asking=true
 try{
  const before=agentState,a=(await load('/api/monitor?agents=1')).agents
  if(!a){agentIndicator(null);return}
  agentIndicator({...before,...a})
  const step=$('#agent-step'),open=new URLSearchParams(location.search).get('cve')
  if(step&&current==='Vulnerability'){const r=a.running.find(r=>r.cve===open);if(r)step.textContent=stepNames[r.step]+' '+r.cve+'… '+elapsed(r.at)}
  if(current!=='Agent Activity'||rendered!==current)return
  if(a.version!==before.version||a.automatic!==before.automatic||a.paused!==before.paused)refresh()
  else agentLive(agentState)
 }catch{agentIndicator({...agentState,running:[]})}finally{asking=false}
}
function sidebar(data){
 agentIndicator(data.agents||null)
 const active=Object.values(data.runs).filter(r=>r.interval_minutes),good=active.filter(r=>r.state==='ok'&&!r.stale).length
 const health=$('#health')
 health.className=!good?'offline':good===active.length?'online':'partial'
 health.textContent=good?'Collectors online':'Collectors offline'
 health.title=good+' of '+active.length+' collectors up to date'
 const urgent=data.decisions.filter(r=>r.latest&&!r.excluded&&r.decision==='Immediate').length,badge=$('#urgent')
 badge.hidden=!urgent;badge.textContent=fmt(urgent);badge.title=plural(urgent,'Immediate decision')
}
function showRoute(){
 if(location.hash==='#workspace')window.history.replaceState(null,'','/assets')
 else if(location.hash==='#home')window.history.replaceState(null,'','/')
 const detail=location.pathname==='/vulnerability'
 current=detail?'Vulnerability':location.pathname==='/evidence'?'Evidence':Object.keys(routes).find(name=>routes[name]===location.pathname)||'Overview'
 const assets=current==='Assets',section=current==='Evidence'?'Assets':!detail?current:/finding=/.test(location.search)?'Triage':'Intelligence'
 $('#home').hidden=true
 $('#workspace').hidden=!assets
 $('#monitor').hidden=assets
 document.title=(detail?new URLSearchParams(location.search).get('cve')||current:current)+' · PatchTriage'
 for(const b of document.querySelectorAll('nav button[data-name]')){
  const selected=b.dataset.name===section
  b.className=selected?'active':''
  b.setAttribute('aria-current',selected?'page':'false')
 }
 statusBox.replaceChildren()
 $('#monitor').scrollTop=0
 root.replaceChildren();rendered=''
 if(!assets)skeleton(root)
 refresh()
}
function render(data){
 syncing=Object.values(data.runs).some(r=>r.progress)
 sidebar(data)
 if(current==='Assets')return
 root.replaceChildren();rendered=current
 root.className='view-'+current.toLowerCase().replace(' ','-')
 if(current==='Overview')overview(data,findings(data))
 else if(current==='Intelligence')intelligence(data)
 else if(current==='Triage')triage(data,findings(data))
 else if(current==='Agent Activity')agentActivity(data)
 else settings(data)
}
function failed(message){
 // Keep the last successful view on screen; replace only an empty one.
 statusBox.replaceChildren()
 if(rendered===current){
  const bar=el(statusBox,'div',null,'offline-bar');icon(bar,'offline',18)
  el(bar,'span',message+' Showing the last loaded data.');button(bar,'Retry',refresh,{kind:'small'})
  return
 }
 root.replaceChildren()
 el(el(root,'div',null,'page-header'),'h1',current)
 const box=emptyState(panel(root),'offline','Unable to load this page',message,[['Retry',refresh]])
 box.setAttribute('role','alert')
}
async function load(url){
 let r
 try{r=await fetch(url)}catch{throw Error('The PatchTriage server did not respond.')}
 if(!r.ok)throw Error(r.status===400?'The address is not valid.':'The server could not read the workspace.')
 return r.json()
}
async function refresh(){
 const id=++generation,view=current
 try{
  if(view==='Vulnerability'){
   const cve=new URLSearchParams(location.search).get('cve')||''
   const [detail,state]=await Promise.all([load('/api/vulnerability?cve='+encodeURIComponent(cve)+(historySize?'&history='+historySize:'')),load('/api/monitor?')])
   if(generation!==id)return
   statusBox.replaceChildren();sidebar(state);root.replaceChildren();rendered=view;root.className='view-vulnerability';vulnerability(detail)
   return
  }
  if(view==='Evidence'){
   const asset=new URLSearchParams(location.search).get('asset')
   const [state,detail]=await Promise.all([load('/api/monitor?'),asset?load('/api/monitor?asset='+encodeURIComponent(asset)):null])
   if(generation!==id)return
   statusBox.replaceChildren();sidebar(state);root.replaceChildren();rendered=view;root.className='view-evidence';evidencePage(state,detail)
   return
  }
  const query=view==='Intelligence'?new URLSearchParams(filters):view==='Overview'?'series=1':''
  const data=await load('/api/monitor?'+query)
  if(generation!==id)return
  const focus=view==='Agent Activity'&&document.activeElement?.id
  statusBox.replaceChildren();render(data)
  if(focus&&rendered===view)document.getElementById(focus)?.focus()
 }catch(error){
  if(generation===id&&view!=='Assets')failed(error.message)
 }
}
window.monitorRoute=showRoute
window.addEventListener('popstate',showRoute)
showRoute()
// Every minute, and every ten seconds while a synchronization fills the page.
let ticks=0,syncing=false
setInterval(()=>{
 if((++ticks%6&&!syncing)||!['Overview','Settings'].includes(current)||document.hidden||root.matches(':focus-within'))return
 refresh()
},10000)
setInterval(watchAgents,3000)
