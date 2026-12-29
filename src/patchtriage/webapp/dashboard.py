"""Local monitor views share the original workspace, brand and design tokens."""
from .page import INDEX_HTML

ROUTES = ("/", "/monitor", "/intelligence", "/assets", "/triage", "/activity", "/settings")

from importlib.metadata import PackageNotFoundError, version
from importlib.resources import files

try:
    _VERSION = version("patchtriage")
except PackageNotFoundError:
    _VERSION = "development"

_PACKAGE = files(__package__)
_STYLE = "<style>" + (_PACKAGE / "dashboard.css").read_text(encoding="utf-8") + "</style>"
_OVERVIEW = (_PACKAGE / "overview.js").read_text(encoding="utf-8")
_FOOT = f"""<footer>
<div id="health">Checking collectors</div><small id="collectors"></small>
<small>Version {_VERSION}</small><div id="local">Local workspace</div>
</footer>"""

_VIEWS = r"""<section id="monitor" lang="en" hidden>
<div id="monitor-status" role="status"></div><main></main></section>
<script>
(()=>{
const $=s=>document.querySelector(s),root=$('#monitor main'),statusBox=$('#monitor-status')
const routes={'Overview':'/','Intelligence':'/intelligence','Assets':'/assets','Triage':'/triage','Agent Activity':'/activity','Settings':'/settings'}
let current='Overview',page=0,q='',source='',generation=0
function el(parent,tag,text,cls){
 const n=document.createElement(tag);if(text!=null)n.textContent=text;if(cls)n.className=cls;parent.append(n);return n
}
function button(parent,title,fn){
 let b=el(parent,'button',title,'btn small');b.type='button';b.onclick=fn;return b
}
function select(parent,values,title){
 let s=el(parent,'select');s.setAttribute('aria-label',title)
 for(let [v,t] of Object.entries(values)){el(s,'option',t).value=v}return s
}
__OVERVIEW__
function navigate(name){
 if(location.pathname!==routes[name]||location.hash)history.pushState(null,'',routes[name])
 showRoute()
}
function openAsset(id){
 navigate('Assets')
 selectTarget(id)
}
for(const name of Object.keys(routes)){
 const b=button($('nav'),name,()=>navigate(name))
 b.dataset.name=name
 icon(b,name)
 if(name==='Triage'){
  const badge=el(b,'div',null,'urgent')
  badge.id='urgent';badge.setAttribute('aria-hidden','true')
 }
}
icon($('#local'),'local')
$('.brand').onclick=e=>{e.preventDefault();navigate('Overview')}
function showRoute(){
 const landing=location.hash==='#home'
 if(location.hash==='#workspace')history.replaceState(null,'','/assets')
 current=Object.keys(routes).find(name=>routes[name]===location.pathname)||'Overview'
 const assets=!landing&&current==='Assets'
 $('#home').hidden=!landing
 $('#workspace').hidden=!assets
 $('#monitor').hidden=assets||landing
 document.title=(landing?'Home':current)+' · PatchTriage'
 for(const b of document.querySelectorAll('nav button')){
  const selected=!landing&&b.dataset.name===current
  b.className=selected?'active':''
  b.setAttribute('aria-current',selected?'page':'false')
 }
 generation++
 statusBox.textContent=''
 if(landing)return
 $('#monitor').scrollTop=0
 root.replaceChildren()
 if(!assets)statusBox.textContent='Loading…'
 refresh()
}
function heading(title,link){
 const row=el(root,'div',null,'heading')
 el(row,link?'h2':'h1',title)
 button(row,link?link+' →':'Refresh',link?()=>navigate(link):refresh)
}
function emptyView(title,description,link){
 const box=el(root,'article',null,'placeholder')
 el(box,'h2',title)
 el(box,'p',description)
 button(box,link+' →',()=>navigate(link)).className='btn primary'
}
function tag(parent,text,color=''){el(parent,'span',text,'pill '+color)}
function agent(parent,payload,title){
 button(parent,title,async e=>{
  let out=el(parent,'article','Researching…');e.target.disabled=true
  try{let r=await send({action:'research',...payload})
  out.textContent=r.notes.length?'AI suggestion · unconfirmed':'No valid suggestions. Check the budget and activity log.'
  for(let n of r.notes)note(out,n)}catch(err){out.textContent=err.message}finally{e.target.disabled=false}
 })
}
function note(box,n){
 el(box,'p',n.field+' · '+n.value+' ('+n.confidence+')')
 el(box,'small','Assumptions: '+n.assumptions+' / Missing: '+n.missing+' / Evidence: '+n.evidence_ids.join(', '))
}
async function send(payload){
 let r=await fetch('/api/monitor',{method:'POST',headers:{'Content-Type':'application/json','X-PatchTriage':'local'},body:JSON.stringify(payload)})
 if(!r.ok)throw Error('Check settings, evidence and the latest decision.')
 return r.json()
}
function records(data){
 for(const item of data.items){
  let f=item.feeds,d=el(root,'details'),s=el(d,'summary',item.cve+' '+(f.kev?.product||f.cve?.product||f.github?.alias||'')+' ')
  if(f.kev)tag(s,'KEV '+f.kev.added,'hot')
  if(f.nvd?.poc?.length||f.exploitdb?.poc?.length)tag(s,'Public PoC','warn')
  if(f.nvd?.cvss!=null)tag(s,'CVSS '+f.nvd.cvss)
  if(f.epss)tag(s,'EPSS '+(100*f.epss.score).toFixed(2)+'%')
  if(f.x)tag(s,'X '+f.x.today+' / change: '+(f.x.today-f.x.previous)+(f.x.partial?' partial':''))
  for(let [name,v] of Object.entries(f)){
   el(d,'h3',name);if(v.names)el(d,'p',v.names.join(' / '));el(d,'p',v.title||v.alias||v.date||'');el(d,'p',v.description)
   for(let url of [v.url,...(v.poc||[])])el(d,'p',url)
   el(d,'small',v.evidence_id)
  }
  for(const prior of item.knowledge||[])el(d,'p','Prior placement hypothesis for this product (version unverified) · '+prior.cve+' / '+prior.placement+' / '+prior.updated+' / '+prior.evidence)
  if(data.settings.agents)agent(d,{cve:item.cve},'Research product')
 }
 if(!data.items.length)el(root,'p','No matching records. Check collector status in Settings.')
}
let decisionFilter='',reviewFilter=''
function triage(data){
 const filters=el(root,'div',null,'row')
 const decisions=select(filters,{'':'All decisions',Immediate:'Immediate','Out-of-Cycle':'Out-of-Cycle',Scheduled:'Scheduled',Defer:'Defer'},'Decision')
 const reviews=select(filters,{'':'All review states',review:'Needs Review',confirmed:'Confirmed'},'Review status')
 decisions.value=decisionFilter
 reviews.value=reviewFilter
 decisions.onchange=reviews.onchange=()=>{
  decisionFilter=decisions.value
  reviewFilter=reviews.value
  render(data)
 }
 const visible=data.decisions.filter(r=>(!reviewFilter||r.latest)&&(!decisionFilter||r.decision===decisionFilter)&&
   (!reviewFilter||r.review===(reviewFilter==='review')))
 if(data.decisions.length&&!visible.length)el(root,'p','No matching decisions.')
 for(let r of visible){
  let d=el(root,'details'),s=el(d,'summary',r.target+' · '+r.package+' '+r.version+' · '+r.cve+' ')
  if(selectedFinding===r.id&&r.latest){
   d.open=true;selectedFinding=null
   requestAnimationFrame(()=>d.scrollIntoView({block:'nearest'}))
  }
  tag(s,r.decision,'level-'+priorities.indexOf(r.decision))
  if(r.review)tag(s,'Needs Review','warn')
  if(!r.latest)tag(s,'Previous')
  el(d,'p',r.at+' Changed: '+r.reason.join(', '))
  if(r.previous)el(d,'p','Previous: '+r.previous)
  el(d,'b',r.path);el(d,'p','Network: '+r.reach+' / Call path: '+r.code_path+' '+r.evidence)
  if(r.withdrawn)el(d,'p','Potential KEV withdrawal. The previous Active assessment is on hold.')
  el(d,'p','Needs confirmation: '+r.missing.join(', '));el(d,'small',JSON.stringify(r.refs))
  button(d,'Intelligence →',()=>{q=r.cve;page=0;source='';navigate('Intelligence')})
  button(d,'Assets →',()=>openAsset(r.target_id))
  if(!r.latest)continue
  if(data.settings.agents)agent(d,{id:r.id,cve:r.cve},'Suggest assessment')
  el(d,'p','Can external input reach the affected function? A WAF alone is insufficient evidence. Edit exposure in Assets.')
  const form=el(d,'form',null,'row')
  const reach=select(form,{unknown:'Unknown',possible:'Potentially reachable',reachable:'Reachable',unreachable:'Confirmed unreachable'},'Reachability')
  reach.value=r.reach
  const calls=select(form,{unknown:'Unknown call path',called:'Function called',not_called:'No call observed'},'Code path')
  calls.value=r.code_path
  const auto=select(form,{'':'Automatable unchanged',yes:'Automatable',no:'Not automatable'},'Automation')
  const ev=el(form,'input');ev.placeholder='Evidence (required)';ev.required=true;ev.maxLength=500
  el(form,'button','Confirm and reassess','btn primary')
  form.onsubmit=async e=>{e.preventDefault()
   try{await send({action:'review',id:r.id,at:r.at,evidence:ev.value,reach:reach.value,code_path:calls.value,auto:auto.value});refresh()}
   catch(err){statusBox.textContent=err.message}
  }
 }
 if(!data.decisions.length){
  emptyView('No monitored decisions','Register an asset and run triage. Offline demo findings stay in Assets.','Assets')
 }
}
function render(data){
 root.replaceChildren()
 const latest=data.decisions.filter(r=>r.latest).sort((a,b)=>priorities.indexOf(a.decision)-priorities.indexOf(b.decision))
 sideState(data,latest)
 if(current==='Assets')return
 if(current==='Overview'){overview(data,latest);return}
 heading(current)
 if(current==='Intelligence'){
  el(root,'p',fmt(data.total)+' collected CVEs · '+(data.runs.kev.success?fmt(data.kev)+' KEV entries · '+fmt(data.detected)+' first seen today (JST)':'KEV not synced')+
   (data.verified?' · Added yesterday: '+data.yesterday+' · Today: '+data.today:' · Morning verification pending'))
  let f=el(root,'form',null,'row'),input=el(f,'input');input.placeholder='Search CVEs, products or aliases';input.value=q
  let pick=select(f,{'':'All sources',kev:'KEV',poc:'Public PoC',nvd:'NVD',cve:'CVE.org',exploitdb:'Exploit-DB',github:'GitHub',epss:'EPSS',x:'X'},'Source')
  pick.value=source;el(f,'button','Search','btn primary')
  f.onsubmit=e=>{e.preventDefault();q=input.value;source=pick.value;page=0;refresh()}
  el(root,'p',data.total+' records · Page '+(page+1))
  records(data)
  if(page)button(root,'Previous',()=>{page--;refresh()})
  if((page+1)*50<data.total)button(root,'Next',()=>{page++;refresh()})
 }else if(current==='Triage')triage(data)
 else if(current==='Agent Activity'){
  el(root,'p','Last 100 requests. AI suggestions require confirmation.')
  if(!data.activity.length)emptyView('No agent activity yet',data.settings.agents?'Open a vulnerability in Intelligence to research the product.':'AI is disabled. Review data sharing and limits in Settings.',data.settings.agents?'Intelligence':'Settings')
  for(let r of data.activity){
   let d=el(root,'details');el(d,'summary',r.cve+' · '+r.role+' · '+r.status+' · '+r.at)
   el(d,'small',r.provider+' / '+r.model+' / prompt '+r.version+' / Estimated cost: '+(r.cost_usd==null?'Unknown':'USD '+r.cost_usd))
   for(let n of JSON.parse(r.answer))note(d,n)
  }
 }else{
  el(root,'p','Local workspace · No sign-in required · Browser data expires after 30 days of inactivity.')
  el(root,'h2','Collectors')
  const sources=el(root,'div',null,'sources')
  for(const r of Object.values(data.runs)){
   const box=el(sources,'article')
   tag(box,r.state+(r.stale?' / Stale or pending':''),r.stale||r.state!=='ok'?'warn':'good')
   el(box,'b',r.source.toUpperCase())
   el(box,'small',(r.interval_minutes?r.interval_minutes+' min interval':'Disabled')+' · Previous: '+(r.count??'—')+' records')
   el(box,'small','Last success: '+(r.success?new Date(r.success).toLocaleString('en-US',{timeZone:'Asia/Tokyo'})+' JST':'Never'))
  }
  for(const source of ['kev','nvd'])button(root,source.toUpperCase()+' connection test',async e=>{
    const b=e.target;b.disabled=true
    try{const r=await send({action:'check',source});b.textContent=source+' · '+(r.ok?'Connected':'Invalid response')}
    catch{b.textContent=source+' · Connection failed'}finally{b.disabled=false}
  })
  el(root,'h2','AI and external services')
  el(root,'p','Agents receive public records and the exposure category only. X reserves the maximum query cost before sending.')
  const s=data.settings
  el(root,'p','Configure environment variables and restart the GUI. Secret values are never displayed.')
  el(root,'article','NVD_API_KEY '+(s.nvd?'Configured':'Not set')+' / X '+(s.x?'ON':'OFF')+' / AI '+(s.agents?'ON':'OFF')+' '+s.provider+(s.agents&&s.automatic?' Automatic':' Manual')+' / Limit: '+s.daily+' requests per UTC day per browser')
 }

}
async function refresh(){
 const id=++generation

 const search=current==='Intelligence'?new URLSearchParams({q,source,page}):current==='Overview'?'series=1':''
 try{const r=await fetch('/api/monitor?'+search);if(!r.ok)throw Error()
 const data=await r.json();if(generation!==id)return;statusBox.textContent='';render(data)}
 catch{
  if(generation!==id)return
  statusBox.textContent='Unable to load workspace data. '
  button(statusBox,'Retry',refresh)
 }
}
window.monitorRoute=showRoute
window.addEventListener('popstate',showRoute)
showRoute()
setInterval(()=>{if(!$('#monitor').hidden&&current==='Overview'&&!document.hidden&&!$('#monitor details[open]'))refresh()},60000)
})()
</script>"""

# Keep the original landing page and workspace mounted so navigation preserves
# selection, in-flight jobs and form state. Public deployments use INDEX_HTML.
PAGE = (INDEX_HTML
        .replace("</head>", _STYLE + "</head>", 1)
        .replace('<div class="topactions">', '<nav aria-label="Main"></nav><div class="topactions">', 1)
        .replace("</header>", _FOOT + "</header>", 1)
        .replace("</body>", _VIEWS.replace("__OVERVIEW__", _OVERVIEW) + "</body>", 1))
