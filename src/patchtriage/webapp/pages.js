// Intelligence, Triage, vulnerability detail, Agent Activity and Settings.
const filters={q:'',source:'',page:0}
const triageFilter={decision:'',review:'',focus:'',q:'',page:0}
const PAGE_SIZE=25
const sourceNames={kev:'CISA KEV',nvd:'NVD',cve:'CVE.org',exploitdb:'Exploit-DB',github:'GitHub Advisory',epss:'FIRST EPSS',x:'X'}
const title=s=>s.charAt(0).toUpperCase()+s.slice(1)

function openTriage(next){
 Object.assign(triageFilter,{decision:'',review:'',focus:'',q:'',page:0},next)
 navigate('Triage')
}
const openFinding=row=>visit('/vulnerability?cve='+encodeURIComponent(row.cve)+'&finding='+encodeURIComponent(row.id))
const openCve=cve=>visit('/vulnerability?cve='+encodeURIComponent(cve))
function runTriage(){
 navigate('Assets')
 const ready=TARGETS.filter(t=>t.source_file)
 if(ready.length){if(!$('#runall').disabled)$('#runall').click()}
 else if(!TARGETS.length)$('#new-target').click()
 else notify('Attach an SBOM or scan to run triage.')
}

/* Intelligence ------------------------------------------------------------ */
function intelligence(data){
 pageHeader('Intelligence',data)
 firstSync(data)
 const kev=data.runs.kev,strip=el(root,'div',null,'stats')
 const stat=(label,value,note)=>{const s=el(strip,'div',null,'stat');el(s,'span',label);el(s,'strong',fmt(value),'num');if(note)el(s,'small',note)}
 stat('Collected CVEs',data.collected)
 stat('KEV catalog',kev.success?data.kev:null,kev.success?'':feedState(kev).text)
 stat('Added to KEV today',kev.success?data.today:null,data.verified?'Verified after 08:00 JST':'08:00 JST check pending')
 stat('Added to KEV yesterday',kev.success?data.yesterday:null)
 const box=panel(root,null,{cls:'list'}),form=el(box,'form',null,'toolbar')
 const search=el(form,'label',null,'search');icon(search,'search',18)
 const input=el(search,'input');input.type='search';input.placeholder='Search CVEs, products or aliases';input.value=filters.q
 input.setAttribute('aria-label','Search')
 const apply=()=>{filters.q=input.value.trim();filters.page=0;refresh()}
 select(form,[['','All sources'],['poc','Public PoC'],...Object.entries(sourceNames)],'Source',filters.source,v=>{filters.source=v;apply()})
 const go=button(form,'Search',null);go.type='submit';go.onclick=null
 form.onsubmit=e=>{e.preventDefault();apply()}
 el(form,'span',plural(data.total,'record'),'count num')
 if(!data.items.length){
  const collected=Object.values(data.runs).some(r=>r.success)
  emptyState(box,'inbox',collected?'No matching records':'Nothing collected yet',
   collected?'Try another CVE, product or source.':'Collectors run in the background. Check their status in Settings.',
   collected?[['Clear filters',()=>{Object.assign(filters,{q:'',source:'',page:0});refresh()}]]:[['Open Settings',()=>navigate('Settings')]])
  return
 }
 table(box,['Vulnerability','Description','Signals','CVSS','EPSS','Published'],data.items,(item,[id,text,signals,cvss,epss,published])=>{
  const f=item.feeds
  idButton(id,item.cve,()=>openCve(item.cve))
  const product=[f.kev?.vendor,f.kev?.product||f.cve?.product].filter(Boolean).join(' ')
  if(product)el(text,'strong',product)
  el(text,'span',f.kev?.title||f.cve?.title||f.github?.title||f.nvd?.description||'No description collected','clip')
  if(f.kev)badge(signals,'KEV','red')
  if(f.nvd?.poc?.length||f.exploitdb?.poc?.length)badge(signals,'PoC','blue')
  if(f.x&&f.x.today>f.x.previous)badge(signals,'Trending','purple')
  if(!signals.children.length)el(signals,'span','—','quiet')
  el(cvss,'span',f.nvd?.cvss==null?'—':f.nvd.cvss.toFixed(1),'num')
  el(epss,'span',f.epss?(100*f.epss.score).toFixed(1)+'%':'—','num')
  el(published,'span',f.nvd?.published?fullDate(f.nvd.published.slice(0,10)):f.kev?'KEV '+fullDate(f.kev.added):'—','num')
 },item=>openCve(item.cve)).className='intel'
 pager(box,filters.page,50,data.total,p=>{filters.page=p;refresh()})
}

/* Triage ------------------------------------------------------------------ */
function triage(data,latest){
 const tools=pageHeader('Triage',data)
 if(data.decisions.length)reportButtons(tools)
 button(tools,'Run triage',runTriage,{symbol:'play',kind:'primary run'})
 const again=rechecks(data),chips=el(root,'div',null,'outcomes')
 const chip=(label,count,color,on,pick)=>{
  const b=el(chips,'button',null,'outcome-chip');b.type='button';b.onclick=pick
  b.setAttribute('aria-pressed',on)
  dotLabel(b,label,color);el(b,'strong',fmt(count),'num')
 }
 const update=change=>{Object.assign(triageFilter,{page:0},change);render(data)}
 priorities.forEach((label,i)=>{const on=triageFilter.decision===label
  chip(label,latest.filter(r=>r.decision===label).length,palette[i],on,()=>update({decision:on?'':label}))})
 const reviewing=triageFilter.review==='review'
 chip('Needs review',latest.filter(r=>r.review).length+again.length,'var(--orange)',reviewing,()=>update({review:reviewing?'':'review'}))
 const out=(data.excluded||[]).filter(x=>x.state==='active').length
 if(data.excluded?.length)chip('Excluded',out,'var(--purple)',false,()=>$('#exclusions').scrollIntoView({block:'start'}))
 const box=panel(root,null,{cls:'list'})
 if(data.excluded?.length)exclusionHistory(root,data)
 if(!latest.length&&!again.length){
  emptyState(box,'inbox','No monitored findings yet','Register an asset, attach its SBOM and run triage. Offline demo results stay in Assets.',[['Open Assets',()=>navigate('Assets')]])
  return
 }
 const form=el(box,'form',null,'toolbar'),search=el(form,'label',null,'search');icon(search,'search',18)
 const input=el(search,'input');input.type='search';input.placeholder='Filter by CVE, product or asset';input.value=triageFilter.q
 input.setAttribute('aria-label','Filter findings')
 form.onsubmit=e=>{e.preventDefault();update({q:input.value.trim()})}
 input.onchange=()=>update({q:input.value.trim()})
 select(form,[['','All decisions'],...priorities.map(p=>[p,p])],'Decision',triageFilter.decision,v=>update({decision:v}))
 select(form,[['','All review states'],['review','Needs review'],['confirmed','Confirmed']],'Review status',triageFilter.review,v=>update({review:v}))
 select(form,[['','All focus levels'],['first','Act first'],['normal','Standard'],['watch','Watch']],'Focus',triageFilter.focus,v=>update({focus:v}))
 const q=triageFilter.q.toLowerCase()
 const rows=(reviewing?[...latest,...again]:latest).filter(r=>(!triageFilter.decision||r.decision===triageFilter.decision)&&
  (!triageFilter.review||r.review===(triageFilter.review==='review'))&&
  (!triageFilter.focus||r.policy?.focus===triageFilter.focus)&&
  (!q||[r.cve,r.package,r.target].some(v=>v.toLowerCase().includes(q))))
 el(form,'span',plural(rows.length,'finding'),'count num')
 if(!rows.length){
  emptyState(box,'inbox','No matching findings','Change or clear the filters.',[['Clear filters',()=>update({decision:'',review:'',focus:'',q:''})]])
  return
 }
 findingTable(box,rows.slice(triageFilter.page*PAGE_SIZE,(triageFilter.page+1)*PAGE_SIZE),true)
 pager(box,triageFilter.page,PAGE_SIZE,rows.length,p=>{triageFilter.page=p;render(data);$('#monitor').scrollTop=0})
}

/* Vulnerability detail ------------------------------------------------------ */
const pointNames={exploitation:'Exploitation',system_exposure:'System exposure',automatable:'Automatable',human_impact:'Human impact',mission_impact:'Mission impact',safety_impact:'Safety impact'}
function vulnerability(data){
 const f=data.feeds,known=Object.keys(f).length>0
 const latest=data.decisions.filter(r=>r.latest).sort(byPriority)
 const chosen=latest.find(r=>r.id===new URLSearchParams(location.search).get('finding'))||(latest.length===1?latest[0]:null)
 const row=chosen||latest[0]
 const crumbs=el(root,'nav',null,'crumbs');crumbs.setAttribute('aria-label','Breadcrumb')
 const origin=/finding=/.test(location.search)?'Triage':'Intelligence'
 button(crumbs,origin,()=>navigate(origin),{symbol:'left',kind:'link'})
 const head=el(root,'div',null,'page-header')
 const heading=el(head,'div',null,'detail-title');el(heading,'h1',data.cve)
 const signals=el(heading,'div',null,'row')
 if(f.kev)badge(signals,'KEV','red')
 if(f.nvd?.poc?.length||f.exploitdb?.poc?.length||row?.poc)badge(signals,'PoC','blue')
 if(f.nvd?.cvss!=null)badge(signals,'CVSS '+f.nvd.cvss.toFixed(1))
 if(f.epss)badge(signals,'EPSS '+(100*f.epss.score).toFixed(1)+'%')
 if(row){decisionBadge(signals,row.decision);if(row.excluded)badge(signals,'Excluded','purple');focusBadge(signals,row.policy);discovery(signals,row)}
 const tools=el(head,'div',null,'tools');button(tools,'Refresh',refresh,{symbol:'refresh'})
 if(!known&&!row){
  emptyState(panel(root),'search','No record of '+data.cve,'It is not in the collected intelligence or in any monitored asset.',[['Back to Intelligence',()=>navigate('Intelligence')]])
  return
 }
 const summary=f.kev?.description||f.nvd?.description||f.cve?.title||f.github?.title
 if(summary)el(root,'p',summary,'lead')
 const grid=el(root,'div',null,'detail'+(row?'':' single')),main=el(grid,'div'),side=row?el(grid,'div'):null
 if(row){applicabilityCard(main,data,row);routesCard(main,row);why(main,row);affected(side,latest,row);decideCard(side,row);review(side,row,chosen);changesCard(side,row);history(side,data.decisions.filter(r=>r.id===row.id),data.versions?.[row.id])}
 intelligenceCard(main,data)
 if(data.settings.agents)agentCard(main,data,chosen,latest.length)
}
let historySize=0
const heldNames={vector:'CVSS vector',cwe:'CWE',exploit_references:'public exploit references',ssvc_exploitation:'CISA exploitation status',ssvc_automatable:'CISA automatable status',ssvc_technical_impact:'CISA technical impact'}
function why(parent,row){
 const box=panel(parent,'Why '+row.decision+'?',{scope:row.package+' '+row.version+' on '+row.target})
 const flow=el(box,'ol',null,'points')
 for(const p of row.points.slice(0,4)){
  const item=el(flow,'li',null,'point'+(p.confirm?' assumed':''))
  el(item,'span',pointNames[p.key]);el(item,'strong',p.label)
  el(item,'small',p.confirm?'Needs confirmation':title(p.confidence)+' confidence')
 }
 const result=el(flow,'li',null,'point result');el(result,'span','SSVC decision');decisionBadge(result,row.decision)
 el(box,'code',row.path,'route')
 el(box,'p','Decided by the SSVC Deployer table ('+row.tree+'). AI suggestions never change it.','quiet')
 const list=el(box,'dl',null,'facts')
 for(const p of row.points){
  el(list,'dt',pointNames[p.key])
  const dd=el(list,'dd');el(dd,'strong',p.label);el(dd,'span',p.source)
  for(const note of p.evidence)el(dd,'small',note)
 }
 if(row.policy){
  el(list,'dt','Focus');const dd=el(list,'dd');el(dd,'strong',row.policy.focus_label);el(dd,'span',row.policy.reason)
  el(dd,'small','Vulnerability class: '+row.policy.class_label+'. '+row.policy.evidence.join('. ')+'.')
  el(dd,'small','Orders findings with the same decision (criteria version '+row.policy.version+(row.policy.profile?', organization settings '+row.policy.profile:'')+').'+(row.decision==='Scheduled'&&row.policy.focus==='first'?' Check it first within Scheduled.':''))
  if(row.due)el(dd,'small','Review due '+day(row.due)+(row.overdue?', overdue':'')+'.')
 }
 for(const m of row.metrics||[]){
  el(list,'dt',m.key==='cwe'?'CWE used':'CVSS used');const dd=el(list,'dd');el(dd,'strong',m.used||'None',m.used?'identifier':null);el(dd,'span','From '+m.source)
  if(m.differs)el(dd,'small','NVD now publishes: '+(m.published||'nothing'))
 }
 if(row.withdrawn)el(box,'p','CISA removed this CVE from the KEV catalog. The earlier Active assessment and its inputs stay in force, so Automatable cannot be edited. Reachability can still be recorded.','notice')
 if(row.held?.length)el(box,'p','A public source changed or removed: '+row.held.map(k=>heldNames[k]||k).join(', ')+'. That alone would lower the priority, so the earlier values stay in force. Run triage on this asset to use the new ones.','notice')
}
function affected(parent,rows,selected){
 const box=panel(parent,'Affected assets',{scope:fmt(rows.length)})
 for(const r of rows){
  const item=el(box,'button',null,'asset-row');item.type='button'
  item.setAttribute('aria-pressed',r.id===selected.id);item.onclick=()=>openFinding(r)
  const text=el(item,'span');el(text,'strong',r.target);el(text,'small',r.package+' '+r.version+' · exposure '+r.exposure)
  decisionBadge(item,r.decision)
 }
 button(box,'Open in Assets',()=>openAsset(selected.target_id),{trailing:'arrow',kind:'link'})
}
let adopt=null
function suggestion(parent,s,row){
 const box=el(parent,'div',null,'note'),effect=s.field==='automatable'&&row.outcomes?.[s.value]
 el(box,'strong',(pointNames[s.field]||s.field)+': '+title(s.value));badge(box,'Suggestion')
 el(box,'p',s.reason+(effect?' Confirming it '+(effect===row.decision?'keeps '+effect:'changes '+row.decision+' to '+effect)+'.':''))
 button(box,'Use in review',()=>adopt('auto',s.value,{text:s.source+': '+s.reason}),{kind:'small'})
}
function review(parent,row,chosen){
 const box=panel(parent,'Review',{scope:row.review?'Needs review':'Confirmed'})
 if(row.missing.length)el(box,'p','Unconfirmed inputs: '+row.missing.map(k=>(pointNames[k]||k).toLowerCase()).join(', ')+'. Conservative defaults apply until then.','notice')
 if(row.evidence)el(box,'p','Recorded '+stamp(row.reviewed_at)+': '+row.evidence)
 const offers=el(box,'div'),form=el(box,'form',null,'fields'),values={reach:row.reach,code:row.code_path,auto:''},controls={},basis={}
 const field=(label,key,options)=>{
  const wrap=el(form,'div',null,'field');el(wrap,'span',label)
  controls[key]=select(wrap,options,label,values[key],v=>{values[key]=v;if(basis[key]&&basis[key].value!==v){delete basis[key];showBasis()}})
 }
 field('Reachability','reach',Object.entries(reaches).map(([k,[label]])=>[k,label]))
 field('Code path','code',[['unknown','Unknown'],['called','Function called'],['not_called','No call observed']])
 if(row.editable!==false)field('Automatable','auto',[['','Keep current value'],...['yes','no'].map(v=>[v,title(v)+(row.outcomes?' (decision: '+row.outcomes[v]+')':'')])])
 const from=el(form,'div')
 const wrap=el(form,'label',null,'field');el(wrap,'span','Your evidence')
 const input=el(wrap,'input');input.placeholder='Trace, configuration or ticket (required)';input.required=true;input.maxLength=500
 // A suggestion sets a value and is recorded as its origin. It never writes
 // the evidence, which has to be what the analyst found out.
 function showBasis(){
  from.replaceChildren()
  for(const [key,b] of Object.entries(basis)){
   const line=el(from,'div',null,'note');el(line,'strong','Started from a suggestion');el(line,'p',b.text)
   button(line,'Remove',()=>{delete basis[key];values[key]=controls[key].value=key==='auto'?'':row.reach;showBasis();input.focus()},{kind:'small'})
  }
 }
 adopt=(key,value,origin)=>{
  values[key]=controls[key].value=value;basis[key]={...origin,value};showBasis();input.focus()
  notify('Value selected below. Write down what you checked, then confirm.')
 }
 if(chosen&&row.editable!==false)for(const s of row.policy?.suggestions||[])suggestion(offers,{...s,source:'Published CVSS metrics'},row)
 const save=button(form,'Confirm and reassess',null,{kind:'primary'});save.type='submit';save.onclick=null
 const problem=el(form,'p',null,'form-error');problem.setAttribute('role','alert')
 const clash=el(form,'div');clash.setAttribute('role','alert')
 el(box,'p','Can external input reach the affected function? A WAF alone is not sufficient evidence. System exposure is edited in Assets.','quiet')
 form.onsubmit=async e=>{
  e.preventDefault();save.disabled=true;problem.textContent='';clash.replaceChildren()
  try{
   const r=await send({action:'review',id:row.id,at:row.at,seen:row.review_seq,evidence:input.value,reach:values.reach,code_path:values.code,auto:values.auto,
    adopted:Object.values(basis).filter(b=>b.run).map(b=>({run:b.run,index:b.index}))})
   if(r.conflict){
    const note=el(clash,'div',null,'note');el(note,'strong','Another review was saved first. Yours is not saved.')
    reviewRecord(note,{...r.conflict,at:r.conflict.saved,disposition:r.conflict.reach,value:r.conflict.auto})
    el(note,'p','The decision is now '+r.conflict.decision+'. Your text is kept. Confirm again to replace that review.')
    row.review_seq=r.conflict.seq;row.at=r.conflict.at;save.disabled=false;return
   }
   notify('Review saved. The decision was recalculated.');refresh()
  }catch(err){problem.textContent=err.message;save.disabled=false}
 }
 if(row.reviews?.length){
  const past=el(box,'details',null,'log');el(past,'summary','All reviews ('+row.reviews.length+')')
  for(const r of row.reviews)reviewRecord(el(past,'div',null,'note'),r)
 }
}
function reviewRecord(parent,r){
 const codes={called:'Function called',not_called:'No call observed'}
 el(parent,'small',stamp(r.at)+' · '+[(reaches[r.disposition]||[r.disposition])[0],codes[r.code_path],r.value&&'Automatable: '+title(r.value)].filter(Boolean).join(' · '))
 el(parent,'p',r.evidence)
 for(const a of r.adopted||[])el(parent,'small','Started from an AI suggestion ('+a.model+'): "'+a.quote+'"')
}
function history(parent,rows,total=rows.length){
 const box=panel(parent,'Decision history',{scope:fmt(total)}),list=el(box,'ol',null,'history')
 const reasons={kev:'KEV',nvd:'NVD',cve:'CVE.org',exploitdb:'Exploit-DB','asset / analyst':'asset context or analyst input'}
 for(const r of rows){
  const item=el(list,'li',null,r.latest?'':'previous');decisionBadge(item,r.decision)
  el(item,'span',stamp(r.at));el(item,'small','Changed by '+r.reason.map(k=>reasons[k]||k).join(', '))
  el(item,'code',r.path)
 }
 if(total>rows.length)button(box,'Show older ('+fmt(total-rows.length)+')',()=>{historySize=rows.length+200;refresh()},{kind:'small'})
}
function intelligenceCard(parent,data){
 const box=panel(parent,'Public intelligence',{scope:'Global'}),entries=Object.entries(data.feeds)
 if(!entries.length){el(box,'p','No public record has been collected for this CVE yet.','quiet');return}
 const facts={kev:v=>[v.vendor+' '+v.product,'Added '+v.added],nvd:v=>[v.status,v.published&&'Published '+fullDate(v.published.slice(0,10))],
  epss:v=>[(100*v.score).toFixed(2)+'% exploitation probability','As of '+v.date],
  x:v=>[fmt(v.today)+' posts in 24 hours',fmt(v.previous)+' in the preceding 24 hours',v.partial&&'partial sample'],
  github:v=>[v.alias,v.title],cve:v=>[v.product,v.title],exploitdb:v=>[v.poc.length?plural(v.poc.length,'public exploit'):'No public exploit listed']}
 for(const [name,v] of entries){
  const item=el(box,'section',null,'record');el(item,'h3',sourceNames[name]||name);item.id='record-'+name;item.tabIndex=-1
  const body=el(item,'div')
  el(body,'p',(facts[name]?.(v)||[]).filter(Boolean).join(' · '))
  if(v.names?.length)el(body,'p','Also known as '+v.names.join(', '))
  if(v.description)el(body,'p',v.description)
  if(v.seen)el(body,'small',(v.expired?'Looked up earlier, now out of date: ':'Collected ')+stamp(v.seen),'quiet')
  for(const url of new Set([name==='x'||name==='epss'||name==='exploitdb'?'':v.url,...(v.poc||[])].filter(Boolean)))link(body,url)
  el(body,'small','Evidence '+String(v.evidence_id).slice(0,12)).title=v.evidence_id
 }
}
// Why a request gave no suggestion, in words the user can act on.
const agentReasons={off:'AI agents are off',changed:'The asset or its evidence has changed. Reload the page',no_records:'NVD has no record of this CVE yet. It is asked again after a day',scores_only:'Only scores or links are published, with no text to research. NVD is asked again after a day',lookup_failed:'The NVD record could not be read. Try again in a minute',
 not_configured:'The AI provider is not configured completely. See Settings',budget:'The daily request limit is reached',
 running:'A request for this finding is already running',repeated:'Two answers were rejected today. It is tried again tomorrow',
 done:'No finding is waiting for research',ValueError:'Rejected: the answer did not quote its evidence',
 RuntimeError:'The model gave no usable answer',Interrupted:'Interrupted by a restart',
 'HTTP 400':'The provider refused the request. Check that the model supports tool calls',
 'HTTP 401':'API key rejected','HTTP 402':'The provider account has no credit','HTTP 403':'API key rejected','HTTP 404':'Model or address not found','HTTP 429':'Provider rate limit reached'}
const agentReason=s=>agentReasons[s]||(/Timeout/.test(s)?'The provider did not answer in time':/^HTTP 5/.test(s)?'The provider is unavailable':/Connect|Connection/.test(s)?'No connection to the provider':'Failed ('+s+')')
function agentCard(parent,data,row,assets){
 const box=panel(parent,'AI research',{scope:'Unconfirmed suggestions'})
 for(const k of data.knowledge)el(box,'p','Placement hypothesis from '+k.cve+' (version unverified): '+k.placement+' · quoted from KEV: "'+k.quote+'"')
 const actions=el(box,'div',null,'row'),out=el(box,'div')
 const run=(label,payload)=>button(actions,label,async e=>{
  const b=e.currentTarget;b.disabled=true;out.replaceChildren();el(out,'p','Researching…','quiet').id='agent-step';setTimeout(watchAgents,300)
  try{
   const r=await send({action:'research',cve:data.cve,...payload});out.replaceChildren()
   if(!r.notes.length)el(out,'p','No suggestion. '+agentReason(r.status)+'.','quiet')
   for(const n of r.notes)note(out,n,row,data.feeds,data.cve)
  }catch(err){out.replaceChildren();el(out,'p',err.message,'form-error')}finally{b.disabled=false}
 },{symbol:'sparkles'})
 // Product notes fit every asset. Assessment notes belong to one of them.
 const notes=(data.notes||[]).filter(n=>!n.finding||n.finding===row?.id)
 const present=notes.filter(n=>n.current)
 for(const n of present)note(out,n,row,data.feeds,data.cve)
 const silent=Object.keys(noteNames).filter(k=>!present.some(n=>n.field===k))
 if(present.some(n=>n.role==='intelligence')&&silent.length)el(out,'p','Not stated in the records: '+silent.map(k=>noteNames[k].toLowerCase()).join(', ')+'.','quiet')
 run('Research product',{})
 if(row)run('Suggest assessment',{id:row.id})
 else if(assets)el(box,'p','Select an affected asset to see or request suggestions for it.','quiet')
 const old=notes.filter(n=>!n.current)
 if(!old.length)return
 const past=el(box,'details',null,'log');el(past,'summary','Earlier suggestions ('+old.length+')')
 el(past,'p','The records, the asset or the AI settings have changed since. They cannot be used in a review.','quiet')
 for(const n of old){el(past,'small',title(n.role)+' · '+stamp(n.at)+' · '+n.model,'quiet');note(past,n,null,data.feeds)}
}
// Open the record a note cites and mark its words. Compared by the full ID.
function cite(parent,n,feeds){
 const line=el(parent,'div',null,'row cites');el(line,'small','Evidence:')
 for(const id of n.evidence_ids){
  const [name,record]=Object.entries(feeds||{}).find(([,v])=>v.evidence_id===id)||[]
  if(!name){el(line,'small',String(id).slice(0,12)+(feeds?' (earlier version, no longer current)':''));continue}
  const source=sourceNames[name]||name
  button(line,source+(record.seen?', collected '+stamp(record.seen):''),()=>showRecord(name,n.quote),{kind:'link',trailing:'arrow'}).setAttribute('aria-label','Show the quote in the '+source+' record')
 }
}
function showRecord(name,quote){
 const section=$('#record-'+name);if(!section)return
 document.querySelectorAll('#monitor mark').forEach(m=>m.replaceWith(document.createTextNode(m.textContent)))
 const words=(quote||'').trim().split(/\s+/).filter(Boolean).map(w=>w.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'))
 const found=words.length&&[...section.querySelectorAll('p')].map(p=>[p,new RegExp(words.join('\\s+'),'i').exec(p.textContent)]).find(([,m])=>m)
 if(found){
  const [p,m]=found,text=p.textContent
  p.replaceChildren(document.createTextNode(text.slice(0,m.index)));el(p,'mark',m[0]);p.append(document.createTextNode(text.slice(m.index+m[0].length)))
 }
 section.focus();section.scrollIntoView({block:'center'})
}
const noteNames={authentication:'Sign-in needed',feature:'Feature or setting needed',versions:'Affected versions'}
function note(parent,n,row,feeds,cve){
 const box=el(parent,'div',null,'note')
 el(box,'strong',(noteNames[n.field]||title(n.field.replaceAll('_',' ')))+': '+n.value);badge(box,n.confidence+' confidence')
 if(n.conflict)el(box,'p',n.conflict,'notice')
 if(n.caution)el(box,'p',n.caution,'notice')
 if(n.quote){el(box,'blockquote',n.quote);el(box,'small','Quote found in the record. Its meaning is not verified.')}
 if(n.assumptions)el(box,'p','Assumptions: '+n.assumptions)
 if(n.missing)el(box,'p','To check: '+n.missing)
 if(noteNames[n.field])el(box,'small','Describes the product, not your asset. It changes no input.')
 cite(box,n,feeds)
 judgement(box,n,row,cve)
 if(!row||n.conflict||!n.current||n.finding!==row.id||n.judgement?.state==='rejected')return
 const key={automatable:'auto',reachability:'reach'}[n.field]
 if(key&&row.latest&&(key!=='auto'||row.editable!==false))button(box,'Use in review',()=>adopt(key,n.value,{run:n.run,index:n.index,text:'AI, '+n.model+': "'+n.quote+'"'+(n.missing?' To check: '+n.missing:'')}),{kind:'small'})
 if(n.field==='system_exposure')button(box,'Set in Assets',()=>openAsset(row.target_id),{kind:'small'})
}

/* Agent Activity ------------------------------------------------------------ */
const agentSteps=[['records','Public records','Reads the CVE record, from NVD if it is older'],['intelligence','Intelligence agent','Describes the product and the attack'],
 ['triage','Triage agent','Uses those notes to propose SSVC inputs'],['analyst','Analyst','Checks the evidence and confirms an input'],['ssvc','SSVC table','Decides the priority']]
const stepNames={records:'Reading public records of',intelligence:'Intelligence agent is researching',triage:'Triage agent is assessing'}
function elapsed(at){
 const s=Math.max(0,Math.round((Date.now()-new Date(at))/1000))
 return s<60?s+' s':Math.floor(s/60)+' min '+s%60+' s'
}
// These survive a redraw of the page while a request is open.
let agentView=null,agentBusy=false,agentSaving=false,agentMessage=''
const openLogs=new Set()
function agentLine(a){
 if(a.running.length)return a.running.map(r=>stepNames[r.step]+' '+r.cve).join(' · ')
 if(a.problem)return 'Not running. '+a.problem+' Nothing is sent until then.'
 if(!a.left)return 'Not running. The daily request limit is reached.'
 if(a.automatic&&a.paused)return 'Not running. The provider had a problem. Automatic research continues '+until(a.paused)+'.'
 if(!a.waiting)return 'Not running. No finding is waiting.'+(a.automatic?' New findings start automatically.':'')
 return a.automatic?'Not running. The next finding starts within 30 seconds.':'Not running. Research starts only when you ask for it.'
}
// Update the steps in place, so focus and open entries stay as they are.
function agentLive(a){
 if(!agentView)return
 const only=a.running.length===1?agentSteps.findIndex(s=>s[0]===a.running[0].step):-1
 agentSteps.forEach(([key],i)=>{
  const [card,note]=agentView.cards[i],open=a.running.filter(r=>r.step===key)
  card.className='point'+(open.length?' active':'')
  open.length?card.setAttribute('aria-current','step'):card.removeAttribute('aria-current')
  note.textContent=open.length?'Running · '+open.map(r=>r.cve+' · '+elapsed(r.at)).join(', '):
   key==='analyst'?(agentView.notes?plural(agentView.notes,'finding')+' to check':'Nothing to check'):key==='ssvc'?'No AI':i<only?'Finished':'Idle'
 })
 agentView.scope.textContent=a.running.length?'Running':a.problem?'Setup needed':!a.left?'Daily limit reached':!a.automatic?'Manual':a.paused?'Paused':'Automatic'
 const line=agentLine(a)
 if(agentView.line.textContent!==line)agentView.line.textContent=line  // announced only when it changes
}
function agentPipeline(data){
 const a=data.agents,s=data.settings,box=panel(root),scope=sectionTitle(box,'Research pipeline',' ').children[1]
 const auto=el(box,'div',null,'row auto'),toggle=button(auto,'',async()=>{
  if(agentSaving)return
  agentSaving=true  // not disabled, which would drop the keyboard focus
  try{await send({action:'research',automatic:!a.automatic});agentMessage=''}catch{agentMessage='The setting was not saved.'}finally{agentSaving=false}
  refresh()
 },{kind:'switch'})
 toggle.id='agent-auto';toggle.setAttribute('role','switch');toggle.setAttribute('aria-checked',String(a.automatic));toggle.setAttribute('aria-labelledby','agent-auto-name')
 el(auto,'strong','Automatic research').id='agent-auto-name'
 el(auto,'span',(a.automatic?'On. Works through the queue in the background':'Off. Nothing is sent until you start a finding')+', up to '+plural(+s.daily,'request')+' a day.','quiet')
 const steps=el(box,'ol',null,'points'),cards=agentSteps.map(([,name,text])=>{
  const li=el(steps,'li',null,'point');el(li,'strong',name);el(li,'span',text);return [li,el(li,'small')]
 })
 const line=el(box,'p',null,'agent-line');line.setAttribute('role','status')
 agentView={cards,line,scope,notes:data.decisions.filter(r=>r.suggested).length}
 agentLive(a)
 if(a.paused&&!a.running.length)el(box,'p','Last problem: '+agentReason(data.activity.flatMap(i=>[...i.steps].reverse()).find(r=>r.status!=='running')?.status)+'.','notice')
 el(box,'p',fmt(a.left)+' of '+s.daily+' requests left today · '+plural(a.waiting,'finding')+' waiting'+(a.held?' · '+fmt(a.held)+' set aside, next retry '+until(a.retry):''),'num')
 if(a.yours){
  const own=el(box,'div',null,'row');el(own,'span',plural(a.yours,'finding')+' only need'+(a.yours===1?'s':'')+' inputs that agents cannot supply, such as mission and safety impact. They use no requests.','quiet')
  button(own,'Open Assets',()=>navigate('Assets'),{kind:'small'})
 }
 if(a.queue.length)table(box,['Next','Product','Asset','SSVC decision'],a.queue,(r,[cve,product,target,decision])=>{
  idButton(cve,r.cve,()=>openFinding(r));el(product,'span',r.package);el(target,'span',r.target);decisionBadge(decision,r.decision)
 })
 const row=el(box,'div',null,'row'),b=button(row,'Research next finding',async()=>{
  agentBusy=b.disabled=true;out.textContent=agentMessage='';setTimeout(watchAgents,300)
  try{const r=await send({action:'research',next:true});agentMessage=r.status==='ok'?r.cve+': suggestion ready':(r.cve?r.cve+': ':'')+agentReason(r.status)}
  catch(e){agentMessage=e.message}finally{agentBusy=false}
  if(current==='Agent Activity')refresh()
 },{symbol:'sparkles',kind:'small'}),out=el(row,'span',agentMessage,'quiet');out.setAttribute('role','status')
 b.id='agent-next';b.disabled=agentBusy||!!a.problem||!a.left||!a.waiting
}
function agentActivity(data){
 pageHeader('Agent Activity',data)
 agentView=null
 if(data.agents)agentPipeline(data)
 const s=data.settings,box=panel(root,'Investigations',{scope:s.agents?'Limit '+s.daily+' per day':'AI is off',cls:'list'})
 if(!data.activity.length){
  emptyState(box,'sparkles',s.agents?'No agent activity yet':'AI agents are off',
   s.agents?'Open a vulnerability in Intelligence to research the product.':'Collection, matching and SSVC decisions work without AI. Settings lists what would be shared.',
   [[s.agents?'Open Intelligence':'Open Settings',()=>navigate(s.agents?'Intelligence':'Settings')]])
  return
 }
 const state=r=>r.status==='ok'?[r.reused?'Reused':'Checked','green']:r.status==='running'?['Running','blue']:['No result','orange']
 const cost=(usd,unknown)=>usd==null?'unknown':'USD '+usd+(unknown?' plus '+plural(unknown,'request')+' of unknown cost':'')
 for(const i of data.activity){
  const d=el(box,'details',null,'log'),head=el(d,'summary'),last=i.steps[i.steps.length-1]
  head.id='log-'+i.id;d.open=openLogs.has(i.id);d.ontoggle=()=>d.open?openLogs.add(i.id):openLogs.delete(i.id)
  el(head,'strong',i.cve,'cve');el(head,'span',i.target||'Product research');badge(head,...state(last));el(head,'span',stamp(i.at),'quiet')
  el(d,'p','Estimated cost '+cost(i.cost_usd,i.unknown),'quiet')
  for(const r of i.steps){
   const step=el(d,'section',null,'record'),title_=el(step,'h3',title(r.role)+' agent'),body=el(step,'div');badge(title_,...state(r))
   if(r.model)el(body,'p',r.provider+' · '+r.model+' · prompt '+r.prompt+' · '+(r.reused?'answer of an earlier request, no new cost':r.status==='running'?'in progress':'estimated cost '+cost(r.cost_usd)),'quiet')
   if(!['ok','running'].includes(r.status))el(body,'p',agentReason(r.status)+'.')
   const dropped=Object.entries(JSON.parse(r.dropped||'{}'))
   if(dropped.length)el(body,'p','Notes discarded: '+dropped.map(([why,n])=>fmt(n)+' '+why).join(', ')+'.','quiet')
   const judged=Object.entries(r.judged||{});if(judged.length)el(body,'p','Your answers: '+judged.map(([state,n])=>fmt(n)+' '+(state==='held'?'on hold':state)).join(', ')+'.','quiet')
   for(const n of JSON.parse(r.answer||'[]'))note(body,n)
  }
  button(d,'Open '+i.cve,()=>visit('/vulnerability?cve='+encodeURIComponent(i.cve)+(i.target?'&finding='+encodeURIComponent(i.finding):'')),{kind:'link',trailing:'arrow'})
 }
}

/* Settings ------------------------------------------------------------------ */
function settings(data){
 pageHeader('Settings',data)
 const box=panel(root,'Collectors',{scope:'Public sources',cls:'list'}),s=data.settings
 const order=Object.keys(sourceNames),runs=Object.values(data.runs).sort((a,b)=>order.indexOf(a.source)-order.indexOf(b.source))
 table(box,['Source','Status','Interval','Records in last run','Last success','Next',''],runs,(r,[name,state,interval,count,last,next,actions])=>{
  el(name,'strong',sourceNames[r.source]||r.source)
  const [text,color]=!r.interval_minutes?['Off','var(--grey)']:r.progress?['Syncing'+share(r.progress),'var(--blue)']:r.state==='pending'?['Not synced yet','var(--grey)']:
   r.state!=='ok'?[r.state==='KeyRejected'?'API key rejected':'Failed ('+r.state+')','var(--red)']:r.stale?['Out of date','var(--amber)']:['Up to date','var(--green)']
  dotLabel(state,text,color)
  const m=r.interval_minutes;el(interval,'span',!m?'—':m<60?m+' min':m%1440?m/60+' h':m/1440+' day')
  el(count,'span',r.success?fmt(r.count):'—','num');el(last,'span',stamp(r.success))
  el(next,'span',r.progress?'Running':r.interval_minutes&&r.next?until(r.next):'—')
  const label=sourceNames[r.source]||r.source,act=(text,run,reload)=>{
   const b=button(actions,text,async()=>{
    b.disabled=true;out.textContent='';try{out.textContent=await run();if(reload)setTimeout(refresh,2000)}catch{out.textContent='Failed'}finally{b.disabled=false;b.focus()}
   },{kind:'small'})
   b.setAttribute('aria-label',text+': '+label)
  }
  if(r.interval_minutes&&r.source!=='x')act('Sync now',async()=>({queued:'Started',running:'Already running',recent:'Synced a moment ago'}[(await send({action:'sync',source:r.source})).status]),true)
  if(['kev','nvd'].includes(r.source))act('Test connection',async()=>{const c=await send({action:'check',source:r.source});return c.detail||(c.ok?'Connected':'Invalid response')})
  const out=el(actions,'span',null,'quiet');out.setAttribute('role','status')
 })
 el(box,'p','Collection runs in the background while PatchTriage is open. Pages read the local database only, so opening one never waits for a source. After a restart, KEV refreshes at once and the others only when their interval has passed.','quiet')
 sbomChecks(data)
 setupGuide(s)
 const criteria=panel(root,'Triage criteria',{scope:'Version '+s.criteria.version}),rules=el(criteria,'dl',null,'facts')
 el(criteria,'p','SSVC decides the priority. These criteria order findings that share a decision, and the AI triage agent receives the same text.','quiet')
 for(const [level,text] of s.criteria.rules){el(rules,'dt',level);el(rules,'dd',text)}
 policyCard(data)
 const pair=el(root,'div',null,'pair')
 const services=panel(pair,'External services'),list=el(services,'dl',null,'facts')
 const line=(k,v,help)=>{el(list,'dt',k);const dd=el(list,'dd');el(dd,'strong',v);if(help)el(dd,'small',help)}
 line('X',s.x?'On':'Off','Optional and paid. Set X_BEARER_TOKEN, PATCHTRIAGE_X_ENABLED=1 and a daily budget. The maximum query cost is reserved before each request.')
 line('AI agents',s.agents?'On':'Off',s.agents?s.provider+' · '+(s.automatic?'automatic':'manual')+' · '+s.daily+' requests per UTC day per browser. Switch automatic research on or off in Agent Activity.':'Nothing is sent to an AI provider.')
 if(s.agents){
  const row=el(services,'div',null,'row'),b=button(row,'Test connection',async()=>{
   b.disabled=true;out.textContent='';try{out.textContent=(await send({action:'check',source:'ai'})).detail}catch{out.textContent='Failed'}finally{b.disabled=false}
  },{kind:'small'}),out=el(row,'span',null,'quiet');b.setAttribute('aria-label','Test connection: AI provider');out.setAttribute('role','status')
  el(services,'p','Checks the key and the model. No finding is sent and no paid request is made.','quiet')
 }
 const privacy=panel(pair,'Local workspace')
 el(privacy,'p','No sign-in. The console listens on this computer only, and browser data expires after 30 days of inactivity.')
 el(privacy,'p','Monitoring agents, when enabled, receive public records, the exposure category and recorded facts as fixed words, such as "feature is on". Never an SBOM, a VEX document, a name, an address or a route.')
 el(privacy,'p','A VEX document is approved by its hash after you check where it came from. A new version needs a new approval. Links in it are never opened.')
 el(privacy,'p','Keys are never entered or shown in the browser. Only whether one is set is displayed.')
 button(privacy,'Run the offline demo',()=>$('#demo').click(),{symbol:'play'})
}
// The daily check sends package names, so it stays off until the user sets it.
const covered={full:r=>'All '+plural(r.checked,'package'),partial:r=>fmt(r.checked)+' of '+fmt(r.checked+r.unchecked)+' packages',
 none:r=>'None of '+plural(r.unchecked,'package'),empty:()=>'No packages listed'}
const checkStates={ok:['Up to date','var(--green)'],partial:['Incomplete, will retry','var(--amber)'],failed:['Failed, will retry','var(--red)'],
 running:['Checking','var(--blue)'],waiting:['Waiting for the first check','var(--grey)'],not_triaged:['Run triage first','var(--grey)'],
 no_sbom:['No SBOM attached','var(--grey)'],scan_file:['Scan file: scan again instead','var(--grey)']}
function sbomChecks(data){
 const on=data.settings.recheck,box=panel(root,'Daily SBOM check',{scope:on?'On':'Off',cls:'list'})
 el(box,'p','Finds CVEs published after your last triage run. It matches each stored SBOM against OSV.dev once a day and adds new findings to Triage. Reports and existing decisions stay as they are.','quiet')
 if(!on){
  el(box,'p','It sends the package names and versions of those SBOMs to OSV.dev automatically. Package registries such as npm and PyPI also receive the names of packages listed without an exact version. It is off until you set PATCHTRIAGE_SBOM_RECHECK=1.','quiet')
  return
 }
 if(!data.rechecks.length){el(box,'p','No assets yet.','quiet');return}
 table(box,['Asset','Status','Last complete check','New in last check','Checked','Next'],data.rechecks,(r,[name,state,last,found,checked,next])=>{
  el(name,'strong',r.name);dotLabel(state,...(r.coverage==='none'&&r.state==='ok'?['Nothing could be checked','var(--amber)']:checkStates[r.state]));el(last,'span',r.success?stamp(r.success):'—')
  el(found,'span',r.coverage==='none'?'—':fmt(r.found),'num');const u=el(checked,'span',covered[r.coverage]?.(r)||'—');u.title='The others have no usable version or ecosystem, or OSV.dev did not answer for them'
  el(next,'span',r.next&&r.state!=='running'?until(r.next):'—')
 })
 const row=el(box,'div',null,'row'),b=button(row,'Check now',async()=>{
  b.disabled=true
  try{await send({action:'recheck'});out.textContent='Started';setTimeout(refresh,5000)}catch{out.textContent='Failed'}finally{b.disabled=false}
 },{kind:'small'}),out=el(row,'span',null,'quiet');out.setAttribute('role','status')
}
const setupKeys=[
 {id:'nvd',name:'NVD API key',env:'NVD_API_KEY',tag:'Recommended · free',
  why:'NVD allows 50 requests per 30 seconds with a key and 5 without. The first synchronization is several times faster.',
  url:'https://nvd.nist.gov/developers/request-an-api-key',steps:'Enter your email on the NVD page, open the link you receive within 7 days, and copy the key.'},
 {id:'github',name:'GitHub token',env:'GITHUB_TOKEN',tag:'Optional · free',
  why:'Needed for private repositories. It also raises the GitHub request limit for imports.',
  url:'https://github.com/settings/personal-access-tokens/new',steps:'Create a fine-grained token with read-only access to Contents and Metadata of the repositories you import.'},
 {id:'agents',name:'AI agents',env:'PATCHTRIAGE_AGENTS',tag:'Optional · paid',
  why:'Agents propose evidence for unconfirmed inputs. SSVC decides with or without them.',
  steps:'Set PATCHTRIAGE_AGENTS=1 together with one provider and its key. .env.example lists the names.'}]
function setupGuide(s){
 const missing=setupKeys.filter(k=>!s[k.id]).length
 const box=panel(root,'Setup',{scope:missing?'Everything works without keys':'Complete',cls:'setup'})
 for(const k of setupKeys){
  const row=el(box,'div',null,'setup-row'),text=el(row,'div'),head=el(text,'div',null,'row')
  el(head,'strong',k.name);badge(head,s[k.id]?'Configured':k.tag,s[k.id]?'green':'')
  el(text,'p',k.why,'quiet')
  if(!s[k.id]){const p=el(text,'p',k.steps+' ');if(k.url)link(p,k.url,'Open the page')}
  el(row,'code',k.env)
 }
 if(!missing)return
 el(box,'h3','How to set a key')
 const list=el(box,'ol',null,'setup-steps'),step=(text,code)=>{const li=el(list,'li');el(li,'span',text);if(code)el(li,'code',code)}
 if(s.container){
  step('In the PatchTriage folder, create your settings file (PowerShell, macOS and Linux):','cp .env.example .env')
  step('Open .env in a text editor and paste the key after the equals sign:','NVD_API_KEY=your-key')
  step('Apply it. Collected data is kept:','docker compose up -d gui')
 }else{
  step('Stop PatchTriage with Ctrl+C and run the setup wizard. It checks and saves the keys:','patchtriage setup')
  step('Start it again. Collected data is kept:','patchtriage serve')
 }
 step('Come back here. Select Test connection next to NVD to confirm that the key is accepted.')
}
