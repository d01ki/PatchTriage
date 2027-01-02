// Applicability, routes, asset details, VEX documents, exclusions and organization settings.
const applies={affected:'red',not_affected:'green',fixed:'green',unknown:'',conflict:'orange'}
const origins={external:'Outside the organization',internal:'Internal network',local:'Local account',user_action:'Action of a user'}
const verdicts={...reaches,reachable:['Reachable','var(--red)'],no_route:['No route','var(--green)'],not_recorded:['Not recorded','var(--grey)']}
const answers=[['unknown','Not confirmed'],['yes','Yes'],['no','No']]
const answerNames=Object.fromEntries(answers)
const results={not_affected:'Not affected',fixed:'Fixed',affected:'Affected'}
const levels={exact:['Exact match','green'],insufficient:['Not enough to compare',''],mismatch:['Other version or build','orange'],other:['Other product','']}
const documentStates={pending:['Not approved',''],approved:['Approved','green'],rejected:['Rejected','red'],revoked:['Withdrawn','orange'],replaced:['Replaced','orange']}
const day=d=>d?fullDate(d.slice(0,10)):'—'
const buildName=p=>[p?.purl||p?.name,p?.version&&!p.purl?.includes('@')?p.version:'',p?.digest?p.digest.slice(0,19)+'…':''].filter(Boolean).join(' · ')||'Not recorded'
const openEvidence=id=>visit('/evidence'+(id?'?asset='+encodeURIComponent(id):''))

// Shows every problem next to the form. Returns null when nothing was saved.
async function act(payload,problem){
 problem.replaceChildren()
 try{
  const r=await send(payload)
  if(r.ok)return r
  for(const text of r.errors||['Not saved.'])el(problem,'p',text,'form-error')
  return r.saved?r:null
 }catch(err){el(problem,'p',err.message,'form-error');return null}
}
function alerts(parent){const box=el(parent,'div');box.setAttribute('role','alert');return box}
function field(parent,label,value,fn,{type='text',placeholder='',required=false,max=300}={}){
 const wrap=el(parent,'label',null,'field');el(wrap,'span',label)
 const i=el(wrap,'input');i.type=type;i.value=value??'';i.placeholder=placeholder;i.required=required
 if(type==='text')i.maxLength=max
 i.oninput=()=>fn(i.value)
 return i
}
function choice(parent,label,options,value,fn){
 const wrap=el(parent,'div',null,'field');el(wrap,'span',label)
 return select(wrap,options,label,value,fn)
}
function saveFile(name,text,type){
 const a=document.createElement('a'),url=URL.createObjectURL(new Blob([text],{type}))
 a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)
}
function pickFile(parent,label,fn,kind=''){
 const input=el(parent,'input');input.type='file';input.accept='.json,application/json';input.hidden=true
 input.onchange=async()=>{const f=input.files[0];input.value='';if(f)fn(f.size>20e6?'':await f.text(),f.name)}
 return button(parent,label,()=>input.click(),{kind})
}
function bullets(parent,items){const list=el(parent,'ul',null,'bullets');for(const text of items)el(list,'li',text);return list}

/* Vulnerability detail ------------------------------------------------------ */
function applicabilityCard(parent,data,row){
 const a=row.applicability;if(!a)return
 const box=panel(parent,'Does it apply?',{scope:row.package+' '+(row.version||'(version unknown)')+' on '+row.target})
 const head=el(box,'div',null,'row');badge(head,a.label,applies[a.status]);if(row.excluded)badge(head,'Excluded until '+day(row.excluded.expires),'purple')
 const list=el(box,'dl',null,'facts')
 el(list,'dt','Product and build');el(el(list,'dd'),'span',buildName(row.product))
 for(const b of a.basis){el(list,'dt',b.source);el(el(list,'dd'),'span',b.text)}
 for(const c of a.conflicts)el(box,'p',c+'. The earlier priority stays until a person decides.','notice')
 if(a.gaps.length){el(box,'h3','Not confirmed');bullets(box,a.gaps)}
 if(a.statements.length){
  const d=el(box,'details',null,'log');el(d,'summary','VEX statements as issued ('+a.statements.length+')')
  for(const s of a.statements){
   const n=el(d,'div',null,'note');el(n,'strong',s.author+': '+(results[s.status]||title(s.status.replaceAll('_',' '))));badge(n,...levels[s.level])
   el(n,'p',[s.justification.replaceAll('_',' '),s.impact_statement,s.action_statement,s.status_notes].filter(Boolean).join(' · ')||'No further text')
   el(n,'small',s.why+' · issued '+day(s.at)+' · '+documentStates[s.state][0].toLowerCase()+' document '+s.document.slice(0,12))
  }
 }
 if(data.elsewhere?.length){
  const d=el(box,'details',null,'log');el(d,'summary','Same component on assets without a match ('+data.elsewhere.length+')')
  for(const e of data.elsewhere){const n=el(d,'div',null,'note');el(n,'strong',e.target+': '+e.name+' '+(e.version||'(version unknown)'));el(n,'small','SBOM '+(e.sbom||'').slice(0,12)+' · read '+stamp(e.at)+'. The last scan did not list this CVE for it.')}
 }
 const tools=el(box,'div',null,'row');button(tools,'Asset details',()=>openEvidence(row.target_id),{kind:'small'});button(tools,'VEX documents',()=>openEvidence(),{kind:'small'})
}
function routesCard(parent,row){
 const r=row.reachability;if(!r)return
 const box=panel(parent,'Can input reach it?',{scope:r.note})
 const head=el(box,'div',null,'row');dotLabel(head,...verdicts[r.overall])
 if(row.reach!=='unknown')el(head,'span','Your review: '+reaches[row.reach][0].toLowerCase(),'quiet')
 if(!r.collected){el(box,'p','No route or setting is recorded for this component. That is not the same as unreachable.','quiet')}
 if(r.routes.length)table(box,['Origin','Entry','Function','Result'],r.routes,(x,[origin,entry,fn,verdict])=>{
  el(origin,'span',origins[x.origin]);el(origin,'small',x.kind,'quiet')
  el(entry,'span',x.entry||x.id);if(x.zone||x.service)el(entry,'small',[x.zone,x.service].filter(Boolean).join(' · '),'quiet')
  el(fn,'span',x.function||'Not recorded');el(fn,'small',{called:'called',not_called:'not called',unknown:'call not confirmed'}[x.code_path]+', input control '+answerNames[x.input_control].toLowerCase(),'quiet')
  dotLabel(verdict,...verdicts[x.verdict])
 }).className='routes'
 const list=el(box,'dl',null,'facts')
 for(const [key,name] of Object.entries(origins)){el(list,'dt',name);dotLabel(el(list,'dd'),...verdicts[r.origins[key]])}
 if(r.questions.length){el(box,'h3','Ask next');bullets(box,r.questions)}
 if(row.exposure_offer){
  const o=row.exposure_offer,n=el(box,'div',null,'note');el(n,'strong','System exposure could be '+o.value);badge(n,'Suggestion')
  el(n,'p',o.reason+'. Now: '+o.current+(o.confirmed?'':' (not confirmed)')+'. '+(o.before===o.after?'The decision would stay '+o.before+'.':'The decision would change from '+o.before+' to '+o.after+'.'))
  button(n,'Set in Assets',()=>openAsset(row.target_id),{kind:'small'})
 }
 if(row.sources?.length){
  const d=el(box,'details',null,'log');el(d,'summary','Recorded evidence ('+row.sources.length+')')
  for(const e of row.sources)evidenceRecord(d,e,row.product?.digest)
 }
}
function evidenceRecord(parent,e,digest){
 const old=e.expires&&new Date(e.expires)<new Date(),n=el(parent,'div',null,'note')
 el(n,'strong',e.id+': '+e.source);badge(n,...(e.accepted===true?old?['Expired','orange']:['Accepted','green']:e.accepted===false?['Rejected','red']:['Not decided','']))
 el(n,'p',[e.scope,e.reason].filter(Boolean).join(' · ')||'No scope recorded')
 el(n,'small',[title(e.kind),e.observed&&'observed '+day(e.observed),e.expires&&'valid until '+day(e.expires),!e.build?'no build recorded':digest&&e.build===digest?'this build':'another build'].filter(Boolean).join(' · '))
}
function decideCard(parent,row){
 const a=row.applicability;if(!a)return
 const x=row.excluded,box=panel(parent,'Exclusion',{scope:x?'Excluded':'In the queue'})
 const last=row.decisions?.[row.decisions.length-1]
 if(x){
  el(box,'p',results[x.status]+', approved by '+x.approver+' on '+day(x.at)+'. Review again by '+day(x.expires)+'.')
  el(box,'p',x.evidence,'quiet')
  for(const n of x.notices)el(box,'p',n+'.','notice')
 }else if(last?.state==='reopened')el(box,'p','Reopened '+stamp(last.closed)+': '+last.why.join('. ')+'.','notice')
 const offers=a.candidates,ready=[...new Set(offers.map(c=>c.status))]
 if(!ready.length)el(box,'p',a.conflicts.length?'The evidence is contradictory, so nothing can be excluded.':'No approved evidence matches this version and build exactly, so it stays in the queue.','quiet')
 const form=el(box,'form',null,'fields'),values={status:ready[0]||'affected',evidence:'',approver:'',expires:new Date(Date.now()+90*864e5).toISOString().slice(0,10)}
 const basis=el(form,'div'),show=()=>{basis.replaceChildren();for(const c of offers.filter(c=>c.status===values.status)){const n=el(basis,'div',null,'note');el(n,'strong',c.issuer);el(n,'p',c.text)}}
 choice(form,'Result',[...ready,'affected'].map(k=>[k,results[k]+(k==='affected'?' (stays in the queue)':'')]),values.status,v=>{values.status=v;show()})
 field(form,'Approved by','',v=>values.approver=v,{required:true,max:100})
 if(ready.length)field(form,'Review again by',values.expires,v=>values.expires=v,{type:'date',required:true})
 field(form,'What you checked','',v=>values.evidence=v,{required:true,max:500,placeholder:'Build hash, release note or ticket'})
 form.append(basis);show()
 const go=button(form,x?'Confirm again':'Record decision',null,{kind:ready.length?'primary':''}),problem=alerts(box);go.type='submit';go.onclick=null
 form.onsubmit=async e=>{
  e.preventDefault();go.disabled=true
  const r=await act({action:'exclude',id:row.id,at:row.at,seen:row.decision_seq,deployment:row.deployment,...values,candidates:offers.filter(c=>c.status===values.status).map(c=>c.key)},problem)
  go.disabled=false;if(r){notify('Decision recorded. The SSVC result is unchanged.');refresh()}
 }
 if(x)reopenForm(box,{id:row.id,seq:x.seq})
 if(row.decisions?.length){
  const d=el(box,'details',null,'log');el(d,'summary','All decisions ('+row.decisions.length+')')
  for(const p of [...row.decisions].reverse()){const n=el(d,'div',null,'note');el(n,'strong',results[p.status]);el(n,'p',p.evidence);el(n,'small',p.approver+' · '+stamp(p.at)+(p.closed?' · ended '+stamp(p.closed)+': '+p.why.join('. '):''))}
 }
}
function reopenForm(parent,target){
 const form=el(parent,'form',null,'row reopen');let why=''
 field(form,'Reason to reopen','',v=>why=v,{required:true})
 const b=button(form,'Reopen',null,{kind:'small'}),problem=alerts(parent);b.type='submit';b.onclick=null
 form.onsubmit=async e=>{e.preventDefault();if(await act({action:'reopen',...target,why},problem)){notify('Back in the queue. The earlier decision is kept.');refresh()}}
}
function changesCard(parent,row){
 if(!row.changes?.length)return
 const box=panel(parent,'Assessment history',{scope:fmt(row.changes.length)}),list=el(box,'ol',null,'history')
 row.changes.forEach((c,i)=>{const item=el(list,'li',null,i?'previous':'');badge(item,c.applicability);el(item,'span',stamp(c.at));el(item,'small',(c.excluded?'Excluded · ':'')+'reachability '+c.reachability+' · '+c.decision+' · '+c.focus);el(item,'small',(c.causes[0]==='first record'?'':'Changed by ')+c.causes.join(', '));el(item,'small','Asset details '+c.deployment+' · organization settings '+c.profile,'quiet')})
}
// A person's opinion of an AI proposal. It is kept with its reason and changes nothing else.
function judgement(parent,n,row,cve){
 const names={accepted:'Accepted',rejected:'Rejected',held:'On hold'}
 if(n.judgement)el(parent,'p',names[n.judgement.state]+' '+stamp(n.judgement.at)+(n.judgement.reason?': '+n.judgement.reason:''))
 if(!n.current||!n.run||!cve||n.finding&&n.finding!==row?.id)return
 const line=el(parent,'form',null,'row judge'),reason=el(line,'input'),problem=alerts(parent);reason.placeholder='Reason';reason.maxLength=300;reason.setAttribute('aria-label','Reason for your answer')
 line.onsubmit=e=>e.preventDefault()
 for(const [state,label] of [['accepted','Accept'],['held','Hold'],['rejected','Reject']])button(line,label,async()=>{
  if(await act({action:'judge',cve,run:n.run,index:n.index,...(n.finding?{id:row.id,at:row.at}:{}),state,reason:reason.value},problem))refresh()
 },{kind:'small'})
}

/* Triage: exclusion history and report ---------------------------------------- */
function exclusionHistory(parent,data){
 const rows=data.excluded||[],box=panel(parent,'Exclusion history',{scope:fmt(rows.length),cls:'list'});box.id='exclusions'
 el(box,'p','Findings that a person took out of the queue with exact evidence. They are not part of any SSVC count and return when the evidence, the build or the date no longer holds.','quiet')
 if(!rows.length)return
 const states={active:['Excluded','purple'],reopened:['Reopened','orange'],replaced:['Replaced',''],not_current:['Not in the current scan','']}
 table(box,['Vulnerability','Asset','Component','Result','Approved','Review by','State'],rows.slice(0,200),(r,[id,asset,part,result,approved,due,state])=>{
  idButton(id,r.cve,()=>openFinding(r));el(asset,'span',r.target);el(part,'span',r.package);el(part,'span',r.version,'quiet')
  el(result,'span',results[r.status]);el(result,'small',r.basis.candidates.map(b=>b.issuer).join(', '),'quiet')
  el(approved,'span',r.approver);el(approved,'small',day(r.at),'quiet');el(due,'span',day(r.expires));badge(state,...states[r.state]);if(r.why.length)el(state,'small',r.why.join('. '),'quiet')
 }).className='excluded'
}
function reportButtons(tools){
 const get=(kind,name,type)=>async()=>{try{const r=await send({action:'report',kind});saveFile(name,r.text,type)}catch(err){notify(err.message)}}
 button(tools,'HTML report',get('html','patchtriage-evidence.html','text/html'));button(tools,'JSON',get('json','patchtriage-evidence.json','application/json'))
}

/* Evidence: asset details and VEX documents ------------------------------------- */
function evidencePage(data,detail){
 const crumbs=el(root,'nav',null,'crumbs');crumbs.setAttribute('aria-label','Breadcrumb')
 button(crumbs,detail?'Evidence and VEX':'Assets',()=>detail?openEvidence():navigate('Assets'),{symbol:'left',kind:'link'})
 if(detail)return assetDetails(detail)
 pageHeader('Evidence and VEX',data,{runs:false})
 const box=panel(root,'Asset details',{scope:'Optional',cls:'list'})
 el(box,'p','Record which build runs, how it can be reached and which features are on. Without it everything works, and open points stay marked as not confirmed.','quiet')
 if(!data.assets.length)emptyState(box,'inbox','No assets yet','Add an asset and its SBOM first.',[['Open Assets',()=>navigate('Assets')]])
 else table(box,['Asset','Product and build','Details'],data.assets,(r,[name,product,state])=>{
  idButton(name,r.name,()=>openEvidence(r.id));el(product,'span',buildName(r.product));el(state,'span',r.revision?'Revision '+r.revision:'Not recorded',r.revision?'':'quiet')
 },r=>openEvidence(r.id))
 documentList(data);exportCard(data)
}
function matchTable(parent,matches,more){
 if(!matches.length){el(parent,'p','No finding in this workspace matches. Scan results are not changed.','quiet');return}
 table(parent,['Vulnerability','Asset','Component','Statement','Match'],matches,(m,[id,asset,part,status,level])=>{
  idButton(id,m.cve,()=>openFinding(m));el(asset,'span',m.target);el(part,'span',m.package);el(part,'span',m.version,'quiet')
  el(status,'span',results[m.status]||'Under investigation');badge(level,...levels[m.level]);if(m.excluded)badge(level,'Excluded','purple');el(level,'small',m.why,'quiet')
 }).className='matches'
 if(more)el(parent,'p',fmt(more)+' more matches are not listed.','quiet')
}
const openDocuments=new Set()
function documentList(data){
 const box=panel(root,'OpenVEX documents',{scope:fmt((data.documents||[]).length),cls:'list'}),tools=el(box,'div',null,'row'),problem=alerts(box),view=el(box,'div')
 el(tools,'p','A document changes nothing until you approve it, and then only findings with the same product, version and build.','quiet')
 pickFile(tools,'Import OpenVEX',async(text,name)=>{
  view.replaceChildren();const r=await act({action:'vex_add',check:true,text},problem);if(!r)return
  const d=r.document,n=el(view,'div',null,'note');el(n,'strong',name+': '+plural(d.statements,'statement')+' by '+d.author);el(n,'p','Issued '+day(d.timestamp)+', version '+d.version+'. Exact matches on '+plural(d.assets,'asset')+'.')
  matchTable(n,d.matches,d.more)
  const row=el(n,'div',null,'row');button(row,'Store document',async()=>{const s=await act({action:'vex_add',text},problem);if(s){openDocuments.add(s.hash);notify('Stored. It has no effect until you approve it.');refresh()}},{kind:'primary'});button(row,'Cancel',()=>view.replaceChildren())
 },'primary')
 for(const d of data.documents||[]){
  const item=el(box,'details',null,'log'),head=el(item,'summary');item.open=openDocuments.has(d.hash);item.ontoggle=()=>item.open?openDocuments.add(d.hash):openDocuments.delete(d.hash)
  el(head,'strong',d.author);badge(head,...documentStates[d.state]);el(head,'span',plural(d.statements,'statement')+' · exact on '+plural(d.assets,'asset'));el(head,'span',day(d.timestamp),'quiet')
  const list=el(item,'dl',null,'facts'),line=(k,v)=>{el(list,'dt',k);el(el(list,'dd'),'span',v)}
  line('Document',d.id+', version '+d.version);line('SHA-256',d.hash)
  for(const e of d.events)line(documentStates[e.state]?.[0]||title(e.state),stamp(e.at)+(e.by?' by '+e.by:'')+[e.source&&'obtained from '+e.source,e.note].filter(Boolean).map(t=>' · '+t).join(''))
  matchTable(item,d.matches,d.more);documentActions(item,d)
 }
}
function documentActions(parent,d){
 const problem=alerts(parent)
 if(d.state==='replaced')return
 const form=el(parent,'form',null,'fields'),v={by:'',source:'',note:''},approve=d.state!=='approved'
 if(approve){
  field(form,'Obtained from','',x=>v.source=x,{required:true,placeholder:'Vendor portal, signed release or contact'});field(form,'Approved by','',x=>v.by=x,{required:true,max:100})
  field(form,'Note','',x=>v.note=x,{placeholder:'How you checked the issuer'})
 }else{field(form,'Withdrawn by','',x=>v.by=x,{required:true,max:100});field(form,'Reason','',x=>v.note=x,{required:true})}
 const row=el(form,'div',null,'row'),go=button(row,approve?'Approve document':'Withdraw approval',null,{kind:approve?'primary':''});go.type='submit';go.onclick=null
 const decide=ok=>act({action:'vex_decide',hash:d.hash,seen:d.state,approve:ok,...v},problem).then(r=>{if(r){notify(ok?'Approved. Each exclusion still needs your decision.':'Saved. Findings that relied on it are back in the queue.');refresh()}})
 form.onsubmit=e=>{e.preventDefault();decide(approve)}
 if(d.state==='pending')button(row,'Reject',()=>decide(false))
 const ready=d.matches.filter(m=>m.candidate&&!m.excluded);if(approve||!ready.length)return
 const many=el(parent,'form',null,'fields'),x={approver:'',evidence:'',expires:new Date(Date.now()+90*864e5).toISOString().slice(0,10)}
 el(many,'strong','Exclude '+plural(ready.length,'finding')+' with an exact match')
 field(many,'Approved by','',t=>x.approver=t,{required:true,max:100});field(many,'Review again by',x.expires,t=>x.expires=t,{type:'date',required:true});field(many,'What you checked','',t=>x.evidence=t,{required:true,max:500})
 const all=button(many,'Exclude '+plural(ready.length,'finding'),null,{kind:'primary'});all.type='submit';all.onclick=null
 many.onsubmit=async e=>{
  e.preventDefault();let saved=0
  for(const status of new Set(ready.map(m=>m.status))){const r=await act({action:'exclude',...x,status,items:ready.filter(m=>m.status===status).map(m=>({id:m.id,at:m.at,seen:m.seen,deployment:m.deployment,candidates:[m.candidate]}))},problem);saved+=r?.saved||0}
  if(saved){notify(plural(saved,'finding')+' excluded. SSVC results are unchanged.');if(!problem.children.length)refresh()}
 }
}
function exportCard(data){
 const box=panel(root,'Export OpenVEX',{scope:'Your own assessment'}),form=el(box,'form',null,'fields'),problem=alerts(box),chosen=new Set();let author=''
 el(box,'p','Contains approved exclusions in your name. A vendor whose document you used is named in the notes, not as the author. Nothing is uploaded.','quiet')
 field(form,'Your organization','',v=>author=v,{required:true})
 const open=findings(data).slice(0,200)
 if(open.length){const d=el(form,'details',null,'log');el(d,'summary','Add open findings as under investigation');for(const r of open){const l=el(d,'label',null,'check'),c=el(l,'input');c.type='checkbox';c.onchange=()=>c.checked?chosen.add(r.id):chosen.delete(r.id);el(l,'span',r.cve+' · '+r.package+' on '+r.target)}}
 const go=button(form,'Download OpenVEX');go.type='submit';go.onclick=null
 form.onsubmit=async e=>{e.preventDefault();const r=await act({action:'vex_export',author,open:[...chosen]},problem);if(r){saveFile('patchtriage.openvex.json',r.text,'application/json');for(const t of r.left)el(problem,'p','Left out: '+t,'quiet')}}
}

const emptyRecord=()=>({environment:'unknown',product:{name:'',purl:'',version:'',digest:''},routes_complete:{external:'unknown',internal:'unknown',local:'unknown',user_action:'unknown'},routes:[],components:[],business:{confirmed_by:'',confirmed_at:'',evidence:[]},evidence:[]})
const calls=[['unknown','Not confirmed'],['called','Called'],['not_called','No call observed']]
const evidenceKinds=['network','configuration','runtime','build','business','vendor'].map(k=>[k,title(k)])
const controlKinds=['waf','firewall','segmentation','authentication','sandbox','configuration','other'].map(k=>[k,k==='waf'?'WAF':title(k)])
const ids='ids',date='date'
const shapes={
 evidence:{name:'Evidence',make:n=>({id:'evidence-'+n,kind:'network',source:'',accepted:null,reason:''}),fields:[['id','ID'],['kind','Kind',evidenceKinds],['source','Source'],['scope','Scope'],['observed','Observed',date],['expires','Valid until',date],['version','Product version'],['build','Build digest','text','sha256:…'],['sha256','File SHA-256'],['accepted','Your decision',[['','Not decided'],['true','Accepted'],['false','Rejected']]],['reason','Reason']]},
 components:{name:'Component setting',make:()=>({component:'',evidence:[]}),fields:[['component','Component','text','Name or package URL'],['cves','CVEs',ids],['present','Included in the build',answers],['code_present','Affected code in the build',answers],['feature','Affected feature'],['feature_enabled','Feature is on',answers],['loaded','Loaded at run time',answers],['code_path','Affected function',calls],['observation.start','Observed from',date],['observation.end','Observed to',date],['observation.complete','Observation covers every case',answers],['patched','Patch is in this build',answers],['evidence','Evidence IDs',ids]]},
 routes:{name:'Route',make:n=>({id:'route-'+n,origin:'external',controls:[],evidence:[]}),fields:[['id','ID'],['origin','Origin',Object.entries(origins)],['kind','Type',[['direct','Direct'],['indirect','Through another service']]],['zone','Network zone'],['entry','Entry point'],['service','Service'],['component','Component'],['cves','CVEs',ids],['allowed','Route is open',answers],['authentication','Account needed',[['unknown','Not confirmed'],['none','No'],['required','Yes']]],['function','Affected function'],['code_path','Function is called',calls],['input_control','Sender controls the input',answers],['evidence','Evidence IDs',ids]]},
 controls:{name:'Control',make:()=>({kind:'waf',effective:'unknown',evidence:[]}),fields:[['kind','Control',controlKinds],['target','Applies to'],['effective','Shown to work',answers],['evidence','Evidence IDs',ids]]}}
const example={format:'patchtriage-deployment/1',environment:'production',product:{purl:'pkg:oci/example-shop@2.0.0',digest:'sha256:'+'0'.repeat(64)},routes_complete:{external:'yes',internal:'unknown',local:'unknown',user_action:'unknown'},
 routes:[{id:'public-upload',origin:'external',zone:'internet',entry:'POST /upload',service:'web',component:'example-parser',cves:['CVE-2026-0001'],allowed:'yes',authentication:'none',function:'parse',code_path:'called',input_control:'yes',controls:[{kind:'waf',target:'/upload',effective:'unknown'}],evidence:['gateway-rules']}],
 components:[{component:'example-parser',cves:['CVE-2026-0001'],present:'yes',feature:'Upload preview',feature_enabled:'yes',evidence:['gateway-rules']}],
 evidence:[{id:'gateway-rules',kind:'network',source:'Gateway rule export, ticket 42',observed:'2026-01-01',build:'sha256:'+'0'.repeat(64),accepted:true,reason:'Compared with the running rules'}]}
function fieldsOf(parent,item,fields){
 const grid=el(parent,'div',null,'fields')
 for(const [path,label,type='text',hint=''] of fields){
  const keys=path.split('.'),last=keys.pop(),get=()=>keys.reduce((o,k)=>o?.[k],item)?.[last],set=v=>{keys.reduce((o,k)=>o[k]??={},item)[last]=v}
  if(Array.isArray(type))choice(grid,label,type,String(get()??type[0][0]),v=>set(path==='accepted'?{'':null,true:true,false:false}[v]:v))
  else if(type===ids)field(grid,label,(get()||[]).join(', '),v=>set(v.split(/[\s,]+/).filter(Boolean)),{placeholder:path==='cves'?'CVE-…, needed for functions':'evidence-1, …',max:2000})
  else field(grid,label,type===date?(get()||'').slice(0,10):get(),v=>set(v),{type,placeholder:hint})
 }
}
function listOf(parent,owner,key,redraw){
 const shape=shapes[key],items=owner[key]??=[]
 items.forEach((item,i)=>{
  const box=el(parent,'div',null,'note');el(box,'strong',shape.name+' '+(i+1));fieldsOf(box,item,shape.fields)
  if(key==='routes')listOf(box,item,'controls',redraw)
  button(box,'Remove '+shape.name.toLowerCase(),()=>{items.splice(i,1);redraw()},{kind:'small'})
 })
 button(parent,'Add '+shape.name.toLowerCase(),()=>{items.push(shape.make(items.length+1));redraw()},{kind:'small'})
}
function assetDetails(d){
 const head=el(root,'div',null,'page-header');el(head,'h1',d.name);el(head,'span',d.revision?'Revision '+d.revision+' · '+stamp(d.at):'Not recorded','quiet')
 let record=d.record?structuredClone(d.record):emptyRecord()
 const problem=alerts(root),body=el(root,'div')
 const redraw=()=>{
  body.replaceChildren()
  const top=panel(body,'Product and build',{scope:d.product.source?'From the '+d.product.source:'Not in the SBOM'})
  el(top,'p','A VEX document applies only to exactly this product, version and build. '+(d.sbom?.purl||d.sbom?.name?'The SBOM names '+buildName(d.sbom)+'.':'The SBOM names no product.'),'quiet')
  if(d.product.clash.length)el(top,'p','These details and the SBOM name different products: '+d.product.clash.join(', ')+'.','notice')
  fieldsOf(top,record,[['product.purl','Product package URL','text','pkg:oci/name@version'],['product.version','Product version'],['product.digest','Build digest','text','sha256:…'],['environment','Environment',['unknown','production','staging','test','development'].map(k=>[k,k==='unknown'?'Not confirmed':title(k)])]])
  const parts=panel(body,'Components and settings');el(parts,'p','Leave a value as not confirmed unless you checked it. "No" is an explicit answer and needs evidence.','quiet')
  if(d.packages.length)el(parts,'p','Components with findings: '+d.packages.slice(0,20).map(p=>p[1]||p[0]).join(', '),'quiet');listOf(parts,record,'components',redraw)
  const ways=panel(body,'Routes');el(ways,'p','One entry per way in. Say below when every route of an origin is listed.','quiet');listOf(ways,record,'routes',redraw)
  record.routes_complete??={};fieldsOf(ways,record,Object.entries(origins).map(([k,name])=>['routes_complete.'+k,'All routes listed: '+name.toLowerCase(),answers]))
  const proof=panel(body,'Evidence');listOf(proof,record,'evidence',redraw)
  const who=panel(body,'Business context');el(who,'p','Mission and safety impact are set in Assets. Record here who confirmed them.','quiet');fieldsOf(who,record,[['business.confirmed_by','Confirmed by'],['business.confirmed_at','Confirmed on',date],['business.evidence','Evidence IDs',ids]])
 }
 redraw()
 const bar=el(root,'div',null,'row save-bar')
 button(bar,'Save details',async()=>{const r=await act({action:'deployment',target:d.id,seen:d.revision,data:record},problem);if(r){notify('Saved as revision '+r.revision+'. Only findings of this asset are assessed again.');refresh()}else problem.scrollIntoView({block:'center'})},{kind:'primary'})
 pickFile(bar,'Import JSON',async text=>{const r=await act({action:'deployment',target:d.id,check:true,data:text},problem);if(r){record={...emptyRecord(),...JSON.parse(text)};redraw();notify('Loaded. Check the values, then save.')}})
 button(bar,'Export JSON',()=>saveFile('asset-details.json',JSON.stringify(record,null,2),'application/json'));button(bar,'Download an example',()=>saveFile('asset-details-example.json',JSON.stringify(example,null,2),'application/json'))
 if(!d.findings.length)return
 findingTable(panel(root,'Findings of this asset',{scope:fmt(d.findings.length),cls:'list'}),d.findings.sort(byPriority).slice(0,50),true)
}

/* Settings: organization policy --------------------------------------------- */
let policyDraft=null
function policyCard(data){
 const p=data.profile,classes=data.settings.classes;if(!p||!classes)return
 if(policyDraft?.version!==p.version)policyDraft={version:p.version,classes:structuredClone(p.classes),by:''}
 const draft=policyDraft,box=panel(root,'Organization settings',{scope:p.version?'Version '+p.version+' · '+p.by:'Built-in criteria',cls:'list'})
 el(box,'p','Change how much attention a class gets inside one SSVC decision, and how soon to review it. The SSVC decision never changes. Known exploitation stays at Act first, a public exploit is never on Watch, and an unconfirmed exposure never lowers a finding.','quiet')
 const set=(key,name,value)=>{const c={...draft.classes[key]};if(value==='')delete c[name];else c[name]=value;if(Object.keys(c).length)draft.classes[key]=c;else delete draft.classes[key]}
 table(box,['Vulnerability class','Attention','Review within (days)'],Object.entries(classes),([key,label],[name,focus,days])=>{
  el(name,'span',label);select(focus,[['','Built-in'],['first','Act first'],['normal','Standard'],['watch','Watch']],'Attention for '+label,draft.classes[key]?.focus||'',v=>set(key,'focus',v))
  const i=el(days,'input');i.type='number';i.min=1;i.max=365;i.value=draft.classes[key]?.review_days??'';i.placeholder='None';i.setAttribute('aria-label','Review days for '+label);i.oninput=()=>set(key,'review_days',i.value===''?'':Number(i.value))
 }).className='policy'
 const form=el(box,'form',null,'row reopen'),problem=alerts(box),out=el(box,'div');field(form,'Changed by',draft.by,v=>draft.by=v,{required:true,max:100})
 button(form,'Preview',async()=>{
  const r=await act({action:'policy',check:true,classes:draft.classes},problem);out.replaceChildren();if(!r)return
  el(out,'p',r.changes.length?plural(r.changes.length,'finding')+' would change. Every SSVC decision stays the same.':'No current finding would change.')
  if(r.changes.length)table(out,['Vulnerability','Asset','Decision','Attention','Review days'],r.changes.slice(0,50),(c,[id,asset,decision,focus,days])=>{idButton(id,c.cve,()=>openFinding(c));el(asset,'span',c.target);decisionBadge(decision,c.decision);el(focus,'span',c.before+' → '+c.after);el(days,'span',c.days.map(v=>v??'None').join(' → '))})
 })
 const save=button(form,'Save settings',null,{kind:'primary'});save.type='submit';save.onclick=null
 form.onsubmit=async e=>{e.preventDefault();const r=await act({action:'policy',classes:draft.classes,by:draft.by,seen:p.version},problem);if(r){notify('Saved as version '+r.version+'.');refresh()}}
}
