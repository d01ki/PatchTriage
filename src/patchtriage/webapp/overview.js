// Overview: public observations on top, this workspace's SSVC results below.
let range=1, chartDays=30
const ranges=[[1,'Last 24 hours'],[7,'Last 7 days'],[30,'Last 30 days'],[90,'Last 90 days']]

// "Not collected", "failed" and "zero" are different answers.
function feedState(run,disabled){
 if(disabled)return {text:'Collector off'}
 if(run?.progress&&!run.success)return {text:'Syncing'+share(run.progress)}
 if(!run||!run.success)return run&&run.state!=='pending'&&run.state?{text:'Sync failed',bad:true}:{text:'Not synced yet'}
 if(run.state!=='ok')return {text:'Sync failed · cached',bad:true}
 return run.stale?{text:'Out of date',bad:true}:{text:''}
}
function metric(parent,{title,symbol,tone,value,trend,state,note,open}){
 const box=el(parent,'button',null,'metric-card tone-'+tone)
 box.type='button';box.title=note;box.onclick=open
 icon(el(box,'span',null,'metric-tile'),symbol,28)
 const text=el(box,'span',null,'metric-text')
 el(text,'span',title,'metric-title')
 el(text,'span',fmt(value),'metric-value num')
 const side=el(box,'span',null,'metric-side')
 if(state.text)el(side,'span',state.text,'metric-state'+(state.bad?' bad':''))
 if(trend.filter(v=>v!=null).length>1)sparkline(side,trend,'var(--tone)')
}
function metrics(data){
 const cards=el(root,'div',null,'metrics'),s=data.series
 const window=name=>s[name].slice(-range)
 const sum=name=>{const seen=window(name).filter(v=>v!=null);return seen.length?seen.reduce((a,b)=>a+b,0):null}
 const latest=name=>s[name].slice(-Math.max(2,range)).filter(v=>v!=null).pop()
 // One day is a single value, so the line keeps two weeks of context.
 const trend=name=>s[name].slice(-Math.max(14,range))
 const period=ranges.find(([n])=>n===range)[1].toLowerCase()
 const partial=(state,name)=>{
  const seen=window(name).filter(v=>v!=null).length
  return state.text||range===1||seen===range?state:{text:seen+' of '+range+' days'}
 }
 const intel=source=>()=>{filters.q='';filters.source=source;filters.page=0;navigate('Intelligence')}
 metric(cards,{title:'New CVEs',symbol:'shield',tone:'purple',value:range===1?s.recent.published:sum('published'),trend:trend('published'),
  state:partial(feedState(data.runs.nvd),'published'),open:intel('nvd'),note:'CVEs published by NVD, '+period+'. Line: daily totals (JST).'})
 metric(cards,{title:'KEV additions',symbol:'alert',tone:'red',value:range===1?s.recent.kev:sum('kev'),trend:trend('kev'),
  state:feedState(data.runs.kev),open:intel('kev'),
  note:'Added to the CISA Known Exploited Vulnerabilities catalog, '+period+(range===1?'. CISA publishes dates only, so yesterday and today are included.':'.')+(data.verified?'':' The 08:00 JST catalog check is still pending.')})
 metric(cards,{title:'Public PoCs',symbol:'code',tone:'orange',value:range===1?s.recent.poc:sum('poc'),trend:trend('poc'),
  state:partial(feedState(data.runs.nvd),'poc'),open:intel('poc'),note:'CVEs whose first public PoC reference (NVD, Exploit-DB) appeared, '+period+'.'})
 metric(cards,{title:'Trending on X',symbol:'x',tone:'blue',value:data.settings.x?latest('x'):null,trend:data.settings.x?trend('x'):[],
  state:data.settings.x&&s.partial&&!feedState(data.runs.x).text?{text:'Partial sample'}:feedState(data.runs.x,!data.settings.x),
  open:data.settings.x?intel('x'):()=>navigate('Settings'),note:'CVEs with more posts than in the preceding 24 hours, latest check. A popularity signal only; it never changes a decision.'})
}
function activity(parent,data){
 const box=panel(parent,null,{cls:'activity'}),top=el(box,'div',null,'panel-head'),s=data.series
 el(top,'h2','Vulnerability activity')
 select(top,[[7,'7 days'],[30,'30 days'],[90,'90 days']],'Chart period',chartDays,v=>{chartDays=Number(v);render(data)})
 const series=[{label:'Published',color:'var(--purple)',fill:.24,values:s.published.slice(-chartDays)},
  {label:'Public PoC',color:'var(--teal)',fill:.14,values:s.poc.slice(-chartDays)}]
 const missing=series[0].values.filter(v=>v==null).length
 if(missing===chartDays){
  const state=feedState(data.runs.nvd)
  emptyState(box,state.bad?'offline':'inbox',state.bad?'NVD synchronization failed':data.runs.nvd?.progress?'First NVD synchronization in progress':'Waiting for the first NVD synchronization',
   'The chart appears after the first successful collection.',[['Check collectors',()=>navigate('Settings')]])
  return
 }
 lineChart(box,{dates:s.dates.slice(-chartDays),series,label:'Published CVEs and new public PoCs per day'})
 const legend=el(box,'div',null,'legend')
 for(const item of series)dotLabel(legend,item.label,item.color)
 const first=series[0].values.findIndex(v=>v!=null)
 if(first>0)el(legend,'span','Collected since '+dayLabel(s.dates.slice(-chartDays)[first]),'quiet')
}
function decisions(parent,data,latest){
 const out=data.decisions.filter(r=>r.latest&&r.excluded).length
 const box=panel(parent,'SSVC decisions',{scope:'My assets'+(out?' · '+fmt(out)+' excluded':''),cls:'decisions'})
 donut(box,{total:latest.length,caption:latest.length===1?'Finding':'Findings',
  parts:priorities.map((label,i)=>({label,color:palette[i],count:latest.filter(r=>r.decision===label).length})),
  open:label=>openTriage({decision:label})})
}
function reviewBar(data,latest){
 const count=latest.filter(r=>r.review).length+rechecks(data).length
 const bar=el(root,'button',null,'review-bar'+(count?'':' clear'));bar.type='button'
 bar.onclick=()=>openTriage({review:'review'})
 icon(bar,'flag',22)
 el(bar,'span',count?fmt(count)+(count===1?' needs review':' need review'):latest.length?'No findings need review':'No findings to review yet')
 icon(bar,'arrow',22)
}
function visibleRows(box){
 // Four rows as designed; taller screens use the space that is left.
 const top=box.getBoundingClientRect?.().top
 if(!top)return 4
 const room=window.innerHeight-top-($('#monitor').scrollTop||0)-62 // table header and padding
 return Math.max(4,Math.min(12,Math.floor(room/41)))
}
function queue(data,latest){
 const box=panel(root,null,{cls:'queue'}),head=el(box,'div',null,'panel-head')
 el(head,'h2','Priority queue')
 button(head,'View all',()=>openTriage({}),{trailing:'arrow',kind:'link'})
 if(!latest.length){
  const demo=data.assets.some(a=>a.demo),ready=data.assets.some(a=>!a.demo)
  emptyState(box,'inbox',ready?'Run triage to fill the queue':'Add your first asset',
   demo?'The offline demo keeps its results in Assets. Add an SBOM of your own to monitor it here.':
   'Upload an SBOM or scan. Public intelligence above is collected without one.',
   [[demo&&!ready?'Open demo results':'Open Assets',()=>navigate('Assets')]].concat(data.assets.length?[]:[['Run the offline demo',()=>$('#demo').click()]]))
  return
 }
 const anchor=el(box,'div'),rows=latest.slice(0,visibleRows(anchor))
 findingTable(box,rows)
}
function findingTable(parent,rows,wide=false){
 const columns=['Vulnerability','Product',...(wide?['Asset']:[]),'Evidence','Reachability','SSVC decision',...(wide?['Status']:[])]
 table(parent,columns,rows,(row,cells)=>{
  const next=()=>cells.shift()
  const id=next();idButton(id,row.cve,()=>openFinding(row))
  if(wide&&row.policy&&row.policy.class!=='unknown')el(id,'small',row.policy.class_label,'class-name')
  const product=next();el(product,'span',row.package);if(wide)el(product,'span',row.version,'quiet')
  if(wide)el(next(),'span',row.target)
  const signals=next();evidence(signals,row);discovery(signals,row)
  const way=next(),seen=row.reach==='unknown'&&row.reachability?.overall||row.reach;dotLabel(way,...(seen===row.reach?reaches:verdicts)[seen])
  const decision=next();decisionBadge(decision,row.decision);focusBadge(decision,row.policy)
  if(wide){const s=next();if(row.excluded)badge(s,'Excluded','purple');if(row.overdue)badge(s,'Overdue','red');row.review?badge(s,'Needs review','orange'):el(s,'span','Confirmed','quiet');suggestionBadge(s,row)}
 },openFinding).className='findings'
}
function overview(data,latest){
 const tools=pageHeader('Overview',data)
 el(tools,'i',null,'divider')
 select(tools,ranges,'Date range',range,v=>{range=Number(v);render(data)},'calendar')
 button(tools,'Run triage',runTriage,{symbol:'play',kind:'primary run'})
 firstSync(data)
 sectionTitle(root,'Threat intelligence','Global')
 metrics(data)
 const charts=el(root,'div',null,'charts')
 activity(charts,data);decisions(charts,data,latest)
 reviewBar(data,latest)
 queue(data,latest)
}
