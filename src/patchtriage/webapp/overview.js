// These components draw public observations and the server's latest SSVC results.
// SVG elements are built from geometry only. Remote labels are always text nodes.
const icons = {
 Overview:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
 Intelligence:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2q-9 10 0 20 9-10 0-20',
 Assets:'M3 7l9-5 9 5v10l-9 5-9-5zM3 7l9 5 9-5M12 12v10M7.5 4.5l9 5',
 Triage:'M12 2l8 3v6q0 7-8 11-8-4-8-11V5zM9 12l2 2 4-5',
 'Agent Activity':'M2 12h5L10 3l4 18 3-9h5',
 Settings:'M10 2h4l1 3 2 1 3-.5 2 3.5-2 2v2l2 2-2 3.5-3-.5-2 1-1 3h-4l-1-3-2-1-3 .5L2 15l2-2v-2L2 9l2-3.5L7 6l2-1zM15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0',
 calendar:'M3 5h18v16H3zM3 10h18M7 3v4M17 3v4',
 play:'M6 4l13 8-13 8z', arrow:'M4 12h15m-6-6 6 6-6 6',
 alert:'M12 3L2 20h20zM12 9v4m0 3v.1',
 review:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 7v6m0 4v.1',
 code:'M7 7l-5 5 5 5m10-10 5 5-5 5M14 4l-4 16',
 trend:'M2 17l7-7 4 4 8-9m-7 0h7v7', local:'M2 4h20v13H2zM8 21h8m-4-4v4',
 refresh:'M20 8a9 9 0 1 0 .5 7M20 3v6h-6'
}
function svgNode(parent,type,attrs={}){
 const n=document.createElementNS('http://www.w3.org/2000/svg',type)
 for(const [k,v] of Object.entries(attrs))n.setAttribute(k,v)
 parent.append(n)
 return n
}
function icon(parent,key){
 const svg=svgNode(parent,'svg',{viewBox:'0 0 24 24',width:19,height:19,fill:'none',stroke:'currentColor',
  'stroke-linecap':'round','stroke-linejoin':'round','stroke-width':1.7,'aria-hidden':true})
 svgNode(svg,'path',{d:icons[key]})
 return svg
}
const fmt=n=>n==null?'—':n.toLocaleString('en-US')
const priorities=['Immediate','Out-of-Cycle','Scheduled','Defer']
const palette=['#ed525f','#fa9637','#498af5','#a2acbf']
let days=7, selectedFinding=null
const dayLabel=d=>new Date(d+'T00:00:00Z').toLocaleDateString('en-US',{month:'short',day:'numeric',timeZone:'UTC'})
const stamp=d=>d?new Date(d).toLocaleString('en-US',{timeZone:'Asia/Tokyo',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',hour12:false})+' JST':'Never'
function sideState(data,latest){
 const sources=Object.values(data.runs).filter(r=>r.interval_minutes)
 const active=sources.filter(r=>r.state==='ok'&&!r.stale).length
 const health=$('#health')
 health.className=!active?'offline':active===sources.length?'online':'partial'
 health.textContent=active?'Collectors online':'Collectors offline'
 health.title=active+' of '+sources.length+' collectors up to date'
 $('#collectors').textContent=active+' / '+sources.length+' up to date'
 $('#urgent').textContent=fmt(latest.filter(r=>r.decision==='Immediate').length)
}
function points(values,w,h,max){
 return values.map((v,i)=>v==null?null:[i*w/(values.length-1),h-v*h/max])
}
function line(svg,coords,color,fill,height,width){
 let segment=[]
 function draw(){
  if(!segment.length)return
  const d='M'+segment.map(p=>p.join(',')).join(' L')
  if(fill)svgNode(svg,'path',{d:d+' V'+height+' H'+segment[0][0]+' Z',fill})
  svgNode(svg,'path',{d,stroke:color,fill:'none','stroke-width':width,'stroke-linejoin':'round','stroke-linecap':'round','vector-effect':'non-scaling-stroke'})
  for(const [cx,cy] of segment)if(segment.length===1||coords.length<=7&&width>2)
   svgNode(svg,'circle',{cx,cy,r:3.6,fill:color,stroke:'white','stroke-width':1.4})
  segment=[]
 }
 for(const p of coords)p?segment.push(p):draw()
 draw()
}
function metric(parent,title,symbol,color,values,status,description){
 const box=el(parent,'article',null,'metric-card');box.style.setProperty('--tone',color)
 box.title=description
 const row=el(box,'div',null,'metric-title')
 icon(el(row,'div',null,'symbol'),symbol)
 el(row,'div',title)
 const available=values.filter(v=>v!=null)
 const bottom=el(box,'div',null,'metric-value')
 el(bottom,'div',fmt(available.length?available.reduce((a,b)=>a+b,0):null))
 if(available.length){
  const svg=svgNode(bottom,'svg',{viewBox:'-4 -6 116 44','aria-hidden':true})
  line(svg,points(values,108,32,Math.max(1,...available)),color,null,32,1.9)
 }
 el(box,'small',status||(!available.length?'Not synced':available.length<days?available.length+' of '+days+' days observed':'Last '+days+' days'))
}
function feedStatus(run){
 if(!run||run.state==='pending')return 'Not synced'
 if(run.state!=='ok')return run.success?'Sync failed · cached':'Sync failed'
 return run.stale?'Stale snapshot':''
}
function overviewHeader(data){
 const head=el(root,'div',null,'heading')
 el(head,'h1','Overview')
 const actions=el(head,'div',null,'tools')
 const last=Object.values(data.runs).map(r=>r.success).filter(Boolean).sort().pop()
 const sync=button(actions,'Last synchronized: '+stamp(last),refresh)
 sync.className='sync';icon(sync,'refresh')
 const range=el(actions,'div',null,'range');icon(range,'calendar')
 const picker=select(range,{7:'Last 7 days',30:'Last 30 days',90:'Last 90 days'},'Date range')
 picker.value=days;picker.onchange=()=>{days=Number(picker.value);render(data)}
 const run=button(actions,'Run triage',()=>{
  navigate('Assets')
  const ready=TARGETS.filter(t=>t.source_file)
  if(ready.length&&!$('#runall').disabled)$('#runall').click()
  else if(!TARGETS.length)$('#new-target').click()
  else if(!ready.length)notify('Attach an SBOM or scan to run triage.')
 })
 icon(run,'play');run.className='btn primary run-now'
}
function activityChart(parent,data,dates,published,poc){
 const panel=el(parent,'article',null,'activity-card')
 const top=el(panel,'div',null,'chart-heading')
 el(top,'h2','Vulnerability activity')
 const switches=el(top,'div',null,'switches')
 for(const n of [7,30,90]){
  const b=button(switches,n+'D',()=>{days=n;render(data)})
  b.setAttribute('aria-pressed',n===days)
 }
 const legend=el(panel,'div',null,'legend')
 const lines=[[published,'Published CVEs','#754ce8'],[poc,'Public PoCs','#14b8a6']]
 for(const [,label,color] of lines)dotLabel(legend,label,color)
 const graph=el(panel,'div',null,'plot')
 if(!published.concat(poc).some(v=>v!=null)){
  el(graph,'div','No observations yet. Check collector status in Settings.','no-data');return
 }
 const max=Math.max(1,...published,...poc)
 const base=10**Math.floor(Math.log10(max/4))
 const step=Math.max(1,[1,2,2.5,5,10].map(v=>v*base).find(v=>v*4>=max))
 const ceiling=Math.ceil(step)*4
 for(let i=0;i<=4;i++){
  const grid=el(graph,'div',null,'gridline')
  grid.style.top=i*25+'%';el(grid,'div',fmt(ceiling*(4-i)/4))
 }
 const ticks=days===7?7:6
 for(let i=0;i<ticks;i++){
  const idx=Math.round(i*(days-1)/(ticks-1))
  const tick=el(graph,'div',dayLabel(dates[idx]),'tick')
  tick.style.left=idx*100/(days-1)+'%'
 }
 const svg=svgNode(graph,'svg',{viewBox:'0 0 600 172',preserveAspectRatio:'none',role:'img','aria-label':'Daily published CVEs and newly observed public PoC references'})
 const defs=svgNode(svg,'defs')
 lines.forEach(([values,,color],i)=>{
  const gradient=svgNode(defs,'linearGradient',{id:'area'+i,x1:0,y1:0,x2:0,y2:1})
  for(const [offset,opacity] of [[0,.16],[1,.01]])svgNode(gradient,'stop',{offset,'stop-color':color,'stop-opacity':opacity})
  line(svg,points(values,600,172,ceiling),color,'url(#area'+i+')',172,2.4)
 })
 const tip=el(graph,'div',null,'tooltip');tip.hidden=true
 function show(idx){
  tip.hidden=false;tip.style.left=Math.min(80,Math.max(20,100*idx/(days-1)))+'%'
  tip.textContent=dayLabel(dates[idx])+' · JST\n'+lines.map(([v,l])=>l+'  '+fmt(v[idx])).join('\n')
 }
 graph.onpointermove=e=>{const rect=graph.getBoundingClientRect();show(Math.max(0,Math.min(days-1,Math.round((e.clientX-rect.left)*(days-1)/rect.width))))}
 graph.onpointerleave=()=>{tip.hidden=true}
 graph.tabIndex=0
 let cursor=days-1
 graph.onfocus=()=>show(cursor)
 graph.onblur=graph.onpointerleave
 graph.onkeydown=e=>{if(['ArrowLeft','ArrowRight'].includes(e.key)){e.preventDefault();cursor=Math.max(0,Math.min(days-1,cursor+(e.key==='ArrowLeft'?-1:1)));show(cursor)}}
}
function dotLabel(parent,label,color){
 const item=el(parent,'div',null,'dot-label')
 el(item,'i').style.background=color
 el(item,'div',label)
 return item
}
function donut(parent,latest){
 const box=el(parent,'article',null,'donut-card')
 el(box,'h2','SSVC decisions')
 const body=el(box,'div',null,'ring-body'),ring=el(body,'div',null,'ring')
 const total=latest.length
 const svg=svgNode(ring,'svg',{viewBox:'0 0 200 200',role:'img','aria-label':total+' latest findings'})
 const circle={cx:100,cy:100,r:84,fill:'none','stroke-width':23,pathLength:100}
 if(!total)svgNode(svg,'circle',{...circle,stroke:'#edf0f6'})
 const key=el(body,'div',null,'ring-key')
 let offset=0
 priorities.forEach((label,i)=>{
  const count=latest.filter(r=>r.decision===label).length,share=total?100*count/total:0
  if(count)svgNode(svg,'circle',{...circle,stroke:palette[i],'stroke-dasharray':(share===100?100:share*.987)+' 100','stroke-dashoffset':-offset,transform:'rotate(-90 100 100)'})
  offset+=share
  el(dotLabel(key,label,palette[i]),'div',fmt(count),'quantity')
 })
 const center=el(ring,'div',null,'ring-label')
 el(center,'div',fmt(total));el(center,'small','Findings')
}
function openDecision(row){
 decisionFilter='';reviewFilter='';selectedFinding=row.id;navigate('Triage')
}
function queue(latest){
 const box=el(root,'article',null,'queue')
 const head=el(box,'div',null,'chart-heading')
 el(head,'h2','Priority Queue')
 button(head,'View all →',()=>{reviewFilter='';decisionFilter='';navigate('Triage')})
 const table=el(el(box,'div',null,'table-wrap'),'table')
 const hr=el(el(table,'thead'),'tr')
 for(const title of ['Vulnerability','Product','Evidence','Reachability','SSVC decision',''])el(hr,'th',title)
 const body=el(table,'tbody')
 for(const row of latest.slice(0,8)){
  const tr=el(body,'tr');tr.onclick=()=>openDecision(row)
  const link=button(el(tr,'td'),row.cve,()=>openDecision(row));link.onclick=null
  el(tr,'td',row.package+' '+row.version)
  const evidence=el(tr,'td')
  if(row.kev)tag(evidence,'KEV','hot')
  if(row.poc)tag(evidence,'PoC','warn')
  if(!row.kev&&!row.poc)evidence.textContent='—'
  const reach={reachable:['Reachable','#16af82'],possible:['Potentially reachable','#e5a033'],unreachable:['Unreachable','#8192af'],unknown:['Unknown','#a5acbc']}
  dotLabel(el(tr,'td'),...reach[row.reach])
  tag(el(tr,'td'),row.decision,'level-'+priorities.indexOf(row.decision))
  el(tr,'td','›')
 }
 if(!latest.length){
  const empty=el(box,'div',null,'empty-queue')
  el(empty,'div','No monitored findings yet. Add a target and run triage to populate the queue.')
  button(empty,'Open Assets →',()=>navigate('Assets'))
 }
}
function overview(data,latest){
 overviewHeader(data)
 const series=data.series
 const values=name=>series[name].slice(-days)
 const pub=values('published'),poc=values('poc'),x=values('x')
 el(root,'h2','Threat Intelligence','threat-title')
 const cards=el(root,'div',null,'metrics')
 metric(cards,'New CVEs','Intelligence','#7752eb',pub,feedStatus(data.runs.nvd),'NVD publications in collected records, JST')
 metric(cards,'KEV additions','alert','#ea5262',values('kev'),feedStatus(data.runs.kev)||(!data.verified?'Morning check pending':''),'CISA catalog additions by dateAdded')
 metric(cards,'Public PoCs','code','#f18a30',poc,feedStatus(data.runs.nvd)||feedStatus(data.runs.exploitdb),'Unique CVEs by first observed public PoC reference')
 metric(cards,'Trending on X','trend','#29a9e8',data.settings.x?x:[],!data.settings.x?'Collector disabled':feedStatus(data.runs.x)||(series.partial?'Partial sample':''),'Daily count of CVEs with more posts than the preceding 24 hours')
 const charts=el(root,'div',null,'charts')
 activityChart(charts,data,values('dates'),pub,poc);donut(charts,latest)
 const count=latest.filter(r=>r.review).length
 const bar=button(root,'',()=>{reviewFilter='review';decisionFilter='';navigate('Triage')})
 bar.className='review-bar';icon(bar,'review')
 el(bar,'strong','Needs Review')
 el(bar,'div',fmt(count)+' '+(count===1?'finding requires':'findings require')+' confirmation')
 el(bar,'div','Review findings','review-action');icon(bar,'arrow')
 queue(latest)
}
