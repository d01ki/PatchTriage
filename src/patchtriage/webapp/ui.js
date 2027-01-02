// Reusable components. Remote text is only ever assigned as a text node, and
// SVG is built from numbers, so feed content cannot inject markup.
const $=s=>document.querySelector(s)
function el(parent,tag,text,cls){
 const n=document.createElement(tag)
 if(text!=null)n.textContent=text
 if(cls)n.className=cls
 parent.append(n)
 return n
}
function svgNode(parent,type,attrs={}){
 const n=document.createElementNS('http://www.w3.org/2000/svg',type)
 for(const [k,v] of Object.entries(attrs))n.setAttribute(k,v)
 parent.append(n)
 return n
}
function icon(parent,key,size=20){
 const svg=svgNode(parent,'svg',{viewBox:'0 0 24 24',width:size,height:size,fill:'none',stroke:'currentColor',
  'stroke-linecap':'round','stroke-linejoin':'round','stroke-width':1.75,'aria-hidden':true,class:'icon'})
 for(const [type,attrs] of icons[key])svgNode(svg,type,attrs)
 return svg
}
function button(parent,label,fn,{symbol,trailing,kind=''}={}){
 const b=el(parent,'button',null,('btn '+kind).trim())
 b.type='button';b.onclick=fn
 if(symbol)icon(b,symbol,18)
 if(label)el(b,'span',label)
 if(trailing)icon(b,trailing,18)
 return b
}
function select(parent,values,title,value,fn,symbol){
 const box=el(parent,'label',null,'select')
 if(symbol)icon(box,symbol,20)
 const s=el(box,'select')
 s.setAttribute('aria-label',title)
 for(const [v,t] of values)el(s,'option',t).value=v
 icon(box,'down',18)
 s.value=value
 s.onchange=()=>fn(s.value)
 return s
}
function link(parent,url,label){
 // Feed data is untrusted: anything except an absolute web URL stays text.
 if(!/^https?:\/\//i.test(url||''))return el(parent,'span',label||url)
 const a=el(parent,'a',null,'external')
 el(a,'span',label||url)
 a.href=url;a.target='_blank';a.rel='noopener noreferrer'
 icon(a,'external',14)
 return a
}
const fmt=n=>n==null?'—':n.toLocaleString('en-US')
const plural=(n,one,many=one+'s')=>fmt(n)+' '+(n===1?one:many)
// The year appears only when it is not the current one.
const fullDate=d=>dayLabel(d)+(d.slice(0,4)===String(new Date().getUTCFullYear())?'':', '+d.slice(0,4))
const dayLabel=d=>new Date(d+'T00:00:00Z').toLocaleDateString('en-US',{month:'short',day:'numeric',timeZone:'UTC'})
const stamp=d=>d?new Date(d).toLocaleString('en-US',{timeZone:'Asia/Tokyo',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',hour12:false})+' JST':'Never'
function until(d){
 const minutes=Math.round((new Date(d)-Date.now())/60000)
 return minutes<1?'due now':minutes<60?'in '+minutes+' min':'in '+Math.round(minutes/60)+' h'
}
const share=p=>p[1]?' '+Math.round(100*p[0]/p[1])+'%':''
function ago(d){
 const minutes=Math.max(0,Math.round((Date.now()-new Date(d))/60000))
 if(minutes<1)return 'just now'
 if(minutes<60)return minutes+' min ago'
 if(minutes<1440)return Math.round(minutes/60)+' h ago'
 return plural(Math.round(minutes/1440),'day')+' ago'
}

// Fixed vocabulary shared by badges, dots, charts and filters.
const priorities=['Immediate','Out-of-Cycle','Scheduled','Defer']
const palette=['var(--red)','var(--amber)','var(--blue)','var(--grey)']
const reaches={reachable:['Confirmed','var(--red)'],possible:['Possible','var(--amber)'],unknown:['Unknown','var(--grey)'],unreachable:['Unreachable','var(--green)']}
function badge(parent,text,tone=''){return el(parent,'span',text,('badge '+tone).trim())}
function decisionBadge(parent,decision){return badge(parent,decision,'level-'+priorities.indexOf(decision))}
// Order inside one SSVC decision. See policy.py for the criteria.
const focusOrder=['first','normal','watch']
function focusBadge(parent,policy){
 if(policy&&policy.focus!=='normal')badge(parent,policy.focus_label,policy.focus==='first'?'purple':'').title=policy.reason
}
function dotLabel(parent,label,color){
 const item=el(parent,'div',null,'dot-label')
 el(item,'i').style.background=color
 el(item,'span',label)
 return item
}
function evidence(parent,row){
 if(row.kev)badge(parent,'KEV','red')
 if(row.poc)badge(parent,'PoC','blue')
 if(!row.kev&&!row.poc)el(parent,'span','None found','quiet')
}

// Added between triage runs. The scan report of the asset does not list it yet.
function discovery(parent,row){
 if(row.discovered)badge(parent,'SBOM check','purple').title='Added by the SBOM check on '+stamp(row.discovered)+', not by a triage run.'
}

// A checked AI suggestion waits for the analyst. It has no effect until confirmed.
function suggestionBadge(parent,row){
 if(row.suggested)badge(parent,'AI note','blue').title='Open the finding to check the quoted evidence.'
}

function panel(parent,title,{scope,cls=''}={}){
 const box=el(parent,'article',null,('panel '+cls).trim())
 if(title)sectionTitle(box,title,scope)
 return box
}
function sectionTitle(parent,title,scope){
 const head=el(parent,'div',null,'section-title')
 el(head,'h2',title)
 if(scope)el(head,'span',scope,'scope')
 return head
}
function pageHeader(title,data,{runs=true}={}){
 const head=el(root,'div',null,'page-header')
 el(head,'h1',title)
 const tools=el(head,'div',null,'tools')
 if(runs&&data)syncStatus(tools,data)
 return tools
}
// The first NVD run takes minutes. Say so, because the lists fill up meanwhile.
function firstSync(data){
 const run=data.runs.nvd
 if(!run?.progress||run.success)return
 const box=el(root,'div',null,'sync-note');box.setAttribute('role','status')
 icon(box,'refresh',18)
 el(box,'span','First synchronization'+share(run.progress)+'. Results appear as they arrive and are kept for the next start.')
 if(!data.settings.nvd)button(box,'Speed it up with a free NVD key',()=>navigate('Settings'),{kind:'link'})
}
function syncStatus(parent,data){
 const active=Object.values(data.runs).filter(r=>r.interval_minutes)
 const bad=active.filter(r=>r.state!=='ok'||r.stale)
 const last=active.map(r=>r.success).filter(Boolean).sort().pop()
 const b=button(parent,'',refresh,{kind:'sync '+(!last?'none':bad.length?'partial':'good')})
 const mark=el(b,'i',null,'mark');svgNode(svgNode(mark,'svg',{viewBox:'0 0 24 24',width:14,height:14,fill:'none',stroke:'currentColor','stroke-width':3.4,'stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':true}),'path',{d:!last||bad.length?'M12 5v8M12 18h.01':'M5 12.5l4.5 4.5L19 7.5'})
 el(b,'span',last?'Synced '+ago(last):'Not synced yet')
 b.title=(last?'Last synchronized '+stamp(last)+'. ':'')+
  (bad.length?'Needs attention: '+bad.map(r=>r.source.toUpperCase()).join(', ')+'. ':'All collectors are up to date. ')+'Select to refresh.'
 return b
}
function table(parent,columns,rows,draw,open){
 const t=el(el(parent,'div',null,'table-wrap'),'table'),hr=el(el(t,'thead'),'tr')
 for(const c of columns)c?el(hr,'th',c):el(el(hr,'th'),'span','Actions','sr')
 if(open)el(el(hr,'th'),'span','Open','sr')
 const body=el(t,'tbody')
 for(const row of rows){
  const tr=el(body,'tr'),cells=columns.map(()=>el(tr,'td'))
  draw(row,cells)
  if(open){
   tr.onclick=()=>open(row);tr.className='clickable'
   icon(el(tr,'td',null,'go'),'right',20)
  }
 }
 return t
}
function idButton(parent,text,fn){
 // Identifiers are monospaced; asset and package names are not.
 const b=el(parent,'button',text,/^(CVE|GHSA|OSV)-/i.test(text)?'id-link cve':'id-link')
 b.type='button'
 b.onclick=e=>{e.stopPropagation?.();fn()}
 return b
}
function emptyState(parent,symbol,title,description,actions=[]){
 const box=el(parent,'div',null,'empty-state')
 icon(el(box,'div',null,'empty-icon'),symbol,24)
 el(box,'h3',title)
 el(box,'p',description)
 const row=el(box,'div',null,'row')
 actions.forEach(([label,fn],i)=>button(row,label,fn,{kind:i?'':'primary'}))
 return box
}
function skeleton(parent){
 const box=el(parent,'div',null,'skeleton')
 box.setAttribute('aria-hidden','true')
 for(const cls of ['title','cards','block','block'])el(box,'div',null,cls)
}
function pager(parent,page,size,total,go){
 if(total<=size)return
 const row=el(parent,'div',null,'pager')
 el(row,'span',fmt(page*size+1)+'–'+fmt(Math.min(total,(page+1)*size))+' of '+fmt(total))
 button(row,'Previous',()=>go(page-1),{symbol:'left'}).disabled=!page
 button(row,'Next',()=>go(page+1),{trailing:'right'}).disabled=(page+1)*size>=total
}

// Chart geometry. A null value breaks the line: not collected is never zero.
function points(values,w,h,max){
 return values.map((v,i)=>v==null?null:[i*w/Math.max(1,values.length-1),h-v*h/max])
}
function line(svg,coords,color,{fill,height,width,openEnd=false}){
 const segments=[[]]
 for(const p of coords)p?segments[segments.length-1].push(p):segments.push([])
 const stroke={stroke:color,fill:'none','stroke-width':width,'stroke-linejoin':'round','stroke-linecap':'round','vector-effect':'non-scaling-stroke'}
 const d=list=>'M'+list.map(p=>p.map(n=>Math.round(n*100)/100).join(',')).join('L')
 for(const segment of segments){
  if(!segment.length)continue
  if(fill)svgNode(svg,'path',{d:d(segment)+'V'+height+'H'+segment[0][0]+'Z',fill})
  // Today is still being collected, so its segment is dashed.
  const last=openEnd&&segment[segment.length-1]===coords[coords.length-1]&&segment.length>1
  svgNode(svg,'path',{d:d(last?segment.slice(0,-1):segment),...stroke})
  if(last)svgNode(svg,'path',{d:d(segment.slice(-2)),...stroke,'stroke-dasharray':'4 5'})
 }
}
let gradients=0
function areaFill(svg,color,top,bottom=.02){
 const id='area'+(++gradients)
 const g=svgNode(svgNode(svg,'defs'),'linearGradient',{id,x1:0,y1:0,x2:0,y2:1})
 for(const [offset,opacity] of [[0,top],[1,bottom]])svgNode(g,'stop',{offset,style:'stop-color:'+color,'stop-opacity':opacity})
 return 'url(#'+id+')'
}
function sparkline(parent,values,color){
 const seen=values.filter(v=>v!=null)
 const svg=svgNode(parent,'svg',{viewBox:'0 0 110 44',preserveAspectRatio:'none','aria-hidden':true,class:'spark'})
 const low=Math.min(...seen),span=Math.max(1,Math.max(...seen)-low)
 line(svg,points(values.map(v=>v==null?null:v-low+span*.12),110,40,span*1.12).map(p=>p&&[p[0],p[1]+3]),
  color,{fill:areaFill(svg,color,.2),height:44,width:2})
}
function niceScale(max){
 const base=10**Math.floor(Math.log10(Math.max(1,max)/5))
 const step=Math.max(1,[1,2,2.5,5,10].map(v=>v*base).find(v=>v*5>=max&&(v*base>=1||Number.isInteger(v))))
 const whole=Math.ceil(step),count=Math.max(4,Math.floor(max/whole)+1)
 return {step:whole,count,top:whole*count}
}
function lineChart(parent,{dates,series,label}){
 const n=dates.length,graph=el(parent,'div',null,'plot')
 const all=series.flatMap(s=>s.values).filter(v=>v!=null)
 const scale=niceScale(Math.max(1,...all))
 if(scale.top>=1000)graph.className='plot wide'
 for(let i=0;i<=scale.count;i++){
  const grid=el(graph,'div',null,'gridline')
  grid.style.top=100-i*100/scale.count+'%'
  el(grid,'span',fmt(scale.step*i))
 }
 // Count back from today so labels stay evenly spaced for every period.
 const every=Math.ceil(n/10)
 for(let index=n-1;index>=0;index-=every){
  const tick=el(graph,'div',dayLabel(dates[index]),(n-1-index)/every%2?'tick minor':'tick')
  tick.style.left=index*100/(n-1)+'%'
 }
 const svg=svgNode(graph,'svg',{viewBox:'0 0 600 180',preserveAspectRatio:'none',role:'img','aria-label':label})
 for(const s of series)line(svg,points(s.values,600,180,scale.top),s.color,{fill:areaFill(svg,s.color,s.fill),height:180,width:2.5,openEnd:true})
 const guide=el(graph,'div',null,'guide');guide.hidden=true
 const dots=series.map(s=>{
  const dot=el(graph,'i',null,'end-dot');dot.style.background=s.color
  return dot
 })
 const latest=series.map(s=>s.values.reduce((last,v,i)=>v==null?last:i,-1))
 function place(k,index){
  const v=series[k].values[index]
  dots[k].hidden=v==null||index<0
  if(dots[k].hidden)return
  dots[k].style.left=index*100/(n-1)+'%'
  dots[k].style.top=100-v*100/scale.top+'%'
 }
 const tip=el(graph,'div',null,'tooltip');tip.hidden=true
 tip.setAttribute('role','status')
 function show(index){
  tip.hidden=guide.hidden=false
  guide.style.left=index*100/(n-1)+'%'
  tip.style.left=Math.min(86,Math.max(14,100*index/(n-1)))+'%'
  tip.replaceChildren()
  el(tip,'strong',dayLabel(dates[index])+(index===n-1?' · today so far':''))
  series.forEach((s,k)=>{
   const row=dotLabel(tip,s.label,s.color)
   el(row,'b',s.values[index]==null?'Not collected':fmt(s.values[index]))
   place(k,index)
  })
 }
 function rest(){tip.hidden=guide.hidden=true;series.forEach((_,k)=>place(k,latest[k]))}
 rest()
 graph.onpointermove=e=>{const box=graph.getBoundingClientRect();show(Math.max(0,Math.min(n-1,Math.round((e.clientX-box.left)*(n-1)/box.width))))}
 graph.onpointerleave=rest
 graph.tabIndex=0
 graph.setAttribute('aria-label',label+'. Use the arrow keys to read daily values.')
 let cursor=n-1
 graph.onfocus=()=>show(cursor)
 graph.onblur=rest
 graph.onkeydown=e=>{
  const move={ArrowLeft:-1,ArrowRight:1}[e.key]
  if(!move)return
  e.preventDefault();cursor=Math.max(0,Math.min(n-1,cursor+move));show(cursor)
 }
}
function donut(parent,{parts,total,caption,open}){
 const body=el(parent,'div',null,'ring-body'),ring=el(body,'div',null,'ring')
 const svg=svgNode(ring,'svg',{viewBox:'0 0 200 200',role:'img','aria-label':parts.map(p=>p.label+' '+p.count).join(', ')})
 const circle={cx:100,cy:100,r:82.5,fill:'none','stroke-width':33,pathLength:100}
 svgNode(svg,'circle',{...circle,style:'stroke:var(--line-soft)'})
 const key=el(body,'div',null,'ring-key')
 let offset=0
 for(const p of parts){
  const share=total?100*p.count/total:0
  if(p.count)svgNode(svg,'circle',{...circle,style:'stroke:'+p.color,'stroke-dasharray':share+' '+(100-share),'stroke-dashoffset':-offset,transform:'rotate(-90 100 100)'})
  offset+=share
  const row=el(key,'button',null,'ring-row');row.type='button';row.onclick=()=>open(p.label)
  dotLabel(row,p.label,p.color)
  el(row,'span',fmt(p.count),'num')
 }
 const center=el(ring,'div',null,'ring-label')
 el(center,'strong',fmt(total));el(center,'span',caption)
}
