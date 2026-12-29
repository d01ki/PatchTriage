"""Local monitor views share the original workspace, brand and design tokens."""
from .page import INDEX_HTML

ROUTES = ("/", "/monitor", "/intelligence", "/assets", "/triage", "/activity", "/settings")

_STYLE = r"""<style>
.topbar{gap:18px;height:auto;flex-wrap:wrap;padding-block:9px}
.topbar nav{display:flex;align-items:center;gap:3px}
.topbar nav button{border:0;background:none;color:var(--mut);font:500 14px var(--ui-font);
 padding:9px 13px;border-radius:24px;white-space:nowrap}
.topbar nav button:hover{background:var(--s2)}
.topbar nav button.active{background:#f0ebff;color:var(--acc);font-weight:600}
.topbar .topactions{flex:none}
#home-link,#workspace-link{display:none}
#monitor{background:#f7f8fc;flex:1;overflow:auto;min-height:0}
#monitor main{max-width:1220px;margin:auto;padding:28px 32px 56px;line-height:1.6;color:var(--ink)}
#monitor h1{font:650 30px/1.25 var(--ui-font);letter-spacing:-.035em;margin:0;color:var(--ink)}
#monitor h2{font:600 19px/1.35 var(--ui-font);margin:26px 0 12px;color:var(--ink)}
#monitor h3{font-size:15px;margin:16px 0 4px}
#monitor p,#monitor small{color:var(--mut);margin:8px 0 15px;overflow-wrap:anywhere}
#monitor :is(article,details,form,.stat){background:var(--s1);border:1px solid var(--line);
 padding:15px 18px;border-radius:16px;margin:9px 0;overflow-wrap:anywhere;box-shadow:0 4px 14px #25154e08}
#monitor details[open]{border-color:var(--line2)}
#monitor summary{cursor:pointer;font-weight:600}
#monitor summary::marker{color:var(--acc)}
#monitor .stats{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin:12px 0}
#monitor .stat{margin:0;display:flex;flex-direction:column;justify-content:space-between}
#monitor .stat small{font-size:13px;margin:0 0 6px}
#monitor .stat b{font-size:26px;letter-spacing:-.03em}
#monitor .outcomes .stat small:before{content:'';display:inline-block;width:8px;height:8px;border-radius:50%;
 margin-right:7px;background:var(--dot,var(--acc))}
.outcomes>:first-child{--dot:var(--c-immediate)}.outcomes>:nth-child(2){--dot:var(--c-outofcycle)}
.outcomes>:nth-child(3){--dot:var(--c-scheduled)}.outcomes>:nth-child(4){--dot:var(--c-defer)}
#monitor span{display:inline-block;border-radius:7px;padding:3px 8px;margin:2px;font:500 12px/1.6 var(--ui-font);
 background:#efebff;color:var(--acc)}
#monitor .warn{background:#fff1d9;color:var(--c-outofcycle)}
#monitor .hot{background:#ffe9ed;color:var(--c-immediate)}
#monitor .good{background:#e2f6ee;color:#14684f}
#monitor .row,#monitor .heading{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
#monitor .heading{justify-content:space-between;margin-bottom:14px}
#monitor .heading h2{margin:0}
#monitor .heading:not(:first-child){margin-top:26px}
#monitor input,#monitor select{background:var(--bg);color:var(--ink);border:1px solid var(--line2);
 border-radius:10px;font:inherit;padding:8px 12px;max-width:100%;min-width:0}
#monitor input{flex:1 1 180px}
#monitor select{width:auto;flex:0 1 auto}
#monitor .placeholder{text-align:center;margin:20px auto;padding:clamp(24px,5vw,64px) 20px}
#monitor .placeholder h2{margin:0 0 10px;font-size:22px}
#monitor .placeholder p{max-width:48ch;margin:0 auto 20px}
#monitor .sources{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(295px,100%),1fr));gap:12px;margin-bottom:16px}
#monitor .sources article{margin:0}
#monitor .sources small{display:block;margin:4px 0 0}
#monitor .sources b{margin-right:8px}
#monitor .sources span{float:right}
#monitor .btn{margin-right:4px}
#monitor .heading .btn{background:var(--bg);border-color:var(--line);color:var(--acc)}
#monitor .heading .btn:hover{background:#f0ebff}
#monitor-status{color:var(--c-outofcycle);text-align:center}
@media(max-width:1050px){
 .topbar{gap:6px;justify-content:space-between}
 .topbar nav{order:3;flex-basis:100%;overflow-x:auto;justify-content:safe center}
 #monitor .stats{grid-template-columns:repeat(3,minmax(0,1fr))}
}
@media(max-width:700px){
 #monitor main{padding:18px 12px}
 #monitor .stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
 #monitor .stat{padding:12px}
 #monitor .stat:last-child{grid-column:1/-1;flex-direction:row;align-items:center}
 #monitor .stat:last-child small{margin:0}
 .topbar nav{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));overflow:visible}
 .topbar nav button{font-size:13px;padding:8px 0}
 .topbar .brand .wordmark{font-size:15px}
}
</style>"""

_VIEWS = r"""<section id="monitor" lang="ja" hidden>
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
function navigate(name){
 if(location.pathname!==routes[name]||location.hash)history.pushState(null,'',routes[name])
 showRoute()
}
function openAsset(id){
 navigate('Assets')
 selectTarget(id)
}
for(const name of Object.keys(routes))button($('nav'),name,()=>navigate(name))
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
  const selected=!landing&&b.textContent===current
  b.className=selected?'active':''
  b.setAttribute('aria-current',selected?'page':'false')
 }
 generation++
 statusBox.textContent=''
 if(assets||landing)return
 $('#monitor').scrollTop=0
 root.replaceChildren()
 refresh()
}
function heading(title,link){
 const row=el(root,'div',null,'heading')
 el(row,link?'h2':'h1',title)
 button(row,link?link+' →':'表示を更新',link?()=>navigate(link):refresh)
}
function emptyView(title,description,link){
 const box=el(root,'article',null,'placeholder')
 el(box,'h2',title)
 el(box,'p',description)
 button(box,link+' →',()=>navigate(link)).className='btn primary'
}
function cards(values,cls=''){
 let box=el(root,'div',null,'stats '+cls)
 for(let [name,val] of Object.entries(values)){let d=el(box,'div',null,'stat');el(d,'small',name);el(d,'b',val)}
}
function tag(parent,text,color){el(parent,'span',text,color)}
function agent(parent,payload,title){
 button(parent,title,async e=>{
  let out=el(parent,'article','調査中…');e.target.disabled=true
  try{let r=await send({action:'research',...payload})
  out.textContent=r.notes.length?'AI の提案 · 未確認':'採用可能な候補なし。予算と履歴を確認してください。'
  for(let n of r.notes)note(out,n)}catch(err){out.textContent=err.message}finally{e.target.disabled=false}
 })
}
function note(box,n){
 el(box,'p',n.field+' · '+n.value+' ('+n.confidence+')')
 el(box,'small','前提 '+n.assumptions+' / 未確認 '+n.missing+' / 根拠 '+n.evidence_ids.join(', '))
}
async function send(payload){
 let r=await fetch('/api/monitor',{method:'POST',headers:{'Content-Type':'application/json','X-PatchTriage':'local'},body:JSON.stringify(payload)})
 if(!r.ok)throw Error('設定・根拠・最新の判定を確認してください。')
 return r.json()
}
function records(data){
 for(const item of data.items){
  let f=item.feeds,d=el(root,'details'),s=el(d,'summary',item.cve+'　'+(f.kev?.product||f.cve?.product||f.github?.alias||'')+' ')
  if(f.kev)tag(s,'KEV '+f.kev.added,'hot')
  if(f.nvd?.poc?.length||f.exploitdb?.poc?.length)tag(s,'PoC 参照','warn')
  if(f.nvd?.cvss!=null)tag(s,'CVSS '+f.nvd.cvss)
  if(f.epss)tag(s,'EPSS '+(100*f.epss.score).toFixed(2)+'%')
  if(f.x)tag(s,'X '+f.x.today+' / 前日比 '+(f.x.today-f.x.previous)+(f.x.partial?' 部分集計':''))
  for(let [name,v] of Object.entries(f)){
   el(d,'h3',name);if(v.names)el(d,'p',v.names.join(' / '));el(d,'p',v.title||v.alias||v.date||'');el(d,'p',v.description)
   for(let url of [v.url,...(v.poc||[])])el(d,'p',url)
   el(d,'small',v.evidence_id)
  }
  for(const prior of item.knowledge||[])el(d,'p','同一製品の過去の配置仮説（版未確認） · '+prior.cve+' / '+prior.placement+' / '+prior.updated+' / '+prior.evidence)
  if(data.settings.agents)agent(d,{cve:item.cve},'製品特性を調査')
 }
 if(!data.items.length)el(root,'p','表示対象なし。取得状態は Settings で確認できます。')
}
let decisionFilter='',reviewFilter=''
function triage(data){
 const filters=el(root,'div',null,'row')
 const decisions=select(filters,{'':'すべての判定',Immediate:'Immediate','Out-of-Cycle':'Out-of-Cycle',Scheduled:'Scheduled',Defer:'Defer'},'判定区分')
 const reviews=select(filters,{'':'すべての確認状態',review:'Needs Review',confirmed:'確認済み'},'確認状態')
 decisions.value=decisionFilter
 reviews.value=reviewFilter
 decisions.onchange=reviews.onchange=()=>{
  decisionFilter=decisions.value
  reviewFilter=reviews.value
  render(data)
 }
 const visible=data.decisions.filter(r=>(!decisionFilter||r.decision===decisionFilter)&&
   (!reviewFilter||r.review===(reviewFilter==='review')))
 if(data.decisions.length&&!visible.length)el(root,'p','条件に一致する判定はありません。')
 for(let r of visible){
  let d=el(root,'details'),s=el(d,'summary',r.target+' · '+r.package+' '+r.version+' · '+r.cve+' ')
  tag(s,r.decision,r.decision==='Immediate'?'hot':'')
  if(r.review)tag(s,'Needs Review','warn')
  if(!r.latest)tag(s,'過去の判定')
  el(d,'p',r.at+'　変更元 '+r.reason.join(', '))
  if(r.previous)el(d,'p','前回 '+r.previous)
  el(d,'b',r.path);el(d,'p','ネットワーク '+r.reach+' / コード経路 '+r.code_path+'　'+r.evidence)
  if(r.withdrawn)el(d,'p','KEV 撤回の可能性。前回の Active を保留中。')
  el(d,'p','要確認 '+r.missing.join(', '));el(d,'small',JSON.stringify(r.refs))
  button(d,'Intelligence →',()=>{q=r.cve;page=0;source='';navigate('Intelligence')})
  button(d,'Assets →',()=>openAsset(r.target_id))
  if(!r.latest)continue
  if(data.settings.agents)agent(d,{id:r.id,cve:r.cve},'一次評価を提案')
  el(d,'p','外部入力が対象機能に届くか？ WAF の有無だけで判断しない。公開範囲の修正は Assets から行う。')
  const form=el(d,'form',null,'row')
  const reach=select(form,{unknown:'不明',possible:'可能性あり',reachable:'到達確認',unreachable:'到達不能を確認'},'到達可能性')
  reach.value=r.reach
  const calls=select(form,{unknown:'コード経路不明',called:'対象関数の呼出確認',not_called:'呼出なしを確認'},'コード上の呼出経路')
  calls.value=r.code_path
  const auto=select(form,{'':'Automatable 変更なし',yes:'自動化可能',no:'自動化不可'},'自動化可否')
  const ev=el(form,'input');ev.placeholder='確認根拠（必須）';ev.required=true;ev.maxLength=500
  el(form,'button','確認して再判定','btn primary')
  form.onsubmit=async e=>{e.preventDefault()
   try{await send({action:'review',id:r.id,at:r.at,evidence:ev.value,reach:reach.value,code_path:calls.value,auto:auto.value});refresh()}
   catch(err){statusBox.textContent=err.message}
  }
 }
 if(!data.decisions.length){
  emptyView('監視中の判定はありません','資産を登録し、Run triage を実行すると判定が表示されます。デモは監視対象外です。','Assets')
 }
}
function render(data){
 root.replaceChildren()
 const latest=data.decisions.filter(r=>r.latest), k=data.runs.kev
 heading(current)
 if(current==='Overview'){
  el(root,'p','初検知は日本時間、KEV 登録日は CISA の公表日です。')
  cards({'収集済み CVE':data.total,'本日初検知の KEV':k.success?data.detected:'—','KEV 全件':k.success?data.kev:'—','昨日の KEV 登録':data.verified?data.yesterday:'未確認','本日の KEV 登録':data.verified?data.today:'未確認'})
  for(let r of Object.values(data.runs))tag(root,r.source+' · '+r.state+(r.stale?' / 未同期・古い':''),r.stale||r.state!=='ok'?'warn':'good')
  heading('資産別の対応判断','Triage')
  let counts={};for(let name of ['Immediate','Out-of-Cycle','Scheduled','Defer'])counts[name]=latest.filter(r=>r.decision===name).length
  counts['Needs Review']=latest.filter(r=>r.review).length;cards(counts,'outcomes')
  if(data.assets.length){
   const assets=el(root,'details')
   el(assets,'summary','登録済みの資産 · '+data.assets.length)
   for(const r of data.assets){
    const row=el(assets,'div',null,'row')
    button(row,r.name+' →',()=>openAsset(r.id))
    el(row,'small',[r.exposure,r.kind,r.demo?'demo':''].filter(Boolean).join(' · '))
   }
  }else{
   button(root,'Assets で資産を登録 →',()=>navigate('Assets')).className='btn small primary'
  }
  heading('最近取り込んだ情報','Intelligence');records({...data,items:data.items.slice(0,8)})
 }else if(current==='Intelligence'){
  let f=el(root,'form',null,'row'),input=el(f,'input');input.placeholder='CVE・製品名・別名';input.value=q
  let pick=select(f,{'':'すべて',kev:'KEV',poc:'PoC 参照',nvd:'NVD',cve:'CVE.org',exploitdb:'Exploit-DB',github:'GitHub',epss:'EPSS',x:'X'},'情報源')
  pick.value=source;el(f,'button','検索','btn primary')
  f.onsubmit=e=>{e.preventDefault();q=input.value;source=pick.value;page=0;refresh()}
  el(root,'p',data.total+' 件 · '+(page+1)+' ページ')
  records(data)
  if(page)button(root,'前へ',()=>{page--;refresh()})
  if((page+1)*50<data.total)button(root,'次へ',()=>{page++;refresh()})
 }else if(current==='Triage')triage(data)
 else if(current==='Agent Activity'){
  el(root,'p','直近100回の調査。AI の候補は自動採用されません。')
  if(!data.activity.length)emptyView('調査履歴はまだありません',data.settings.agents?'脆弱性の詳細から製品特性を調査できます。':'AI は無効です。設定画面で送信範囲と上限を確認できます。',data.settings.agents?'Intelligence':'Settings')
  for(let r of data.activity){
   let d=el(root,'details');el(d,'summary',r.cve+' · '+r.role+' · '+r.status+' · '+r.at)
   el(d,'small',r.provider+' / '+r.model+' / prompt '+r.version+' / 推定費用 '+(r.cost_usd==null?'不明':'USD '+r.cost_usd))
   for(let n of JSON.parse(r.answer))note(d,n)
  }
 }else{
  el(root,'p','ローカル限定 · ログイン不要 · ブラウザー別に30日間の非利用で資産を削除')
  el(root,'h2','情報源と同期状況')
  const sources=el(root,'div',null,'sources')
  for(const r of Object.values(data.runs)){
   const box=el(sources,'article')
   tag(box,r.state+(r.stale?' / 未同期・古い':''),r.stale||r.state!=='ok'?'warn':'good')
   el(box,'b',r.source.toUpperCase())
   el(box,'small',(r.interval_minutes?r.interval_minutes+' 分間隔':'停止中')+' · 前回 '+(r.count??'—')+' 件')
   el(box,'small','最終成功 '+(r.success?new Date(r.success).toLocaleString('ja-JP',{timeZone:'Asia/Tokyo'})+' JST':'未取得'))
  }
  for(const source of ['kev','nvd'])button(root,source.toUpperCase()+' 接続テスト',async e=>{
    const b=e.target;b.disabled=true
    try{const r=await send({action:'check',source});b.textContent=source+' · '+(r.ok?'接続成功':'応答不正')}
    catch{b.textContent=source+' · 接続失敗'}finally{b.disabled=false}
  })
  el(root,'h2','AI と外部サービス')
  el(root,'p','AI 送信範囲は公開レコードと公開範囲の区分のみ。X は設定した単価で最大件数分を送信前に予約します。')
  const s=data.settings
  el(root,'p','環境変数で設定し、GUI を再起動してください。キーの値は表示しません。')
  el(root,'article','NVD_API_KEY '+(s.nvd?'設定済み':'なし')+' / X '+(s.x?'ON':'OFF')+' / AI '+(s.agents?'ON':'OFF')+' '+s.provider+(s.agents&&s.automatic?' 自動':' 手動')+' / 上限 '+s.daily+' 回（UTC 日次・ブラウザー別）')
 }

}
async function refresh(){
 const id=++generation

 const search=current==='Intelligence'?new URLSearchParams({q,source,page}):''
 try{const r=await fetch('/api/monitor?'+search);if(!r.ok)throw Error()
 const data=await r.json();if(generation!==id)return;statusBox.textContent='';render(data)}
 catch{if(generation===id)statusBox.textContent='取得できませんでした。接続を確認して再読み込みしてください。'}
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
        .replace("</body>", _VIEWS + "</body>", 1))
