"""Self-contained local console, without third-party scripts or external assets."""
PAGE = r"""<!doctype html>
<html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PatchTriage · Monitor</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f6f8fc;color:#162b49;font:15px/1.65 system-ui,sans-serif}
nav{background:white;display:flex;gap:6px;flex-wrap:wrap;align-items:center;padding:16px 4%;border-bottom:1px solid #dae4ef}
strong{font-size:20px;margin-right:25px;letter-spacing:-.8px}strong:before{content:'◩';color:#345fe0;margin-right:9px}
button,a,input,select{font:inherit;border:1px solid #dbe4f0;border-radius:8px;background:white;color:#224fba;padding:7px 12px;cursor:pointer;text-decoration:none}
nav button{border:none;color:#425574}button:hover,nav .active,a:hover{background:#eaf0ff;color:#1843be}
main{max-width:1230px;margin:32px auto;padding:0 24px}
h1{font-size:30px;margin:0}h2{font-size:18px;margin:28px 0 10px}p,small{color:#546882}
article,.metric,details,form{background:white;border:1px solid #dfe6f2;padding:16px;border-radius:12px;margin:9px 0;overflow-wrap:anywhere}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:12px}.metric{margin:0}
.metric b{display:block;font-size:29px;letter-spacing:-1px}summary{cursor:pointer;font-weight:600}
span{display:inline-block;background:#ecf1fb;border-radius:5px;color:#304e88;padding:2px 8px;margin:2px;font-size:13px}
.warn{background:#fff0e3;color:#91470b}.hot{background:#ffe6ea;color:#a21336}.good{background:#def6ec;color:#086044}
.row{display:flex;flex-wrap:wrap;align-items:center;gap:8px}input{min-width:120px;flex:1;color:inherit}
#status{padding:0 4%;color:#924817}pre{white-space:pre-wrap;overflow-wrap:anywhere}
</style>
<nav><strong>PatchTriage</strong></nav><div id="status" role="status"></div><main></main>
<script>
const $=s=>document.querySelector(s),root=$('main'),statusBox=$('#status')
const menus=['Overview','Intelligence','Assets','Triage','Agent Activity','Settings']
let current='Overview',page=0,q='',source='',generation=0
function el(parent,tag,text,cls){
 const n=document.createElement(tag);if(text!=null)n.textContent=text;if(cls)n.className=cls;parent.append(n);return n
}
function button(parent,title,fn){
 let b=el(parent,'button',title);b.type='button';b.onclick=fn;return b
}
function select(parent,values,title){
 let s=el(parent,'select');s.setAttribute('aria-label',title)
 for(let [v,t] of Object.entries(values)){el(s,'option',t).value=v}return s
}
for(const name of menus)button($('nav'),name,()=>{current=name;refresh()})
function cards(values){
 let box=el(root,'div',null,'grid')
 for(let [name,val] of Object.entries(values)){let d=el(box,'div',null,'metric');el(d,'small',name);el(d,'b',val)}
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
   el(d,'h3',name);el(d,'p',v.title||v.alias||v.date||'');el(d,'p',v.description)
   for(let url of [v.url,...(v.poc||[])])el(d,'p',url)
   el(d,'small',v.evidence_id)
  }
  for(const prior of item.knowledge||[])el(d,'p','同一製品の過去の配置仮説（版未確認） · '+prior.cve+' / '+prior.placement+' / '+prior.updated+' / '+prior.evidence)
  if(data.settings.agents)agent(d,{cve:item.cve},'製品特性を調査')
 }
 if(!data.items.length)el(root,'p','表示対象なし。取得状態は Settings で確認できます。')
}
function triage(data){
 for(let r of data.decisions){
  let d=el(root,'details'),s=el(d,'summary',r.target+' · '+r.package+' '+r.version+' · '+r.cve+' ')
  tag(s,r.decision,r.decision==='Immediate'?'hot':'')
  if(r.review)tag(s,'Needs Review','warn')
  if(!r.latest)tag(s,'過去の判定')
  el(d,'p',r.at+'　変更元 '+r.reason.join(', '))
  if(r.previous)el(d,'p','前回 '+r.previous)
  el(d,'b',r.path);el(d,'p','ネットワーク '+r.reach+' / コード経路 '+r.code_path+'　'+r.evidence)
  if(r.withdrawn)el(d,'p','KEV 撤回の可能性。前回の Active を保留中。')
  el(d,'p','要確認 '+r.missing.join(', '));el(d,'small',JSON.stringify(r.refs))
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
  el(form,'button','確認して再判定')
  form.onsubmit=async e=>{e.preventDefault()
   try{await send({action:'review',id:r.id,at:r.at,evidence:ev.value,reach:reach.value,code_path:calls.value,auto:auto.value});refresh()}
   catch(err){statusBox.textContent=err.message}
  }
 }
 if(!data.decisions.length)el(root,'p','Assets から対象を登録して Run triage を実行してください。デモは監視対象外です。')
}
function render(data){
 root.replaceChildren()
 const latest=data.decisions.filter(r=>r.latest), k=data.runs.kev
 el(root,'h1',current)
 if(current==='Overview'){
  el(root,'p','収集済みの脅威情報　 /　 日付は日本時間、KEV 登録日は原典の表記')
  cards({'収集済み CVE':data.total,'KEV 全件':k.success?data.kev:'—','昨日の KEV 登録':data.verified?data.yesterday:'未確認','本日の KEV 登録':data.verified?data.today:'未確認'})
  for(let r of Object.values(data.runs))tag(root,r.source+' · '+r.state+(r.stale?' / 未同期・古い':''),r.stale||r.state!=='ok'?'warn':'good')
  el(root,'h2','資産別の対応判断')
  let counts={};for(let name of ['Immediate','Out-of-Cycle','Scheduled','Defer'])counts[name]=latest.filter(r=>r.decision===name).length
  counts['Needs Review']=latest.filter(r=>r.review).length;cards(counts)
  el(root,'h2','最近取り込んだ情報');records({...data,items:data.items.slice(0,8)})
 }else if(current==='Intelligence'){
  let f=el(root,'form',null,'row'),input=el(f,'input');input.placeholder='CVE・製品名・別名';input.value=q
  let pick=select(f,{'':'すべて',kev:'KEV',poc:'PoC 参照',nvd:'NVD',cve:'CVE.org',exploitdb:'Exploit-DB',github:'GitHub',epss:'EPSS',x:'X'},'情報源')
  pick.value=source;el(f,'button','検索')
  f.onsubmit=e=>{e.preventDefault();q=input.value;source=pick.value;page=0;refresh()}
  el(root,'p',data.total+' 件 · '+(page+1)+' ページ')
  records(data)
  if(page)button(root,'前へ',()=>{page--;refresh()})
  if((page+1)*50<data.total)button(root,'次へ',()=>{page++;refresh()})
 }else if(current==='Assets'){
  el(root,'p','既存の登録画面で SBOM をアップロードし、初回のトリアージを実行すると該当 CVE の監視が始まります。')
  el(root,'a','資産登録・Run triage を開く').href='/assets'
  for(let r of data.assets)el(root,'article',r.name+' · '+r.exposure+' · '+r.kind+(r.demo?' · demo':''))
 }else if(current==='Triage')triage(data)
 else if(current==='Agent Activity'){
  el(root,'p','直近100回の調査。AI の候補は自動採用されません。')
  for(let r of data.activity){
   let d=el(root,'details');el(d,'summary',r.cve+' · '+r.role+' · '+r.status+' · '+r.at)
   el(d,'small',r.provider+' / '+r.model+' / prompt '+r.version)
   for(let n of JSON.parse(r.answer))note(d,n)
  }
 }else{
  el(root,'p','ローカル限定 · ログイン不要 · ブラウザー別に30日間の非利用で資産を削除')
  for(let r of Object.values(data.runs))el(root,'article',r.source+' · '+r.state+' · 最終成功 '+(r.success||'未取得')+' · 前回 '+(r.count??'—')+' 件')
  for(const source of ['kev','nvd'])button(root,source.toUpperCase()+' 接続テスト',async e=>{
    const b=e.target;b.disabled=true
    try{const r=await send({action:'check',source});b.textContent=source+' · '+(r.ok?'接続成功':'応答不正')}
    catch{b.textContent=source+' · 接続失敗'}finally{b.disabled=false}
  })
  const s=data.settings
  el(root,'p','環境変数で設定し、GUI を再起動してください。キーの値は表示しません。')
  el(root,'article','NVD_API_KEY '+(s.nvd?'設定済み':'なし')+' / X '+(s.x?'ON':'OFF')+' / AI '+(s.agents?'ON':'OFF')+' '+s.provider+(s.agents&&s.automatic?' 自動':' 手動')+' / 上限 '+s.daily+' 回（UTC 日次・ブラウザー別）')
 }
 button(root,'表示を更新',refresh)
}
async function refresh(){
 const id=++generation
 for(let b of document.querySelectorAll('nav button'))b.className=b.textContent===current?'active':''
 const search=current==='Intelligence'?new URLSearchParams({q,source,page}):''
 try{const r=await fetch('/api/monitor?'+search);if(!r.ok)throw Error()
 const data=await r.json();if(generation!==id)return;statusBox.textContent='';render(data)}
 catch{statusBox.textContent='取得できませんでした。接続を確認して再読み込みしてください。'}
}
refresh()
setInterval(()=>{if(current==='Overview'&&!document.hidden&&!$('details[open]'))refresh()},60000)
</script></html>"""
