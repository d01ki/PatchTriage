// Render every page against a hostile feed without browser dependencies.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const webapp = path.join(__dirname, '../src/patchtriage/webapp');
const script = '(()=>{' + ['icons.js','ui.js','overview.js','pages.js','evidence.js','console.js']
  .map(name => fs.readFileSync(path.join(webapp, name), 'utf8')).join('\n') + '})()';

class Element {
  constructor(tag){this.tag=tag;this.children=[];this.dataset={};this.attrs={};this.style={setProperty(){}}}
  append(...n){this.children.push(...n)}
  prepend(n){this.children.unshift(n)}
  replaceChildren(){this.children=[]}
  setAttribute(k,v){this.attrs[k]=v}
  removeAttribute(k){delete this.attrs[k]}
  matches(){return false}
  set innerHTML(value){throw Error('HTML interpolation')}
  get text(){return [this.textContent,...this.children.map(c=>c.text)].join(' ')}
  all(test){return this.children.flatMap(c=>[...(test(c)?[c]:[]),...c.all(test)])}
}
const settle = () => new Promise(resolve => setImmediate(resolve));

function start(respond, search='', pathname='/', writes=null, answer=null) {
  const nodes={}, requests=[], timers=[], location={pathname,search,hash:''};
  const history={pushState(_,__,url){[location.pathname,location.search]=[url.split('?')[0],url.includes('?')?'?'+url.split('?')[1]:'']}};
  const window={addEventListener(){},history,innerHeight:900};
  const find=s=>nodes[s]??=new Element(s);
  const document={createElementNS:(_,t)=>new Element(t),createElement:t=>new Element(t),querySelector:find,
    querySelectorAll:()=>find('nav').children};
  const fetch=async(url,options)=>{if(writes&&options){writes.push(JSON.parse(options.body));return ok(answer?answer():{ok:true})}assert.equal(options,undefined,'no automatic writes');requests.push(url);return respond(url)};
  vm.runInNewContext(script,{document,location,window,fetch,URLSearchParams,setInterval(f){timers.push(f)},setTimeout(){},TARGETS:[],notify(){}});
  return {nodes,requests,poll:timers.at(-1),main:find('#monitor main'),status:find('#monitor-status')};
}
const ok = body => ({ok:true,json:async()=>body});
const run = (state='ok',success='2026-01-01T00:00:00Z') => ({source:'nvd',state,success,interval_minutes:120,count:1});
const sample = () => ({
  series:{dates:Array.from({length:90},(_,i)=>new Date(Date.UTC(2026,0,1+i)).toISOString().slice(0,10)),
    recent:{published:0,kev:0,poc:0},published:Array(90).fill(0),poc:Array(90).fill(1),kev:Array(90).fill(0),x:Array(90).fill(null)},
  items:[{cve:'CVE-2020-1234',feeds:{kev:{vendor:'v',product:'<script>alert(1)',added:'2026-01-01'}}}],
  runs:{kev:{...run(),source:'kev'},nvd:run()},total:1,collected:1,kev:1,today:0,yesterday:0,assets:[],decisions:[],activity:[],settings:{}});

test('all views render hostile text without markup and without automatic writes', async () => {
  const app=start(()=>ok(sample()));await settle();
  const buttons=app.nodes.nav.children;assert.equal(buttons.length,6);
  for(const b of buttons){
    b.onclick();await settle();
    const name=b.dataset.name;
    assert.equal(app.nodes['#workspace'].hidden,name!=='Assets');
    assert.equal(app.nodes['#monitor'].hidden,name==='Assets');
    assert.equal(b.attrs['aria-current'],'page');
    if(name!=='Assets')assert.equal(app.main.all(n=>n.tag==='h1')[0].textContent,name);
    if(name==='Intelligence')assert.ok(app.main.text.includes('<script>alert(1)'));
  }
});

test('the agent pipeline shows its state, queue and reasons', async () => {
  const step={role:'intelligence',reused:0,status:'ok',at:'2026-01-01T00:00:00Z',provider:'p',model:'m',prompt:'6',answer:'[]',dropped:'{"no matching quote":2}',cost_usd:'0'};
  const activity=[{id:'i',cve:'CVE-2020-1234',finding:'f',target:'<b>asset',at:'2026-01-01T00:00:00Z',cost_usd:'0.01',unknown:1,
    steps:[step,{...step,role:'triage',status:'HTTP 401',dropped:'{}',cost_usd:null}]}];
  const queue=[{id:'f',cve:'CVE-2020-1234',target:'<img src=x>',package:'demo',decision:'Scheduled'}];
  const view=async agents=>{
    const app=start(()=>ok({...sample(),activity,agents:{problem:'',paused:'',left:7,waiting:1,queue,automatic:true,running:[],version:'1',...agents},settings:{agents:true,daily:'10',automatic:true}}),'','/activity');
    await settle();return [app.main.text,app.main.all(n=>n.tag==='button'&&n.text.includes('Research next finding'))[0]];
  };
  let [text,next]=await view({});
  for(const part of ['Automatic','7 of 10 requests left today','1 finding waiting','<img src=x>','API key rejected','<b>asset','USD 0.01 plus 1 request of unknown cost','estimated cost USD 0','estimated cost unknown','Notes discarded: 2 no matching quote'])assert.ok(text.includes(part),part);
  assert.ok(!next.disabled);
  [text]=await view({paused:new Date(Date.now()+6e5).toISOString()});assert.match(text,/Paused.*Automatic research continues in 10 min.*Last problem: API key rejected/s);
  [text,next]=await view({problem:'No AI provider is configured.'});assert.ok(text.includes('Setup needed')&&next.disabled);
  [text,next]=await view({waiting:0,yours:3,queue:[]});assert.match(text,/3 findings only need inputs that agents cannot supply/);assert.ok(next.disabled);
  [text,next]=await view({left:0});assert.ok(text.includes('Daily limit reached')&&next.disabled);
});

test('the page follows the running step and switches automatic research', async () => {
  const at=new Date().toISOString(),run=step=>({cve:'CVE-2020-1234',step,at}),writes=[];
  let live={problem:'',paused:'',left:7,automatic:false,running:[],version:'1'};
  const app=start(url=>ok(url.endsWith('agents=1')?{agents:live}:
    {...sample(),agents:{...live,waiting:1,queue:[]},settings:{agents:true,daily:'10'}}),'','/activity',writes);
  await settle();
  const active=()=>app.main.all(n=>n.attrs['aria-current']==='step').map(n=>n.children[0].textContent);
  const toggle=()=>app.main.all(n=>n.attrs.role==='switch')[0];
  assert.match(app.main.text,/Not running. Research starts only when you ask for it/);
  assert.deepEqual(active(),[]);assert.equal(toggle().attrs['aria-checked'],'false');assert.ok(app.nodes['#agents-live'].hidden);
  for(const [step,name] of [['records','Public records'],['intelligence','Intelligence agent'],['triage','Triage agent']]){
    live={...live,running:[run(step)],version:step};
    await app.poll();await settle();
    assert.deepEqual(active(),[name]);assert.match(app.main.text,/Running · CVE-2020-1234 · 0 s/);
    assert.equal(app.nodes['#agents-live'].hidden,false);
  }
  const before=app.requests.length;await app.poll();await settle();
  assert.equal(app.requests.length,before+1,'an unchanged state does not reload the page');
  live={...live,automatic:true,running:[],version:'9'};
  toggle().onclick();await settle();
  assert.deepEqual(writes,[{action:'research',automatic:true}]);
  assert.equal(toggle().attrs['aria-checked'],'true');assert.match(app.main.text,/next finding starts within 30 seconds/);
});

test('zero, not collected and failed are shown differently', async () => {
  const values=async change=>{
    const data=sample();change(data);const app=start(()=>ok(data));await settle();
    const card=app.main.all(n=>(n.className||'').startsWith('metric-card'))[0];
    return card.text;
  };
  assert.match(await values(()=>{}),/New CVEs\s+0/);
  const missing=d=>{d.series.recent.published=null;d.series.published.fill(null)};
  assert.match(await values(d=>{missing(d);d.runs.nvd=run('pending',null)}),/—.*Not synced yet/s);
  assert.match(await values(d=>{missing(d);d.runs.nvd=run('HTTP 503',null)}),/—.*Sync failed/s);
  assert.match(await values(d=>{d.runs.nvd=run('HTTP 503')}),/0.*Sync failed · cached/s);
});

test('a failed request shows an error with a retry', async () => {
  const app=start(()=>({ok:false,status:500}));await settle();
  assert.match(app.main.text,/Unable to load this page/);assert.match(app.main.text,/Retry/);
});

test('detail page links web URLs only and explains the decision', async () => {
  const point=key=>({key,label:'Active',source:'CISA KEV',confidence:'high',evidence:['e'],confirm:false});
  const row={id:'f1',at:'2026-01-01T00:00:00Z',cve:'CVE-2020-1234',latest:true,decision:'Immediate',kev:true,poc:true,package:'<b>p',version:'1',
    target:'a',target_id:'t',exposure:'open',reach:'unknown',code_path:'unknown',missing:[],reason:['kev'],path:'E:Active',tree:'t',review:true,
    points:['exploitation','system_exposure','automatable','human_impact'].map(point)};
  const detail={cve:row.cve,feeds:{nvd:{description:'d',status:'s',evidence_id:'h',url:'https://nvd.nist.gov/x',poc:['javascript:alert(1)']}},
    decisions:[row],knowledge:[],settings:{}};
  const app=start(url=>ok(url.startsWith('/api/vulnerability')?detail:sample()),'?cve=CVE-2020-1234&finding=f1','/vulnerability');await settle();await settle();
  assert.ok(app.requests.includes('/api/vulnerability?cve=CVE-2020-1234'));
  assert.match(app.main.text,/Why Immediate\?/);assert.match(app.main.text,/javascript:alert/);
  assert.deepEqual(app.main.all(n=>n.tag==='a').map(a=>a.href),['https://nvd.nist.gov/x']);
});

const point=key=>({key,label:'x',source:'s',confidence:'low',evidence:[],confirm:true});
const assetRow=(id,exposure)=>({id,at:'2026-01-01T00:00:00Z',cve:'CVE-2020-1234',latest:true,decision:'Scheduled',kev:false,poc:false,package:'p',version:'1',
  target:'asset-'+id,target_id:id,exposure,reach:'unknown',code_path:'unknown',missing:['automatable'],reason:['nvd'],path:'p',tree:'t',review:true,review_seq:0,reviews:[],
  outcomes:{yes:'Scheduled',no:'Defer'},points:['exploitation','system_exposure','automatable','human_impact'].map(point)});
const aiNote=(finding,value,more)=>({field:'automatable',value,quote:'quote for '+finding,confidence:'low',assumptions:'',missing:'check '+finding,evidence_ids:['e'.repeat(64)],conflict:'',caution:'',
  role:'triage',at:'2026-01-01T00:00:00Z',model:'m',run:finding==='a'?1:2,index:0,finding,current:true,...more});
const openDetail=async (notes,finding,writes=null,answer=null,change=r=>r)=>{
  const detail={cve:'CVE-2020-1234',feeds:{},decisions:[change(assetRow('a','open')),assetRow('b','small')],knowledge:[],notes,settings:{agents:true}};
  const app=start(url=>ok(url.startsWith('/api/vulnerability')?detail:sample()),'?cve=CVE-2020-1234'+(finding?'&finding='+finding:''),'/vulnerability',writes,answer);
  await settle();await settle();
  return {...app,uses:()=>app.main.all(n=>n.tag==='button'&&n.text.includes('Use in review'))};
};

test('a suggestion is offered only for the asset it was made for', async () => {
  const notes=[aiNote('a','yes'),aiNote('b','no'),aiNote('a','no',{run:9,current:false,quote:'old words'})];
  for(const [id,other] of [['a','b'],['b','a'],['a','b']]){
    const app=await openDetail(notes,id);
    assert.ok(app.main.text.includes('quote for '+id)&&!app.main.text.includes('quote for '+other));
    assert.equal(app.uses().length,1,'history has no action');
    assert.equal(app.main.text.includes('old words'),id==='a');
  }
  const none=await openDetail(notes,'');
  assert.equal(none.uses().length,0);assert.match(none.main.text,/Select an affected asset/);assert.ok(!none.main.text.includes('quote for'));
});

test('a suggestion keeps what the analyst wrote and is sent as its origin', async () => {
  const writes=[],app=await openDetail([aiNote('a','yes'),aiNote('a','no',{run:3,caution:'The quoted sentence contains "no".'})],'a',writes);
  assert.match(app.main.text,/meaning is not verified.*contains "no"/s);
  const input=app.main.all(n=>n.tag==='input'&&/^Trace/.test(n.placeholder))[0];input.focus=()=>{};input.value='ticket 42';
  const origin=()=>app.main.all(n=>n.textContent==='Started from a suggestion').length;
  app.uses()[0].onclick();app.uses()[1].onclick();
  assert.equal(input.value,'ticket 42');assert.equal(origin(),1);
  const submit=()=>app.main.all(n=>n.tag==='form'&&n.all(c=>/^Trace/.test(c.placeholder)).length)[0].onsubmit({preventDefault(){}});
  await submit();
  assert.deepEqual(writes[0].adopted,[{run:3,index:0}]);assert.equal(writes[0].auto,'no');assert.equal(writes[0].evidence,'ticket 42');
});

test('a review that another page saved first is shown and the text is kept', async () => {
  const record={seq:4,saved:'2026-01-02T00:00:00Z',at:'2026-01-02T00:00:01Z',reach:'reachable',code_path:'called',auto:'no',evidence:'first analyst',decision:'Defer'};
  const replies=[{ok:false,conflict:record},{ok:true}],writes=[],app=await openDetail([],'a',writes,()=>replies.shift());
  const input=app.main.all(n=>n.tag==='input'&&/^Trace/.test(n.placeholder))[0];input.value='second analyst';
  const form=app.main.all(n=>n.tag==='form'&&n.all(c=>/^Trace/.test(c.placeholder)).length)[0];
  await form.onsubmit({preventDefault(){}});
  assert.match(app.main.text,/Another review was saved first.*first analyst.*now Defer/s);assert.equal(input.value,'second analyst');
  await form.onsubmit({preventDefault(){}});
  assert.deepEqual(writes.map(w=>[w.seen,w.at]),[[0,'2026-01-01T00:00:00Z'],[4,'2026-01-02T00:00:01Z']]);
});

test('held and differing inputs are explained and cannot be edited', async () => {
  const change=row=>Object.assign(row,{held:['vector'],metrics:[{key:'vector',used:'AU:Y',published:'AU:N',source:'earlier record',differs:true}],
    reviews:[{at:'2026-01-01T00:00:00Z',disposition:'reachable',code_path:'called',value:'',evidence:'old proof',adopted:[]}]});
  const app=await openDetail([],'a',null,null,change);
  assert.match(app.main.text,/AU:Y.*earlier record.*NVD now publishes: AU:N/s);assert.match(app.main.text,/changed or removed: CVSS vector/);
  assert.match(app.main.text,/All reviews \(1\).*old proof/s);
  const selects=a=>a.main.all(n=>n.tag==='select').length,editable=selects(app);
  const held=await openDetail([aiNote('a','yes')],'a',null,null,row=>Object.assign(row,{withdrawn:true,editable:false,outcomes:undefined}));
  assert.match(held.main.text,/Automatable cannot be edited/);assert.equal(selects(held),editable-1);assert.equal(held.uses().length,0);
});

test('evidence pages show hostile documents as text and name every saving problem', async () => {
  const evil='<img src=x onerror=alert(1)>',match={id:'f',cve:'CVE-2020-1234',target:evil,package:'p',version:'1',level:'exact',why:'',status:'not_affected',candidate:'k',at:'a',seen:0,deployment:0};
  const document={hash:'h'.repeat(64),state:'approved',author:evil,id:evil,version:1,timestamp:'2026-01-01T00:00:00Z',statements:1,assets:1,more:0,events:[],matches:[match]};
  const state={...sample(),assets:[{id:'a',name:evil,revision:0,product:{}}],documents:[document],excluded:[]},writes=[];
  const app=start(()=>ok(state),'','/evidence',writes,()=>({ok:false,errors:['First '+evil,'Second']}));await settle();
  assert.match(app.main.text,/Evidence and VEX.*<img src=x/s);assert.match(app.main.text,/Exclude 1 finding/);
  const form=app.main.all(n=>n.tag==='form'&&/Exclude 1 finding/.test(n.text))[0];await form.onsubmit({preventDefault(){}});
  assert.deepEqual(writes[0].items,[{id:'f',at:'a',seen:0,deployment:0,candidates:['k']}]);
  assert.equal(app.main.all(n=>n.className==='form-error').length,2);
});

test('excluded findings are counted apart and a new KEV entry asks for another look', async () => {
  const row=(id,more)=>({id,cve:'CVE-2020-000'+id,target:'t',package:'p',version:'1',latest:true,decision:'Defer',reach:'unknown',review:false,evidence:'',missing:[],...more});
  const gone={id:'2',cve:'CVE-2020-0002',target:'t',package:'p',version:'1',status:'not_affected',state:'active',approver:'me',at:'2026-01-01',expires:'2026-04-01',why:[],basis:{candidates:[]}};
  const data={...sample(),decisions:[row('1'),row('2',{excluded:gone,review:true})],excluded:[gone]};
  const app=start(()=>ok(data),'','/triage');await settle();
  const chip=name=>app.main.all(n=>n.className==='outcome-chip'&&n.text.includes(name))[0];
  assert.match(chip('Defer').text,/ 1/);assert.match(chip('Needs review').text,/ 1/);assert.match(chip('Excluded').text,/ 1/);
  chip('Needs review').onclick();assert.match(app.main.text,/CVE-2020-0002/);
});
