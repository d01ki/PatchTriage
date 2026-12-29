// Render every page against a hostile feed without browser dependencies.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const script = fs.readFileSync(path.join(__dirname,'../src/patchtriage/webapp/dashboard.py'),'utf8')
  .split('<script>')[1].split('</script>')[0];

class Element {
  constructor(tag){this.tag=tag;this.children=[]}
  append(n){this.children.push(n)}
  replaceChildren(){this.children=[]}
  setAttribute(){}
  set innerHTML(value){throw Error('HTML interpolation')}
  get text(){return [this.textContent,...this.children.map(c=>c.text)].join(' ')}
}

test('all local views render with text-only evidence and no automatic writes', async ()=>{
  const nav=new Element('nav'),main=new Element('main'),status=new Element('div');
  const workspace={},monitor={},home={},location={pathname:'/'};
  const history={pushState:(_,__,path)=>location.pathname=path};
  const window={addEventListener(){}};
  const document={
    createElement:t=>new Element(t),
    querySelector:s=>({nav,'#monitor main':main,'#monitor-status':status,'#home':home,'#workspace':workspace,'#monitor':monitor}[s]),
    querySelectorAll:()=>nav.children.filter(n=>n.tag==='button')
  };
  const sample={items:[{cve:'CVE-2020-1234',feeds:{kev:{product:'<script>alert(1)',added:'2026-01-01'}}}],
    runs:{kev:{source:'kev',success:'2026-01-01T00:00:00Z',state:'ok'}},total:1,assets:[],decisions:[],activity:[],settings:{}};
  let requests=0;
  const fetch=async(url,options)=>{assert.equal(options,undefined);requests++;return {ok:true,json:async()=>sample}};
  vm.runInNewContext(script,{document,location,history,window,fetch,URLSearchParams,setInterval:()=>{}});
  const buttons=document.querySelectorAll();
  assert.equal(buttons.length,6);
  for(const b of buttons){
    b.onclick();
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(status.textContent,'');
    assert.equal(workspace.hidden,b.textContent!=='Assets');
    if(!monitor.hidden)assert.ok(main.text.includes(b.textContent));
    if(b.textContent==='Intelligence')assert.ok(main.text.includes('<script>alert(1)'));
  }
  assert.equal(requests,6);
});
