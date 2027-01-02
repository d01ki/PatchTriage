"""The single-page GUI. Self-contained: inline CSS + JS, no external assets."""

import json
from importlib.resources import files

from ..ssvc import (
    HumanImpact,
    MissionImpact,
    SafetyImpact,
    SystemExposure,
    derive_human_impact,
    label_for,
)


def _human_impact_matrix() -> dict[str, str]:
    """Serialize the official Human Impact table for the form preview.

    Generated from the engine rather than retyped in JavaScript: the preview
    under the Mission and Safety questions must show the same value the
    deterministic backend will produce.
    """
    return {
        f"{safety.value}|{mission.value}": derive_human_impact(
            mission, safety).value
        for safety in SafetyImpact
        for mission in MissionImpact
    }


def _decision_point_labels() -> dict[str, str]:
    """Official value labels the form renders, keyed by stored value."""
    return {
        value.value: label_for(value.value)
        for group in (SystemExposure, MissionImpact, SafetyImpact, HumanImpact)
        for value in group
    }


_TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#ffffff">
<title>PatchTriage</title>
<style>__STYLE__</style></head>
<body>
<header class="topbar">
  <a class="brand" href="#home" aria-label="PatchTriage home"><svg class="brandmark" viewBox="0 0 24 24" aria-hidden="true"><rect class="tile" width="24" height="24" rx="6.5"></rect><path class="bar first" d="M6.5 7.5H17.5"></path><path class="bar" d="M6.5 12H14.5"></path><path class="bar" d="M6.5 16.5H11.5"></path></svg><span class="wordmark">PatchTriage</span></a>
  <div class="topactions"><a class="btn small ghost" id="home-link" href="#home" hidden>Home</a><a class="btn small ghost" id="workspace-link" href="#workspace">Open workspace →</a><button class="btn small run-control" id="demo">Run the offline demo</button></div>
</header>
<main class="landing" id="home" aria-labelledby="home-title">
<section class="hero">
  <div>
    <div class="eyebrow">Evidence-informed deployment decisions</div>
    <h1 id="home-title" tabindex="-1">Patch what matters <em>first.</em></h1>
    <p>Turn vulnerability evidence and your system context into a clear patching priority — with a decision path you can explain.</p>
    <div class="heroactions"><a class="btn primary" href="#workspace">Open workspace →</a><button class="btn ghost run-control" id="landing-demo">Try the offline demo</button></div>
  </div>
  <div class="proof" aria-label="PatchTriage decision flow">
    <div class="proofhead"><span>Why this patch first?</span><span>auditable signal path</span></div>
    <div class="flow">
      <div class="node"><span class="nodecode">01 / FIND</span><strong>Scanner evidence</strong><small>CVE · package · fixed version</small></div>
      <div class="arrow">→</div>
      <div class="node"><span class="nodecode">02 / THREAT</span><strong>Exploitation state</strong><small>Active · Public PoC · None · EPSS watch signal</small></div>
      <div class="arrow">→</div>
      <div class="node"><span class="nodecode">03 / STAKEHOLDER</span><strong>SSVC factors</strong><small>Exposure · Automatable · Human impact</small></div>
      <div class="decision"><div><b>Upgrade spring-beans on web-frontend</b><br><span>Active · Open · Automatable · High human impact → Immediate</span></div><div class="outcome-now">Immediate</div></div>
    </div>
  </div>
</section>

<section class="benchmark" aria-label="SSVC decision model">
  <div class="benchmarkcopy">
    <div class="eyebrow">CERT/CC SSVC · Deployer model</div>
    <h2>Severity informs. Your environment decides.</h2>
    <p>Four SSVC factors connect threat evidence to the impact on your system.</p>
  </div>
  <div class="outcomes">
    <div class="outcome"><span class="factorcode">SSVC · E</span><strong>Exploitation</strong><span class="factorquestion">What are attackers doing?</span><small><b>Active</b> (CISA KEV) · <b>Public PoC</b> · <b>None</b></small></div>
    <div class="outcome"><span class="factorcode">SSVC · EXP</span><strong>System exposure</strong><span class="factorquestion">How reachable is this system?</span><small><b>Open</b> · <b>Controlled</b> · <b>Small</b></small></div>
    <div class="outcome"><span class="factorcode">SSVC · A</span><strong>Automatable</strong><span class="factorquestion">Can exploitation be automated?</span><small><b>Yes</b> · <b>No</b> · reviewed per vulnerability</small></div>
    <div class="outcome"><span class="factorcode">SSVC · HI</span><strong>Human impact</strong><span class="factorquestion">What happens if exploitation succeeds?</span><small><b>Low</b> · <b>Medium</b> · <b>High</b> · <b>Very high</b>, from mission + safety</small></div>
  </div>
</section>

</main>



<main class="workspace" id="workspace" hidden>
  <div class="workspaceinner">
    <section class="sidebar" aria-label="Targets">
      <div class="sectiontitle"><h2>Targets</h2><button class="btn primary small" id="new-target">+ Add target</button></div>
      <p class="sidebarhint">Select a system to review its decisions.</p>
      <div class="privacy" id="privacy-note" hidden><b>Public service:</b> Do not upload confidential scanner output or private repository data. Anonymous evidence is retained temporarily.</div>

      <div class="targetlist" id="targetlist" aria-label="Registered targets"></div>
      <section class="kpis" aria-label="Workspace totals">
  <div class="kpi"><div class="value" id="k-targets">0</div><div class="label">Targets</div></div>
  <div class="kpi"><div class="value" id="k-kev">0</div><div class="label">Known exploited</div></div>
  <div class="kpi"><div class="value" id="k-immediate">0</div><div class="label">Immediate decisions</div></div>
  <div class="kpi"><div class="value" id="k-audit">—</div><div class="label">Decisions verified</div></div>
  <div class="kpi" title="Share of Exploitation and Automatable values taken from a published or analyst-confirmed source instead of a conservative assumption."><div class="value" id="k-authoritative">—</div><div class="label">Inputs from authority</div></div>
</section>
      <div class="sidebarfoot"><button class="btn small" id="fleet-open">Import organization…</button><div class="hint">Scanner JSON · SBOM · Repository</div></div>
    </section>

    <section class="decisionpane" aria-label="Patch decisions">
      <div class="sectiontitle"><div><h2 id="workspace-title" tabindex="-1">Patch decisions</h2><span id="workspace-step">1. Add a target → 2. Add evidence → 3. Run triage</span></div><div class="decisionactions">
        <div class="enginecontrol" aria-label="Decision engine"><small class="enginelabel">Decision engine</small><strong class="enginevalue" id="backend-static">SSVC deterministic</strong><select id="backend" aria-label="Decision engine" hidden></select></div>
        <button class="btn small run-control" id="runall">Run all</button>
      </div></div>
      <div class="outcomesummary lightpanel" id="outcomesummary" aria-label="SSVC outcome breakdown"></div>
      <details id="fleetbar" class="lightpanel" hidden></details>
      <div class="results" id="results" aria-live="polite"></div>
    </section>
  </div>
</main>
<dialog id="contextdialog" aria-labelledby="form-title">
      <section class="add" id="targetform" aria-labelledby="form-title">
        <div class="addhead"><h3 id="form-title">Add a target</h3><button class="dialogclose" id="context-close" type="button" aria-label="Close target form">&times;</button></div>
        <div class="form">
          <div class="addrow">
            <label class="fieldlabel">System name<input type="text" id="f-name" maxlength="120" placeholder="checkout-api" aria-label="System name"></label>
            <label class="fieldlabel"><span>Link <span class="optional">(optional)</span></span><input type="text" id="f-url" placeholder="https://" aria-label="Reference link URL"></label>
          </div>
          <div class="ssvcblock">
            <div class="ssvchead">
              <div><strong>How critical is this system?</strong><span class="standardtag">CERT/CC SSVC</span></div>
              <span class="ssvcprogress" id="ssvc-progress">0 of 3 answered</span>
            </div>
            <label class="ssvcfield" id="fw-exposure">
              <span class="fieldq">Who can reach it?</span>
              <select id="f-exposure"><option value="unknown" selected>Not assessed</option><option value="open">Open: internet-facing</option><option value="controlled">Controlled: internal, e.g. backend database</option><option value="small">Small: local or client only</option></select>
              <span class="fieldnow" id="d-exposure"></span>
            </label>
            <label class="ssvcfield" id="fw-mission">
              <span class="fieldq">What stops if it fails?</span>
              <select id="f-mission"><option value="unknown" selected>Not assessed</option><option value="degraded">Degraded</option><option value="mef_support_crippled">MEF Support Crippled</option><option value="mef_failure">MEF Failure</option><option value="mission_failure">Mission Failure</option></select>
              <span class="fieldnow" id="d-mission"></span>
            </label>
            <label class="ssvcfield" id="fw-safety">
              <span class="fieldq">Worst credible harm?</span>
              <select id="f-safety"><option value="unknown" selected>Not assessed</option><option value="negligible">Negligible</option><option value="marginal">Marginal</option><option value="critical">Critical</option><option value="catastrophic">Catastrophic</option></select>
              <span class="fieldnow" id="d-safety"></span>
            </label>
            <div class="derived">
              <span class="derivedlabel">Human Impact</span>
              <span class="derivedvalue"><b id="d-human">—</b><span id="d-humanpath"></span></span>
            </div>
            <details class="ssvcabout">
              <summary>Learn more</summary>
              <div class="aboutbody">
                <span>The three questions are the official SSVC decision points that describe <b>your deployment</b>, not the vulnerability: System Exposure <span class="standardtag">EXP 1.0.1</span>, Mission Impact <span class="standardtag">MI 2.0.0</span> and Safety Impact <span class="standardtag">SI 2.0.1</span>. They are categories, not a numeric risk score.</span>
                <span>Mission + safety determine Human Impact <span class="standardtag">HI 2.0.2</span>. Exploitation and Automatable belong to the vulnerability rather than the system and are evaluated per finding.</span>
                <span>Leave one on <b>Not assessed</b> and PatchTriage stores it as missing, applies the conservative CERT/CC fallback shown under the question, and flags the decision for confirmation.</span>
                <span>Session data is isolated and expires from the server after six hours.</span>
                <a href="https://certcc.github.io/SSVC/howto/deployer_tree/" target="_blank" rel="noopener">Official CERT/CC SSVC Deployer model and definitions ↗</a>
              </div>
            </details>
          </div>
          <details class="advanced" id="bodform">
            <summary>Optional context · CISA BOD 26-04 policy and supporting evidence</summary>
            <div class="advcols">
              <div class="advcol">
                <span class="advgroup">CISA BOD 26-04 policy <span class="standardtag">separate from SSVC</span></span>
                <span class="fieldhelp">Separate decision table (<a href="https://certcc.github.io/SSVC/howto/cisa_response/" target="_blank" rel="noopener">cisa:DT_BOD2604:1.0.0</a>) that never changes SSVC; binding only for US federal civilian systems. Publicly Exposed is CISA's question, not SSVC System Exposure; unassessed, it stays unresolved unless Internet exposed is Yes.</span>
                <div class="advfields">
                  <label class="fieldlabel">Applicability<select id="f-bod"><option value="unknown">Not recorded (reference only)</option><option value="required">Required: federal civilian system</option><option value="voluntary">Voluntary adoption</option><option value="not_applicable">Does not apply (reference only)</option></select></label>
                  <label class="fieldlabel">Publicly Exposed (CISA)<select id="f-public"><option value="unknown">Not assessed</option><option value="yes">Yes: reachable by unauthenticated or untrusted users over a public network</option><option value="no">No: not reachable that way</option></select></label>
                </div>
              </div>
              <div class="advcol">
                <span class="advgroup">Supporting context evidence</span>
                <span class="fieldhelp">PatchTriage fields, not SSVC decision points: they never override the three answers above, are recorded with the decision, and are used as a fallback when System Exposure is left unassessed.</span>
                <div class="advfields">
                  <label class="fieldlabel">Criticality<select id="f-criticality"><option value="unknown">Unknown</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></label>
                  <label class="fieldlabel">Internet exposed<select id="f-internet"><option value="unknown">Unknown</option><option value="true">Yes</option><option value="false">No</option></select></label>
                  <label class="fieldlabel">Code reachable<select id="f-reachable"><option value="unknown">Unknown</option><option value="true">Observed / confirmed</option><option value="false">Not reachable</option></select></label>
                  <label class="fieldlabel">Runtime observed<select id="f-runtime"><option value="unknown">Unknown</option><option value="true">Observed at runtime</option><option value="false">Not observed</option></select></label>
                  <label class="fieldlabel">Evidence sources<input type="text" id="f-sources" maxlength="400" placeholder="CMDB, OpenTelemetry, Falco"></label>
                </div>
              </div>
            </div>
          </details>
          <div class="formactions"><button class="btn" id="cancel-edit" type="button" hidden>Cancel</button><button class="btn primary" id="add">Add target</button></div>
        </div>
      </section>
</dialog>


<input type="file" id="filepick" class="filehidden" accept=".json">
<dialog id="repodialog"><div class="dialogbody"><h3 id="repo-title">Import a repository</h3><p id="repo-help">PatchTriage fetches a GitHub SPDX SBOM without cloning or executing repository code. Repository access follows the GitHub credentials configured for this deployment.</p><label class="fieldlabel">Repository URL<input type="text" id="repo-url" placeholder="https://github.com/owner/repository"></label><p class="importstatus" id="repo-status" role="status" aria-live="polite"></p><div class="dialogactions"><button class="btn" id="repo-cancel">Cancel</button><button class="btn primary" id="repo-import">Import evidence</button></div></div></dialog>
<dialog id="fleetdialog"><div class="dialogbody"><h3>Import an organization</h3><p>Every recently pushed public repository of the account becomes a target with its GitHub Dependency Graph SBOM attached — the same no-clone, no-execution path as a single repository import. Forks and archived repositories are skipped. Each target starts with the official conservative SSVC defaults; review its context before trusting the decision.</p><label class="fieldlabel">Organization or user URL<input type="text" id="fleet-url" placeholder="https://github.com/your-org"></label><label class="fieldlabel">Repository limit<input type="number" id="fleet-limit" min="1" value="10"></label><p class="importstatus" id="fleet-status" role="status" aria-live="polite"></p><div class="dialogactions"><button class="btn" id="fleet-cancel">Cancel</button><button class="btn primary" id="fleet-import">Import repositories</button></div></div></dialog>
<div id="toast" class="toast" role="status" aria-live="polite"></div>
<script>
const SSVC_LABELS=__SSVC_LABELS__;
const HUMAN_IMPACT=__HUMAN_IMPACT__;
let CFG={backends:["rules"],has_ai:false,ai_provider:null};
let selectedTarget=null;const VIEWS=new Map();let booting=true;let renderedView="";
let TARGETS=[];let RESULTS=new Map();let STATUS=new Map();let pickTarget=null;let repoTarget=null;let editingTarget=null;let toastTimer=null;

async function api(method,path,body){
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),method==="GET"?15000:120000);
  const opt={method,headers:{},signal:controller.signal};
  if(body!==undefined){opt.headers["Content-Type"]="application/json";opt.body=JSON.stringify(body);}
  try{
    const response=await fetch(path,opt);
    let payload;
    try{payload=response.status===204?null:await response.json();}
    catch(error){const invalid=new Error("The server returned an unreadable response. Reconnect to check the result.");invalid.status=response.status;invalid.retryable=true;throw invalid;}
    if(!response.ok){const error=new Error((payload&&payload.error)||response.statusText);error.status=response.status;error.code=(payload&&payload.error_code)||"";error.retryable=response.status>=500||(response.status===429&&!error.code);throw error;}
    return payload;
  }catch(error){if(!error.status)error.retryable=true;throw error;}
  finally{clearTimeout(timer);}
}

function esc(value){return String(value==null?"":value).replace(/[&<>"']/g,ch=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));}
function notify(message,error=false){
  const el=document.getElementById("toast");el.textContent=message;el.className="toast show"+(error?" error":"");
  clearTimeout(toastTimer);toastTimer=setTimeout(()=>el.className="toast",3600);
}
function setBusy(){
  document.getElementById("runall").disabled=booting||!TARGETS.some(t=>t.source_file&&!isPending(t.id));
  document.querySelectorAll('[data-action="run"],.retry-run').forEach(el=>{const id=el.dataset.id||el.closest('[data-id]')?.dataset.id;el.disabled=booting||isPending(id);});
}
function isPending(id){return ["queued","running","reconnecting"].includes(STATUS.get(id)?.state);}
function rememberSelection(){try{sessionStorage.setItem("patchtriage-selection",selectedTarget||"");}catch{}}
function selectTarget(id){selectedTarget=id;rememberSelection();renderTargets();renderResults();}
function openTargetForm(){resetForm();document.getElementById("contextdialog").showModal();document.getElementById("f-name").focus();}
function pct(value,total){return value&&total?Math.max(5,Math.round(value/total*100)):0;}

async function loadConfig(){
  CFG=await api("GET","/api/config");
  const labels={rules:"SSVC deterministic",ai:"SSVC + AI explanation",claude:"SSVC + AI explanation",cascade:"SSVC + AI cascade"};
  const available=CFG.backends.length?CFG.backends:["rules"];
  const backendSelect=document.getElementById("backend");
  const backendStatic=document.getElementById("backend-static");
  backendSelect.innerHTML=available.map(b=>`<option value="${esc(b)}">${esc(labels[b]||b)}</option>`).join("");
  const canChoose=available.length>1;
  backendSelect.hidden=!canChoose;
  backendStatic.hidden=canChoose;
  backendStatic.textContent=labels[available[0]]||available[0];
  document.getElementById("privacy-note").hidden=CFG.deployment_mode!=="public";
  const generic=CFG.repository_import&&CFG.repository_import.generic_https_git==="local-osv-scanner";
  const privateGithub=Boolean(CFG.repository_import&&CFG.repository_import.github_private_with_token);
  document.getElementById("repo-title").textContent="Import a repository";
  document.getElementById("repo-help").textContent=generic
    ?`GitHub uses its Dependency Graph SBOM${privateGithub?" with the access granted to the local token":""}. Other HTTPS Git repositories supported by this deployment are cloned into a disposable local directory and statically inspected with OSV-Scanner; repository code and package managers are never executed.`
    :privateGithub
      ?"GitHub repositories use the access granted to this local deployment's token and the Dependency Graph SPDX SBOM API without cloning or executing repository code."
      :"This deployment fetches GitHub SPDX SBOMs through the Dependency Graph API without cloning or executing repository code.";
}
async function loadTargets(){
  TARGETS=await api("GET","/api/targets");
  if(!TARGETS.some(t=>t.id===selectedTarget))selectedTarget=TARGETS[0]?.id||null;
  renderTargets();updateKpis();
}
async function loadSummaries(){
  const summaries=await api("GET","/api/summaries");RESULTS=new Map(summaries.map(summary=>[summary.target_id,summary]));renderResults();
}
async function resumeActiveJobs(){
  // Read jobs before summaries: a run finishing between these requests is
  // either watched below or already present in the committed summaries.
  const jobs=await api("GET","/api/jobs?latest=1");
  await loadSummaries();
  for(const job of jobs){
    if(!TARGETS.some(t=>t.id===job.target_id))continue;
    if(job.state==="failed"){RESULTS.delete(job.target_id);STATUS.set(job.target_id,{state:"failed",error:job.error});}
    else if(job.state==="succeeded"&&job.summary){STATUS.delete(job.target_id);RESULTS.set(job.target_id,job.summary);}
    else if(["queued","running"].includes(job.state)){RESULTS.delete(job.target_id);watchJob(job.target_id,job.job_id);}
  }
  let pending=[];try{pending=JSON.parse(sessionStorage.getItem("patchtriage-queue")||"[]");}catch{}
  if(Array.isArray(pending))for(const item of pending){
    const target=TARGETS.find(t=>t.id===item.id);
    if(target?.source_file&&target.input_revision===item.revision&&!jobs.some(j=>j.target_id===item.id&&j.created_at>=item.queuedAt))enqueue(item.id,item.backend,item.queuedAt);
  }
  renderResults();pumpQueue();
}

function contextTags(target){
  const exposure=target.system_exposure||"unknown",mission=target.mission_impact||"unknown",safety=target.safety_impact||"unknown";
  const named=value=>value==="unknown"?"Not assessed":SSVC_LABELS[value]||value;
  const tags=[["Exposure",exposure,exposure==="open"?"hot":""],["Mission impact",mission,""],["Safety impact",safety,""]].map(([label,value,tone])=>`<span class="tag ${value==="unknown"?"warn":tone}">${label}: ${esc(named(value))}</span>`);
  const bod=target.bod2604_applicability||"unknown";
  if(bod==="required"||bod==="voluntary")tags.push(`<span class="tag">BOD 26-04 ${bod} · PE ${esc(target.publicly_exposed||"unknown")}</span>`);
  if(target.demo)tags.push('<span class="tag demo">offline demo</span>');
  return tags.join("");
}
function renderTargets(){
  const list=document.getElementById("targetlist");
  if(!TARGETS.length){list.innerHTML='<div class="hint">Your systems will appear here.</div>';return;}
  list.innerHTML=TARGETS.map(target=>{
    const status=STATUS.get(target.id),result=RESULTS.get(target.id);
    const label=status?({queued:"Waiting to run",running:"Assessing…",reconnecting:"Reconnecting…",disconnected:"Connection interrupted",interrupted:"Run status unavailable",failed:"Assessment failed"}[status.state]||status.state):result?`${result.total} findings · ${result.top_ssvc_decision||"No findings"}`:target.source_file?"Ready to run":"Add evidence to continue";
    return `<article class="target ${target.id===selectedTarget?"selected":""}" data-id="${esc(target.id)}"><button class="targetselect" data-action="select" aria-pressed="${target.id===selectedTarget}"><span class="targetname">${esc(target.name)}</span><span class="targetmeta">${esc(target.demo?"Bundled offline evidence":target.source_name||"No evidence attached")}</span><span class="targetstate ${status?.state==="failed"?"failed":""}">${esc(label)}</span></button></article>`;
  }).join("");
  setBusy();
}

function updateKpis(){
  const values=[...RESULTS.entries()].filter(([id])=>!STATUS.has(id)).map(([,r])=>r);
  const totalFindings=values.reduce((n,r)=>n+r.total,0);
  const verified=values.reduce((n,r)=>n+r.audit_verified,0);
  document.getElementById("k-targets").textContent=TARGETS.length;
  document.getElementById("k-kev").textContent=values.reduce((n,r)=>n+r.kev,0);
  document.getElementById("k-immediate").textContent=values.reduce((n,r)=>n+r.outcomes.immediate,0);
  document.getElementById("k-audit").textContent=totalFindings?Math.round(verified/totalFindings*100)+"%":"—";
  const points=values.reduce((n,r)=>n+((r.decision_quality||{}).points_total||0),0);
  const authoritative=values.reduce((n,r)=>n+((r.decision_quality||{}).authoritative||0),0);
  document.getElementById("k-authoritative").textContent=points?Math.round(authoritative/points*100)+"%":"—";
}
function compareBlock(summary){
  const c=summary.comparison;if(!c)return `<div class="emptyresult"><b>No findings to compare</b><span>${esc(summary.result_message||"The attached evidence contained no vulnerability records.")}</span></div>`;
  const maximum=Math.max(1,c.kev_total);const o=c.outcome||{};
  const coverage=c.kev_total?`${o.kev_coverage_pct}%`:"n/a";
  const urgent=c.urgent&&c.urgent.total?`${o.urgent_coverage_pct}%`:"n/a";
  return `<div class="microtitle">Outcome at a ${c.k}-finding review budget</div>
    <div class="outcomegrid">
      <div class="outcomemicro"><b>${esc(o.review_reduction_pct==null?"n/a":o.review_reduction_pct+"%")}</b><span>smaller first-pass queue</span></div>
      <div class="outcomemicro"><b>${esc(coverage)}</b><span>KEV coverage</span></div>
      <div class="outcomemicro" title="SSVC's own Immediate and Out-of-Cycle decisions that fit in the budget. A self-consistency check, not an effectiveness measure."><b>${esc(urgent)}</b><span>Urgent within budget</span></div>
    </div>
    <div class="microtitle">Known-exploited findings surfaced</div>
    <div class="barrow"><span>CVSS only</span><div class="track"><div class="fill" style="width:${pct(c.kev.cvss,maximum)}%"></div></div><span class="barvalue">${c.kev.cvss}/${c.kev_total}</span></div>
    <div class="barrow"><span>EPSS only</span><div class="track"><div class="fill epss" style="width:${pct(c.kev.epss,maximum)}%"></div></div><span class="barvalue">${c.kev.epss}/${c.kev_total}</span></div>
    <div class="barrow"><span>KEV first</span><div class="track"><div class="fill epss" style="width:${pct(c.kev.kev,maximum)}%"></div></div><span class="barvalue">${c.kev.kev}/${c.kev_total}</span></div>
    <div class="barrow"><span>SSVC context</span><div class="track"><div class="fill pt" style="width:${pct(c.kev.ssvc,maximum)}%"></div></div><span class="barvalue">${c.kev.ssvc}/${c.kev_total}</span></div>
    <div class="comparefoot">KEV-first is now an explicit baseline. SSVC may rank a KEV below another finding when your exposure and human impact justify a different deployment action. “Urgent within budget” counts SSVC's own decisions, so it checks consistency, not whether SSVC reduces risk.${compareContext(c)}</div>`;
}
function compareContext(c){
  const x=c.context||{},parts=[];
  if(x.findings!=null)parts.push(`${x.findings} findings compared`);
  if(x.epss_missing)parts.push(`${x.epss_missing} without EPSS (sorted as 0)`);
  if(x.cvss_missing)parts.push(`${x.cvss_missing} without CVSS (sorted as 0)`);
  if(x.kev_unknown)parts.push(`${x.kev_unknown} with an unresolved KEV lookup, counted as not listed`);
  if((c.boundary_ties||[]).length)parts.push(`the top-${c.k} cut falls inside a tie for ${c.boundary_ties.join(", ")}, so those counts depend on input order`);
  return parts.length?` ${esc(parts.join("; "))}.`:"";
}
function explainBlock(summary){
  const x=summary.explanation;if(!x)return `<div class="emptyresult"><b>${summary.result_state==="coverage_incomplete"?"Coverage incomplete":summary.result_state==="no_findings"?"No findings reported":"No decision explanation available"}</b><span>${esc(summary.result_message||"Inspect the full report for input and processing details.")}</span></div>`;
  const s=x.ssvc||{};const pointKeys=[["exploitation","Exploitation"],["system_exposure","System Exposure"],["automatable","Automatable"],["human_impact","Human Impact"]];
  const flow=pointKeys.map(([key,label])=>{const p=s[key]||{};return `<div class="factor"><span>${esc(label)}</span><b>${esc(p.label||"Unknown")}</b><small>${esc(p.confidence||"low")} confidence · ${esc(p.source||"missing")}</small></div>`;}).join("");
  const cvss=x.cvss==null?"Not available":Number(x.cvss).toFixed(1);
  const epss=x.epss==null?"Not available":`${(Number(x.epss)*100).toFixed(1)}%`;
  const kevStatus=(x.retrieval_status||{}).kev;const kevLabel=kevStatus==="failed"?"Lookup failed":x.kev?"Listed":kevStatus==="not_listed"?"Not listed":"Not confirmed";
  const signals=[["CVSS",cvss],["EPSS (30 day)",epss],["CISA KEV",kevLabel],["Fix",x.fix_label||(x.has_fix?"Available":"Not supplied")]].map(([label,value])=>`<div class="signal"><span>${esc(label)}</span><b>${esc(value)}</b></div>`).join("");
  const marks={confirmed:"✓",attention:"!",unknown:"?","not-observed":"–"};
  const checks=(x.checks||[]).map(item=>`<li><span class="evidenceicon ${esc(item.status)}">${marks[item.status]||"·"}</span><span><strong>${esc(item.label)}</strong><small>${esc(item.value)}</small></span></li>`).join("");
  const advisories=(x.advisories||[]).map(a=>a.url
    ?`<a href="${esc(a.url)}" target="_blank" rel="noopener">${esc(a.source.toUpperCase())} · ${esc(a.advisory_id)} ↗</a>`
    :`<span>${esc(a.source.toUpperCase())} · ${esc(a.advisory_id)}</span>`).join("");
  return `<div class="microtitle">Why ${esc(s.decision_label||x.outcome_label)}?</div>
    <div class="basis">${esc(x.basis)}</div>
    <div class="ssvcflow">${flow}</div>
    <div class="decisionline"><span>SSVC Deployer · ${esc(s.model||"")}</span><b>${esc(s.decision_label||"Unknown")}</b></div>
    <div class="decisionnote"><b>Categorical outcome — no aggregate SSVC score.</b> Supporting signals remain visible. Inside the same outcome, SSVC decision points are compared first, followed by EPSS and CVSS tie-breakers; none are added together into a score.</div>
    <div class="signalgrid">${signals}</div>
    ${bodBlock(x)}
    ${(x.needs_confirmation||[]).length?`<div class="confirmbar">Confirm inferred inputs: ${esc(x.needs_confirmation.map(v=>String(v).replaceAll("_"," ")).join(", "))}. Conservative defaults remain active until reviewed.</div>`:""}
    ${checks?`<ul class="evidence" aria-label="Decision evidence checklist">${checks}</ul>`:""}
    ${aiExplanationBlock(x.ai_explanation)}
    ${advisories?`<div class="advisoryline">${advisories}</div>`:""}`;
}
function aiExplanationBlock(ai){
  // AI text is supporting prose only; the outcome above never comes from it.
  if(!ai||!(ai.text||(ai.remediation_steps||[]).length||(ai.uncertainties||[]).length))return "";
  const flagged=ai.verified===false;
  const status=flagged?`⚑ Flagged by the audit: ${(ai.flags||[]).join(", ")}. Rely on the decision path above.`:ai.verified?"✓ Numbers and action checked against the evidence. Other statements are not verified.":"Not audited.";
  const list=(items,label)=>(items||[]).length?`<ul aria-label="${esc(label)}">${items.map(item=>`<li>${esc(item)}</li>`).join("")}</ul>`:"";
  const uncertain=(ai.uncertainties||[]).length?`<div class="aisub">Uncertainties</div>${list(ai.uncertainties,"AI-stated uncertainties")}`:"";
  return `<div class="aiexplain" role="note" title="${esc(ai.limitations||"")}"><b>AI explanation</b> <span>· not used for the decision</span><span class="aistatus${flagged?" flagged":""}">${esc(status)}</span>${ai.text?`<div>${esc(ai.text)}</div>`:""}${list(ai.remediation_steps,"AI-suggested remediation steps")}${uncertain}</div>`;
}
function ssvcInputSelect(field,item){
  const point=item[field]||{},override=(item.override||{})[field]||"auto";
  const choices=field==="exploitation"
    ?[["auto",`Use evidence/default (${point.label||"Unknown"})`],["none","None"],["public_poc","Public PoC"],["active","Active"]]
    :[["auto",`Use evidence/default (${point.label||"Unknown"})`],["no","No"],["yes","Yes"]];
  return `<select data-field="${field}" aria-label="${field} for ${esc(item.vuln_id)}">${choices.map(([value,label])=>`<option value="${value}" ${override===value?"selected":""}>${esc(label)}</option>`).join("")}</select><span class="inputsource">${esc(point.source||"No source")} · ${esc(point.confidence||"low")} confidence</span>`;
}
function ssvcInputBlock(summary){
  const inputs=summary.ssvc_inputs||[];if(!inputs.length)return "";
  const total=summary.ssvc_inputs_total==null?inputs.length:summary.ssvc_inputs_total;
  const review=summary.ssvc_inputs_review_total==null?inputs.filter(item=>item.needs_review).length:summary.ssvc_inputs_review_total;
  const visible=inputs.slice(0,(CFG.limits&&CFG.limits.ssvc_review_rows)||250);
  const rows=visible.map(item=>`<tr data-key="${esc(item.finding_key)}" data-exploitation="${esc((item.override||{}).exploitation||"auto")}" data-automatable="${esc((item.override||{}).automatable||"auto")}">
    <td><b class="cve">${esc(item.vuln_id)}</b><span class="inputsource">${esc(item.package)}</span></td>
    <td>${ssvcInputSelect("exploitation",item)}</td>
    <td>${ssvcInputSelect("automatable",item)}</td>
    <td>${item.needs_review?'<span class="reviewflag">Review requested</span>':'Confirmed / evidence-backed'}</td>
  </tr>`).join("");
  return `<details class="ssvcinputreview" open><summary>Review vulnerability-specific SSVC inputs · ${review} need confirmation</summary>
    <p>CERT/CC defines Exploitation and Automatable per vulnerability. PatchTriage uses authoritative evidence or the official conservative default; select a value only when an analyst can confirm it.</p>
    ${total>visible.length?`<p>Showing the highest-priority ${visible.length} of ${total} findings. Only changed rows are submitted; use the CLI for bulk review.</p>`:""}
    <table class="ssvcinputtable"><thead><tr><th>Finding</th><th>Exploitation (E)</th><th>Automatable (A)</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table>
    <div class="ssvcinputactions"><button class="btn primary small save-ssvc-inputs">Save inputs and rerun</button></div>
  </details>`;
}
function reportFilename(summary){return "patchtriage-"+(String(summary.name||summary.target_id).toLowerCase().replace(/[^a-z0-9._-]+/g,"-").replace(/^-+|-+$/g,"").slice(0,60)||"report")+".html";}
const OUTCOME_ORDER=[["immediate","Immediate","Act now · example local SLA 3 days"],["out_of_cycle","Out-of-Cycle","Next opportunity · example SLA 14 days"],["scheduled","Scheduled","Normal maintenance · example SLA 30 days"],["defer","Defer","Monitor · example review at 90 days"]];
const OUTCOME_COLOR={immediate:"var(--c-immediate)",out_of_cycle:"var(--c-outofcycle)",scheduled:"var(--c-scheduled)",defer:"var(--c-defer)"};
const OUTCOME_KEY={"Immediate":"immediate","Out-of-Cycle":"out_of_cycle","Scheduled":"scheduled","Defer":"defer"};
function donutSvg(outcomes,size,caption){
  const total=OUTCOME_ORDER.reduce((n,[k])=>n+(outcomes[k]||0),0),stroke=Math.max(6,Math.round(size*.085)),r=(size-stroke)/2-2,cx=size/2,cy=size/2;
  const circ=2*Math.PI*r,gap=OUTCOME_ORDER.filter(([k])=>outcomes[k]>0).length>1?4:0;let offset=0;
  const segs=total?OUTCOME_ORDER.filter(([k])=>outcomes[k]).map(([k,label])=>{
    const n=outcomes[k],len=Math.max(0,n/total*circ-gap);
    const seg=`<circle class="seg" cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${OUTCOME_COLOR[k]}" stroke-width="${stroke}" stroke-dasharray="${len} ${circ-len}" stroke-dashoffset="${-offset}" transform="rotate(-90 ${cx} ${cy})"><title>${esc(label)}: ${n} of ${total} (${Math.round(n/total*100)}%)</title></circle>`;
    offset+=n/total*circ;return seg;
  }).join(""):`<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="var(--line)" stroke-width="${stroke}"></circle>`;
  const text=OUTCOME_ORDER.map(([k,label])=>`${label} ${outcomes[k]||0}`).join(", ");
  return `<svg class="donut" width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" role="img" aria-label="${esc(caption)}: ${esc(text)}">${segs}${size>=100?`<text class="donutlabel" x="${cx}" y="${cy+3}" text-anchor="middle">${total}</text><text class="donutsub" x="${cx}" y="${cy+20}" text-anchor="middle">findings</text>`:`<text class="donutsub" x="${cx}" y="${cy+4}" text-anchor="middle">${total}</text>`}</svg>`;
}
function renderOutcomeSummary(){
  const el=document.getElementById("outcomesummary");if(!el)return;
  const totals={immediate:0,out_of_cycle:0,scheduled:0,defer:0};
  RESULTS.forEach(r=>OUTCOME_ORDER.forEach(([k])=>totals[k]+=((r.outcomes||{})[k]||0)));
  const total=Object.values(totals).reduce((a,b)=>a+b,0);
  // Part of a whole across four ordered outcomes: one segmented bar, with every
  // count and share written out so color is never the only cue.
  const pct=k=>total?Math.round(totals[k]/total*100):0;
  const segs=total?OUTCOME_ORDER.filter(([k])=>totals[k]).map(([k,label])=>`<span class="seg" style="flex-grow:${totals[k]};background:${OUTCOME_COLOR[k]}" title="${esc(label)}: ${totals[k]} of ${total} (${pct(k)}%)"></span>`).join(""):"";
  const rows=OUTCOME_ORDER.map(([k,label,meaning])=>`<div class="outcomerow${totals[k]?"":" zero"}" title="${esc(meaning)}"><div class="name"><i style="background:${OUTCOME_COLOR[k]}" aria-hidden="true"></i>${esc(label)}</div><div class="count">${totals[k]}<small>${total?pct(k)+"%":"—"}</small></div></div>`).join("");
  const targets=`${RESULTS.size} target${RESULTS.size===1?"":"s"} assessed`;
  el.innerHTML=`<div class="summaryhead"><div class="headline"><b>${total}</b> finding${total===1?"":"s"}</div><span>${total?targets:RESULTS.size?targets+" · no findings":"Run triage to see outcomes"}</span></div>
    <div class="outcomebar" role="img" aria-label="SSVC outcomes across all assessed targets: ${esc(OUTCOME_ORDER.map(([k,label])=>`${label} ${totals[k]}`).join(", "))}">${segs}</div>
    <div class="outcomerows">${rows}</div>`;
}
function breakdownBlock(summary){
  const o=summary.outcomes||{};const total=OUTCOME_ORDER.reduce((n,[k])=>n+(o[k]||0),0);if(!total)return "";
  const chips=OUTCOME_ORDER.map(([k,label])=>`<span class="chip"><i style="background:${OUTCOME_COLOR[k]}" aria-hidden="true"></i>${esc(label)} <b>${o[k]||0}</b></span>`).join("");
  return `<div class="breakdown">${donutSvg(o,72,"SSVC outcomes for "+summary.name)}<div><div class="microtitle">Outcome breakdown · ${total} findings</div><div class="chips">${chips}</div></div></div>`;
}
const TREE_LEVELS=[
  ["exploitation","Exploitation",[["none","None"],["public_poc","Public PoC"],["active","Active"]]],
  ["system_exposure","System Exposure",[["small","Small"],["controlled","Controlled"],["open","Open"]]],
  ["automatable","Automatable",[["no","No"],["yes","Yes"]]],
  ["human_impact","Human Impact",[["low","Low"],["medium","Medium"],["high","High"],["very_high","Very High"]]]];
function treeSvg(path,width=1000){
  // Let the gaps and nodes grow with the pane, keeping labels at a readable size.
  const W=Math.max(780,Math.floor(width)),H=206,top=36,nodeH=30,P=path.points||{};
  const gap=Math.max(13,Math.round((W-620)*.068)),nodeW=Math.floor((W-48-gap*5)/6);
  const rootW=nodeW+20,colX=Array.from({length:6},(_,i)=>14+i*(nodeW+gap)+(i?20:0)),leafW=nodeW;
  const ys=n=>Array.from({length:n},(_,i)=>top+(H-top-12)*(i+0.5)/n);
  let edges="",nodes="",prev={x:colX[0]+rootW,y:top+(H-top-12)/2};
  const clip=(v,n)=>{v=String(v||"");return v.length>n?v.slice(0,n-1)+"…":v;};
  // The selected edge draws in once per column so a new finding reads left to right.
  const onEdge=level=>` pathLength="1" style="--step:${level}"`;
  nodes+=`<g class="node root"><rect x="${colX[0]}" y="${prev.y-28}" width="${rootW}" height="56" rx="8"></rect><text class="cve" x="${colX[0]+14}" y="${prev.y-4}">${esc(clip(path.vuln_id,Math.floor((rootW-24)/7.6)))}</text><text class="asset" x="${colX[0]+14}" y="${prev.y+15}">${esc(clip(path.asset,Math.floor((rootW-24)/8)))}</text><title>${esc(path.asset)} · ${esc(path.package)} ${esc(path.version)} · ${esc(path.vuln_id)}</title></g>`;
  const heads=["Finding","Exploitation","System Exposure","Automatable","Human Impact","SSVC outcome"].map((h,i)=>`<text class="colhead" x="${colX[i]+(i?nodeW/2:14)}" y="22" text-anchor="${i?"middle":"start"}">${h}</text>`).join("");
  let hiYs=[];
  TREE_LEVELS.forEach(([key,,values],level)=>{
    const x=colX[level+1],y=ys(values.length),chosen=(P[key]||{}).value,assumed=(P[key]||{}).needs_confirmation;let next=null;
    values.forEach(([value,label],i)=>{
      const on=value===chosen,flag=on&&assumed;
      edges+=`<path class="edge${on?" on":""}"${on?onEdge(level):""} d="M${prev.x} ${prev.y} C ${prev.x+gap*.56} ${prev.y}, ${x-gap*.56} ${y[i]}, ${x} ${y[i]}"></path>`;
      nodes+=`<g class="node${on?" on":""}${flag?" assumed":""}"><rect x="${x}" y="${y[i]-nodeH/2}" width="${nodeW}" height="${nodeH}" rx="7"></rect><text x="${x+nodeW/2}" y="${y[i]+4.5}" text-anchor="middle">${esc(label)}</text>${flag?`<g class="assumedbadge"><circle cx="${x+nodeW}" cy="${y[i]-nodeH/2}" r="8"></circle><text x="${x+nodeW}" y="${y[i]-nodeH/2+4}" text-anchor="middle">?</text></g>`:""}<title>${esc(label)}${on?` · ${(P[key]||{}).source||""}${assumed?" · conservative default, needs confirmation":""}`:""}</title></g>`;
      if(on)next={x:x+nodeW,y:y[i]};
    });
    if(level===3)hiYs=y;
    prev=next||prev;
  });
  (path.branches||[]).forEach((branch,i)=>{
    const on=branch.human_impact===(P.human_impact||{}).value,k=branch.decision,x=colX[5],y=hiYs[i],sx=colX[4]+nodeW;
    edges+=`<path class="edge${on?" on final":""}"${on?onEdge(4):""} data-outcome="${esc(k)}" d="M${sx} ${y} L ${x} ${y}"></path>`;
    nodes+=`<g class="leaf ${on?"on":"off"}" data-outcome="${esc(k)}"><rect x="${x}" y="${y-nodeH/2}" width="${leafW}" height="${nodeH}" rx="7"></rect><circle class="dot" cx="${x+14}" cy="${y}" r="3.5"></circle><text x="${x+26}" y="${y+4.5}">${esc(branch.decision_label)}</text><title>Human Impact ${esc(branch.human_impact_label)} → ${esc(branch.decision_label)}</title></g>`;
  });
  const grid=`<defs><pattern id="treegrid" width="16" height="16" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r="1"></circle></pattern></defs><rect class="grid" width="${W}" height="${H}" fill="url(#treegrid)"></rect>`;
  return `<svg class="tree" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(pathSentencePlain(path))}">${grid}${heads}${edges}${nodes}</svg>`;
}
function pathSentencePlain(path){const P=path.points||{};return `${path.asset}: ${path.vuln_id} in ${path.package} ${path.version} — Exploitation ${(P.exploitation||{}).label}, System Exposure ${(P.system_exposure||{}).label}, Automatable ${(P.automatable||{}).label}, Human Impact ${(P.human_impact||{}).label} → ${path.decision_label}`;}
function pathDetail(path){
  const P=path.points||{};
  const sources=TREE_LEVELS.map(([key,label])=>{const point=P[key]||{};return `<div class="pathsource ${point.needs_confirmation?"assumed":""}"><span class="sourcekey">${esc(label)}</span><strong>${esc(point.label||"Unknown")}${point.needs_confirmation?" ?":""}</strong><span class="sourcevia">${esc(point.source||"Source unavailable")}</span></div>`;}).join("");
  const evidence=(path.evidence||[]).map(e=>{const more=e.more?` (+${esc(e.more)} more in the report)`:"";return e.url?`<a href="${esc(e.url)}" target="_blank" rel="noopener">${esc(e.source)} · ${esc(e.label)} ↗${more}</a>`:`<span>${esc(e.source)} · ${esc(e.label)}${more}</span>`;}).join("");
  // Narrow screens scroll the tree sideways, so restate the route and outcome first.
  const steps=TREE_LEVELS.map(([key,label])=>{const point=P[key]||{};return `<li class="pathstep${point.needs_confirmation?" assumed":""}"><span>${esc(label)}</span><b>${esc(point.label||"Unknown")}${point.needs_confirmation?' <i class="assumedmark" title="Conservative default; needs confirmation">?</i>':""}</b></li>`;}).join("");
  return `<ol class="pathsteps" aria-label="Selected path">${steps}<li class="pathstep outcome" data-outcome="${esc(path.decision)}"><span>SSVC outcome</span><b><i class="dot" aria-hidden="true"></i>${esc(path.decision_label)}</b></li></ol>
    <div class="scrollhint" aria-hidden="true">Full tree · scroll sideways</div>
    <div class="treecanvas">${treeSvg(path)}</div>
    <ul class="treelegend" aria-label="Legend"><li><i class="swatch path" aria-hidden="true"></i>Selected path</li><li><i class="swatch assumed" aria-hidden="true">?</i>Assumed input, needs confirmation</li><li><i class="swatch alt" aria-hidden="true"></i>Other outcomes vary Human Impact</li></ul>
    <div class="pathsources">${sources}</div>
    <div class="pathcontext"><span>Human Impact: <b>${esc((P.mission_impact||{}).label)}</b> mission + <b>${esc((P.safety_impact||{}).label)}</b> safety</span>${path.version_source?`<span class="reviewflag">Version inferred: ${esc(path.version_source)}</span>`:""}${path.bod2604?`<span class="policyhint">BOD 26-04: ${esc(path.bod2604.label)}${path.bod2604.applied?"":" · reference only"}</span>`:""}</div>
    ${evidence?`<div class="evidencelinks" aria-label="Vulnerability evidence">${evidence}</div>`:""}`;
}

function treeBlock(summary){
  const paths=summary.decision_paths||[];
  if(!paths.length)return `<div class="emptyresult"><b>${summary.total?"No decision path available":"No findings reported"}</b><span>${esc(summary.result_message||"Review coverage and evidence in the full report.")}</span></div>`;
  const selected=Math.min(VIEWS.get(summary.target_id)?.finding||0,paths.length-1);
  const options=paths.map((path,i)=>`<option value="${i}" ${i===selected?"selected":""}>${esc(path.decision_label)} · ${esc(path.vuln_id)} · ${esc(path.package)} ${esc(path.version)}</option>`).join("");
  return `<section class="treeview" aria-label="Decision path · why each finding reached its SSVC outcome">
    <div class="treepick"><label class="fieldlabel">Finding<select class="treeselect" aria-label="Finding to explain for ${esc(summary.name)}">${options}</select></label>${summary.decision_paths_truncated?`<span class="hint">First ${paths.length} findings; all in report.</span>`:""}</div>
    <div class="treebody">${pathDetail(paths[selected])}</div></section>`;
}

// Overview: every finding's route through the Deployer tree at once. The
// browser only counts the engine's values; it never decides an outcome.
const FLOW_LEVELS=[...TREE_LEVELS,["decision","SSVC outcome",[["defer","Defer"],["scheduled","Scheduled"],["out_of_cycle","Out-of-Cycle"],["immediate","Immediate"]]]];
const FLOW_LABEL=Object.fromEntries(FLOW_LEVELS.map(([key,,values])=>[key,Object.fromEntries(values)]));
function overviewRows(summary){
  if(Array.isArray(summary.overview))return summary.overview;
  // Summaries stored before the overview existed: rebuild from decision paths.
  return (summary.decision_paths||[]).map((p,i)=>{const P=p.points||{};return {finding_key:p.finding_key,vuln_id:p.vuln_id,package:p.package,version:p.version,asset:p.asset,decision:p.decision,decision_label:p.decision_label,
    exploitation:(P.exploitation||{}).value,system_exposure:(P.system_exposure||{}).value,automatable:(P.automatable||{}).value,human_impact:(P.human_impact||{}).value,
    assumed:TREE_LEVELS.map(([k])=>k).filter(k=>(P[k]||{}).needs_confirmation),path:i};});
}
function matchesFilter(row,filter){return Object.entries(filter||{}).every(([k,v])=>row[k]===v);}
function flowSvg(rows,filter){
  const W=1000,top=34,bottom=8,nodeW=132,minH=24,gap=10,colX=[0,217,434,651,868],maxPlot=278,base=4*minH+3*gap;
  // Every finding passes through each column, so the four-value columns are the
  // tallest; size the chart to them instead of leaving empty space for few findings.
  const scale=rows.length?Math.min(16,(maxPlot-base)/rows.length):0,plotH=base+rows.length*scale,H=top+plotH+bottom,active=Object.keys(filter||{}).length>0;
  const nodes={};let svg="";
  FLOW_LEVELS.forEach(([key,label,values],c)=>{
    const counts=values.map(([v])=>rows.filter(r=>r[key]===v).length);
    const heights=counts.map(n=>minH+n*scale),colH=heights.reduce((a,b)=>a+b,0)+gap*(values.length-1);
    let y=top+(plotH-colH)/2;
    values.forEach(([v],i)=>{nodes[key+":"+v]={x:colX[c],y,h:heights[i],n:counts[i]};y+=heights[i]+gap;});
    svg+=`<text class="colhead" x="${colX[c]+nodeW/2}" y="16" text-anchor="middle">${esc(label)}</text>`;
  });
  // One ribbon per (from, to, outcome), stacked inside each node in outcome order.
  const ribbons=(subset,cls)=>{let out="";const off={};
    for(let c=0;c<FLOW_LEVELS.length-1;c++){
      const [ka,,va]=FLOW_LEVELS[c],[kb,,vb]=FLOW_LEVELS[c+1];
      va.forEach(([a])=>vb.forEach(([b])=>OUTCOME_ORDER.forEach(([o,olabel])=>{
        const n=subset.filter(r=>r[ka]===a&&r[kb]===b&&r.decision===o).length;if(!n)return;
        const p=nodes[ka+":"+a],q=nodes[kb+":"+b],w=n*scale,so=off["o"+ka+a]||0,ti=off["i"+kb+b]||0;
        off["o"+ka+a]=so+w;off["i"+kb+b]=ti+w;
        const y1=p.y+(p.h-p.n*scale)/2+so,y2=q.y+(q.h-q.n*scale)/2+ti,x1=p.x+nodeW,x2=q.x,mx=(x1+x2)/2;
        const title=`${n} finding${n===1?"":"s"}: ${FLOW_LABEL[ka][a]} → ${FLOW_LABEL[kb][b]} · ${olabel}`;
        out+=`<path class="ribbon ${cls}" data-outcome="${esc(o)}" data-flow='${esc(JSON.stringify({[ka]:a,[kb]:b,decision:o}))}' tabindex="${cls==="base"?0:-1}" role="button" aria-label="${esc(title)} · filter the list" d="M${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2} L ${x2} ${y2+w} C ${mx} ${y2+w}, ${mx} ${y1+w}, ${x1} ${y1+w} Z"><title>${esc(title)}</title></path>`;
      })));
    }
    return out;};
  svg+=ribbons(rows,active?"base dim":"base");
  if(active)svg+=ribbons(rows.filter(r=>matchesFilter(r,filter)),"hit");
  FLOW_LEVELS.forEach(([key,,values],c)=>values.forEach(([v,label])=>{
    const node=nodes[key+":"+v],leaf=key==="decision",on=active&&filter[key]===v,hits=active?rows.filter(r=>r[key]===v&&matchesFilter(r,filter)).length:node.n;
    const title=`${FLOW_LABEL[key][v]}: ${node.n} finding${node.n===1?"":"s"}${node.n?" · filter the list":""}`,x=colX[c],mid=node.y+node.h/2;
    svg+=`<g class="flownode${leaf?" leaf":""}${node.n?"":" empty"}${on?" on":""}"${leaf?` data-outcome="${esc(v)}"`:""}${node.n?` data-flow='${esc(JSON.stringify({[key]:v}))}' tabindex="0" role="button"`:""} aria-label="${esc(title)}"><rect x="${x}" y="${node.y}" width="${nodeW}" height="${node.h}" rx="6"></rect>${leaf?`<circle class="dot" cx="${x+12}" cy="${mid}" r="3.5"></circle>`:""}<text x="${x+(leaf?22:10)}" y="${mid+4.5}">${esc(label)}</text><text class="count" x="${x+nodeW-10}" y="${mid+4.5}" text-anchor="end">${active&&hits!==node.n?`${hits}/`:""}${node.n}</text><title>${esc(title)}</title></g>`;
  }));
  return `<svg class="flowchart" viewBox="0 0 ${W} ${H}" role="group" aria-label="Decision flow of ${rows.length} findings through the SSVC Deployer tree">${svg}</svg>`;
}
// The chart and the filters use every row; only the list is limited, because
// thousands of rows make every screen slow.
const OVERVIEW_LIST_ROWS=250;
function overviewBlock(summary){
  const rows=overviewRows(summary);
  if(!rows.length)return `<div class="emptyresult"><b>${summary.result_state==="coverage_incomplete"?"Coverage incomplete":summary.total?"No decision path available":"No findings reported"}</b><span>${esc(summary.result_message||"Review coverage and evidence in the full report.")}</span></div>`;
  const filter=VIEWS.get(summary.target_id)?.filter||{},active=Object.keys(filter).length>0,shown=rows.filter(r=>matchesFilter(r,filter));
  const filterText=Object.entries(filter).map(([k,v])=>`${FLOW_LEVELS.find(l=>l[0]===k)[1]}: ${FLOW_LABEL[k][v]}`).join(", ");
  const cell=(row,key)=>`${esc(FLOW_LABEL[key][row[key]]||row[key]||"—")}${(row.assumed||[]).includes(key)?' <span class="assumedmark" title="Conservative default; needs confirmation">?</span>':""}`;
  const body=shown.slice(0,OVERVIEW_LIST_ROWS).map(row=>`<tr><td><span class="outcomepill ${esc(String(row.decision).replaceAll("_","-"))}"><i style="background:${OUTCOME_COLOR[row.decision]||"var(--c-defer)"}" aria-hidden="true"></i>${esc(row.decision_label)}</span></td>
    <td>${row.path!=null?`<button class="textbutton openpath" data-path="${esc(row.path)}" title="Open this finding's decision path">${esc(row.vuln_id)}</button>`:`<span class="cve">${esc(row.vuln_id)}</span>`}${row.kev?' <span class="tag hot">KEV</span>':""}</td>
    <td>${esc(row.package)} <span class="hint">${esc(row.version||"")}</span></td><td class="hint">${esc(row.asset||"")}</td>
    <td>${cell(row,"exploitation")}</td><td>${cell(row,"system_exposure")}</td><td>${cell(row,"automatable")}</td><td>${cell(row,"human_impact")}</td></tr>`).join("");
  return `<section class="overview" aria-label="All findings at a glance">
    <div class="overviewhead"><h3>How ${rows.length} finding${rows.length===1?"":"s"} reached their outcome</h3><span>Ribbon width is the number of findings; color is the SSVC outcome. Select a box or ribbon to filter the list.</span></div>
    <div class="flowoutcomes" role="group" aria-label="Filter by SSVC outcome">${FLOW_LEVELS[4][2].slice().reverse().map(([k,label])=>{const n=rows.filter(r=>r.decision===k).length;return `<button class="flowoutcome" data-outcome="${esc(k)}"${n?` data-flow='${esc(JSON.stringify({decision:k}))}'`:" disabled"} aria-pressed="${filter.decision===k&&Object.keys(filter).length===1}"><i class="dot" aria-hidden="true"></i>${esc(label)}<b>${n}</b></button>`;}).join("")}</div>
    <div class="scrollhint" aria-hidden="true">Full flow · scroll sideways</div>
    <div class="treecanvas flowcanvas">${flowSvg(rows,filter)}</div>
    <div class="overviewbar" aria-live="polite"><span>${active?`Showing ${shown.length} of ${rows.length} · ${esc(filterText)}`:`All ${rows.length} findings, most urgent first`}</span>${active?'<button class="btn small clearflow">Clear filter</button>':""}</div>
    ${summary.overview_truncated?`<p class="hint">Showing the highest-priority ${rows.length} of ${summary.total} findings; the full report lists every finding.</p>`:""}
    ${shown.length>OVERVIEW_LIST_ROWS?`<p class="hint">Listing the first ${OVERVIEW_LIST_ROWS} of ${shown.length}. Select a box or ribbon to narrow the list, or open the full report.</p>`:""}
    <div class="queuewrap"><table class="queuetable overviewtable"><thead><tr><th>SSVC outcome</th><th>Finding</th><th>Package</th><th>Asset</th><th>Exploitation</th><th>Exposure</th><th>Automatable</th><th>Human Impact</th></tr></thead><tbody>${body}</tbody></table></div>
    <ul class="treelegend" aria-label="Legend"><li><i class="swatch assumed" aria-hidden="true">?</i>Assumed input, needs confirmation</li><li>Select a CVE to open its decision path</li></ul>
  </section>`;
}

const OBLIGATIONS={remediate:"Remediate",remediate_at_next_major_upgrade:"Remediate at next major upgrade",forensic_triage:"Forensic triage"};
const RULES={ssvc_only:"SSVC workflow (BOD not applied)",bod_maximum:"BOD 26-04 maximum",workflow_target_stricter:"Workflow target is stricter",bod_fix_on_upgrade:"BOD: fix on system upgrade",bod_unresolved_provisional:"Provisional: BOD inputs unresolved"};
function bodCell(b){
  if(!b)return "—";
  const provisional=b.status!=="resolved";
  return `<span class="bodcell ${b.applied?"":"reference"}"><b>${esc(b.label)}</b>${provisional?` <span class="reviewflag">provisional · ${esc(b.unresolved_findings)} unresolved</span>`:""}${b.forensic_triage&&!/forensic/i.test(b.label)?' <span class="kindtag mitigate">Forensic triage</span>':""}<span class="cves">${b.applied?esc(b.applicability==="required"?"Required":"Voluntary"):"Reference only"}</span></span>`;
}
function effectiveCell(item){
  if(!item.effective_rule)return "—";
  const days=item.effective_deadline_days==null?"No numeric deadline":`≤ ${esc(item.effective_deadline_days)} days`;
  const extra=(item.obligations||[]).filter(o=>o!=="remediate").map(o=>OBLIGATIONS[o]||o);
  return `<b class="num">${days}</b><span class="cves">${esc(RULES[item.effective_rule]||item.effective_rule)}${extra.length?" · also: "+esc(extra.join(", ")):""}</span>`;
}
function policyMetric(p){
  if(!p||!p.evaluated)return "";
  const scope=p.applied?"applied":"reference only";
  return `<span class="metric ${p.unresolved?"alert":""}">BOD 26-04 ${scope}: ${p.resolved}/${p.evaluated} resolved${p.unresolved?`, ${p.unresolved} unresolved`:""}${p.forensic_triage?`, ${p.forensic_triage} forensic triage`:""}</span>`;
}
function bodBlock(x){
  const b=x.bod2604,e=x.effective;if(!b)return "";
  const names={in_kev:"In KEV",publicly_exposed:"Publicly Exposed",automatable:"Automatable",technical_impact:"Technical Impact"};
  const inputs=Object.entries(b.inputs||{}).map(([key,p])=>`<div class="factor"><span>${esc(names[key]||key)}</span><b>${p.resolved?esc(String(p.value).replace(/^./,c=>c.toUpperCase())):"Unresolved"}</b><small>${esc(p.source)}${p.defaulted?" · CISA default":""}</small><small>${esc(p.basis)}</small></div>`).join("");
  const outcome=b.status==="resolved"?esc(b.outcome_label):`Unresolved · provisional ${esc(b.provisional_label)}`;
  const obligations=(b.obligations||[]).map(o=>OBLIGATIONS[o]||o).join(", ");
  return `<div class="bodpanel"><div class="microtitle">CISA BOD 26-04 · separate policy result</div>
    <div class="decisionline"><span>${esc(b.policy)} · ${esc(b.applied?b.applicability:"reference only")}</span><b>${outcome}</b></div>
    <div class="ssvcflow">${inputs}</div>
    <div class="decisionnote"><b>${esc(b.definition)}</b> Obligations: ${esc(obligations)}. ${esc(b.applicability_note)}</div>
    ${b.status!=="resolved"?`<div class="confirmbar">Confirm ${esc((b.unresolved_inputs||[]).map(v=>names[v]||v).join(", "))} to resolve the BOD outcome. Candidates: ${esc((b.candidate_outcomes||[]).join(", "))}.</div>`:""}
    ${e?`<div class="decisionnote"><b>Effective action · ${esc(RULES[e.rule]||e.rule)}.</b> ${esc(e.explanation)}</div>`:""}
    <div class="decisionnote">Clock: ${esc(b.deadline_anchor)}${b.kev_date_added?` KEV added ${esc(b.kev_date_added)}.`:""}${b.kev_due_date?` KEV catalog due date ${esc(b.kev_due_date)}.`:""} PatchTriage does not compute an absolute due date because the agency identification date is not recorded.</div>
  </div>`;
}
function queueBlock(summary){
  const queue=summary.action_queue||[];if(!queue.length)return "";
  const rows=queue.map((item,index)=>{
    const label=item.outcome_label||"Unknown",cls=String(label).toLowerCase().replaceAll(" ","-");
    const cves=item.cves||[],more=Math.max(0,(item.finding_count||cves.length)-cves.length);
    const kind=item.kind==="mitigate"?'<span class="kindtag mitigate">No fix</span>':item.kind==="investigate"?'<span class="kindtag mitigate">Review fix</span>':"";
    return `<tr><td class="num">${index+1}</td><td><span class="outcomepill ${esc(cls)}"><i aria-hidden="true"></i>${esc(label)}</span></td>
      <td>${kind}${esc(item.summary)}<span class="cves"><span class="cve">${esc(cves.join(", "))}</span>${more?` and ${more} more`:""}</span></td>
      <td class="num">${item.kev_count?`${esc(item.kev_count)} KEV`:"—"}</td><td class="num">${esc(item.finding_count)}</td>
      <td class="num">${item.deadline_days==null?"—":`≤ ${esc(item.deadline_days)} days`}</td>
      <td>${bodCell(item.bod2604)}</td><td>${effectiveCell(item)}</td></tr>`;}).join("");
  return `<details class="actionqueue" open><summary>Action queue · ${queue.length}${summary.action_queue_truncated?"+":""} package action${queue.length===1?"":"s"}, highest SSVC outcome first</summary>
    <p>One row per package change. The outcome is the most urgent SSVC Deployer outcome among the findings it closes. “Workflow target” is PatchTriage's configurable example timeline, not an SSVC or regulatory deadline.${summary.action_queue_truncated?" Only the first actions are listed here; the full report has every action.":""}</p>
    <div class="queuewrap"><table class="queuetable"><thead><tr><th>#</th><th>SSVC outcome</th><th>Action</th><th>KEV</th><th>Findings</th><th>Workflow target</th><th>BOD 26-04</th><th>Effective</th></tr></thead><tbody>${rows}</tbody></table></div>
  </details>`;
}
function renderResult(summary){
  const hasFindings=summary.total>0,coverage=summary.source?.coverage_status||"unknown";
  const outcome=hasFindings?(summary.top_ssvc_decision||"No decision"):summary.result_state==="coverage_incomplete"?"Partial coverage":"No findings";
  const cls=hasFindings?outcome.toLowerCase().replaceAll(" ","-"):"no-findings";
  const outcomeKey=OUTCOME_ORDER.find(([,label])=>label===outcome)?.[0]||"";
  const view=VIEWS.get(summary.target_id)||{tab:"overview",finding:0};
  const review=summary.ssvc_inputs_review_total||0;
  const tabs=[["overview","Overview",summary.total],["path","Decision path",""],["actions","Action queue",summary.actions],["evidence","Evidence & policy",""],["review","Review inputs",review]];
  const content=view.tab==="overview"?overviewBlock(summary):view.tab==="actions"?(queueBlock(summary)||'<div class="emptyresult"><b>No package actions</b><span>Review the evidence and coverage in the report.</span></div>'):view.tab==="evidence"?`<div class="microtitle">Highest-priority finding · ${esc(summary.explanation?.vuln_id||"No findings")}</div>${explainBlock(summary)}${qualityBlock(summary)}<details class="compare"><summary>Compare ranking methods</summary>${compareBlock(summary)}</details>`:view.tab==="review"?(ssvcInputBlock(summary)||'<div class="emptyresult"><b>No finding inputs to review</b></div>'):treeBlock(summary);
  const warnings=[...(summary.enrichment_errors||[]),...(summary.vendor_errors||[])];
  const context=summary.evaluated_context||{};
  return `<article class="result" style="--top:${OUTCOME_COLOR[outcomeKey]||"var(--line2)"}" data-result="${esc(summary.target_id)}" data-id="${esc(summary.target_id)}">
    <div class="resulthead">
      <div class="prioritybox"><div class="priority ${esc(cls)}" data-outcome="${outcomeKey}">${esc(outcome)}</div><div class="prioritymeaning" title="Highest-priority SSVC outcome">${hasFindings?"Top outcome":"Evidence coverage"}</div><div class="prioritydue">${summary.top_deadline_days==null?"":`workflow ≤ ${esc(summary.top_deadline_days)} days`}</div></div>
      <div><div class="rname">${esc(summary.name)} · ${summary.total} findings · ${summary.actions} actions${summary.demo?" · offline demo":""}</div><div class="action">${esc(summary.top_action||"Assessment completed")}</div>${summary.ai_scope_note?`<div class="rname">${esc(summary.ai_scope_note)}</div>`:""}<div class="resulttools"><button class="textbutton" data-action="edit">Review context</button><button class="textbutton" data-action="manage">Manage evidence</button><button class="textbutton" data-action="run">Run again</button></div></div>
      <div class="reportlinks"><a class="reportlink" href="${esc(summary.report_url)}" target="_blank" rel="noopener">Open full report →</a><a class="reportlink" href="${esc(summary.report_url)}" download="${esc(reportFilename(summary))}">Download HTML report</a></div>
    </div>
    ${(coverage!=="complete"||warnings.length)?`<details class="resultnotice"><summary>${coverage!=="complete"?`Coverage: ${esc(coverage.replaceAll("_"," "))}`:"Evidence lookup warnings"}${warnings.length?` · ${warnings.length} lookup warning(s)`:""} · View details</summary><p>${esc(summary.result_message||"Coverage is limited to the supplied evidence; zero findings does not prove safety.")}</p>${warnings.map(w=>`<p>${esc(w)}</p>`).join("")}</details>`:""}
    <div class="resulttabs" role="tablist" aria-label="Result details">${tabs.map(([key,label,count])=>`<button class="resulttab" role="tab" id="tab-${key}" data-tab="${key}" aria-selected="${view.tab===key}" aria-controls="result-panel" tabindex="${view.tab===key?0:-1}">${label}${count!==""?`<span class="tabcount ${key==="review"&&count?"warn":""}">${count}</span>`:""}</button>`).join("")}</div>
    <div class="resultpanel" id="result-panel" role="tabpanel" aria-labelledby="tab-${view.tab}" tabindex="0">${content}</div>
  </article>`;
}

function qualityBlock(summary){
  const q=summary.decision_quality;
  if(!q||!q.points_total)return "";
  const sources=Object.entries(q.sources||{}).map(([name,count])=>
    `<span class="metric ${name.startsWith("CISA")||name.startsWith("analyst")?"audit":""}">${esc(name)} ${count}</span>`).join("");
  const deEscalated=q.de_escalated
    ? `<span class="metric audit" title="A published CISA assessment was less urgent than the conservative default PatchTriage would otherwise apply. Without it these findings would have been over-prioritized.">${q.de_escalated} de-escalated by CISA assessment</span>`
    : "";
  return `<div class="metricrow">
    <span class="metric"><b>${q.authoritative}/${q.points_total}</b> decision inputs from authority (${q.authoritative_pct}%)</span>
    <span class="metric ${q.assumed?"alert":""}">${q.assumed} assumed by conservative default</span>
    <span class="metric ${q.needs_confirmation?"alert":""}">${q.needs_confirmation} finding(s) need confirmation</span>
    ${deEscalated}${sources}
  </div>`;
}
function targetName(id){const target=TARGETS.find(item=>item.id===id);return target?target.name:id;}
function statusCard(id,status){
  const active=["queued","running","reconnecting"].includes(status.state);
  const disconnected=status.state==="disconnected";
  const title=status.state==="queued"?`Waiting to assess ${targetName(id)}`:status.state==="reconnecting"?`Reconnecting to ${targetName(id)}…`:active?`Assessing ${targetName(id)}…`:disconnected?`Connection interrupted: ${targetName(id)}`:status.state==="interrupted"?`Run status unavailable: ${targetName(id)}`:`Assessment failed: ${targetName(id)}`;
  const message=status.state==="queued"?"This target will start when an assessment slot is available.":status.state==="reconnecting"?"The server may still be working. Retrying the connection; no new assessment is started.":active?"Checking evidence, evaluating SSVC and saving your report. You can select another target or refresh this page.":status.error||"The assessment did not finish.";
  return `<article class="result statecard ${active?"running":"failed"} lightpanel" data-status="${esc(id)}" ${active?'aria-busy="true"':'role="alert"'}><div><strong>${esc(title)}</strong><span>${esc(message)}</span>${active?'<div class="scanline"></div>':disconnected?'<span>Check the existing run before starting a new assessment.</span>':'<span>No decision is shown for this target until a run succeeds. Check the evidence and context, then retry.</span>'}</div>${active?"":`<button class="btn small ${disconnected?"reconnect-run":"retry-run"}" data-id="${esc(id)}">${disconnected?"Reconnect to assessment":"Retry assessment"}</button>`}</article>`;
}
function emptyWorkspace(){return `<div class="empty lightpanel"><div class="emptycontent"><div class="eyebrow">Evidence → decision → action</div><h3>What should you patch first?</h3><p>Add a system and its scan or SBOM. See the next action and the evidence behind every decision.</p><div class="startsteps"><div class="startstep"><b><span>01</span> Add a target</b>Name the system and its context.</div><div class="startstep"><b><span>02</span> Add evidence</b>Upload a scan or import a repository.</div><div class="startstep"><b><span>03</span> Run triage</b>Review the path. Save your report.</div></div><div class="startactions"><button class="btn primary new-target-trigger">+ Add your first target</button><button class="btn demo-trigger">Try the offline demo</button></div></div></div>`;}
function targetSetup(target){
  const ready=target.source_file;
  const buttons=`<div class="startactions">${ready?'<button class="btn primary" data-action="run">Run triage</button>':""}<button class="btn ${ready?"":"primary"}" data-action="import">Upload SBOM</button><button class="btn attach" data-action="repository">Import repository</button></div>`;
  const evidence=ready
    ?`<p class="source ready">${esc(target.source_name||target.source_format)} · ${Math.max(1,Math.round((target.source_size||0)/1024))} KiB · SHA-256 ${esc((target.source_sha256||"").slice(0,12))}</p>${buttons}`
    :`<div class="dropzone"><strong>Drop an SBOM or scan here</strong><p>CycloneDX/SPDX JSON, or Trivy, Grype and OSV scanner JSON. The file stays in this workspace.</p>${buttons}</div>`;
  return `<article class="empty lightpanel" data-id="${esc(target.id)}"><div class="emptycontent"><div class="eyebrow">${ready?"Step 3 · Run triage":"Step 2 · Add evidence"}</div><h3>${esc(target.name)}</h3><p>${ready?"Your evidence is attached. Run triage to produce the decision path and a downloadable report.":"PatchTriage matches the components in your SBOM with known vulnerabilities."}</p><div class="targetsummary">${contextTags(target)}</div>${evidence}<div class="targetactions"><button class="textbutton" data-action="edit">Review context</button><button class="textbutton" data-action="delete">Delete target</button>${RESULTS.has(target.id)?'<button class="textbutton" data-action="view">Back to results</button>':""}</div></div></article>`;
}
const treeSize=typeof ResizeObserver==="undefined"?null:new ResizeObserver(entries=>{
  for(const {target,contentRect} of entries){
    if(!target.isConnected||!contentRect.width)continue;
    const index=target.closest(".treeview").querySelector(".treeselect").selectedIndex;
    const path=RESULTS.get(selectedTarget)?.decision_paths?.[index];
    if(path)target.innerHTML=treeSvg(path,contentRect.width);
  }
});
function renderResults(){
  const results=document.getElementById("results"),target=TARGETS.find(t=>t.id===selectedTarget);
  renderOutcomeSummary();
  const status=STATUS.get(selectedTarget),summary=RESULTS.get(selectedTarget);
  const key=JSON.stringify([selectedTarget,status,summary?.run_generation,summary?.assessed_at,target?.input_revision,VIEWS.get(selectedTarget)]);
  // A different target finishing must not erase unsaved analyst inputs or
  // keyboard focus in the currently visible result.
  if(key!==renderedView){results.innerHTML=!target?emptyWorkspace():status?statusCard(selectedTarget,status):summary&&!VIEWS.get(selectedTarget)?.manage?renderResult(summary):targetSetup(target);renderedView=key;
    if(treeSize){
      treeSize.disconnect();
      const canvas=results.querySelector(".treebody .treecanvas");
      if(canvas)treeSize.observe(canvas);
    }
  }
  document.getElementById("workspace-step").textContent=target?`${target.name} · ${status?"Assessment status":summary?"Review the decision, then download the report":target.source_file?"3. Run triage":"2. Upload SBOM or import a repository"}`:"1. Add a target → 2. Add evidence → 3. Run triage";
  updateKpis();renderTargets();if(!booting)refreshFleet();setBusy();
}

// The fleet summary only changes with the targets or their committed
// results, so a tab switch or a filter click does not refetch it.
let fleetKey="";
async function refreshFleet(){
  const bar=document.getElementById("fleetbar");
  const key=JSON.stringify([TARGETS.map(t=>[t.id,t.input_revision,t.source_sha256]),[...RESULTS.values()].map(r=>[r.target_id,r.run_generation])]);
  if(key===fleetKey)return;fleetKey=key;
  try{
    const fleet=await api("GET","/api/fleet/summary");
    if(key!==fleetKey)return;  // a newer refresh owns the bar
    if((fleet.targets_assessed||0)<2){bar.hidden=true;return;}
    const o=fleet.outcomes||{};
    const queue=(fleet.queue||[]).slice(0,3).map(entry=>`<div class="hint">&#8227; <b>${esc(entry.outcome_label||"")}</b> — ${esc(entry.target_name||"")}: ${esc(entry.summary||"")}${entry.kev_count?` <span style="color:var(--c-immediate);font-weight:500">KEV×${entry.kev_count}</span>`:""}</div>`).join("");
    bar.innerHTML=`<summary>Fleet view — ${fleet.targets_assessed}/${fleet.targets_total} targets assessed · ${fleet.findings_total} findings</summary>`+
      `<span style="color:var(--c-immediate);font-weight:500">${o.immediate||0} Immediate</span> · <span style="color:var(--c-outofcycle);font-weight:500">${o.out_of_cycle||0} Out-of-Cycle</span> · ${o.scheduled||0} Scheduled · ${o.defer||0} Defer · ${fleet.kev_total||0} on KEV`+
      `${fleet.coverage_incomplete_targets?` · <span style="color:var(--c-outofcycle)">${fleet.coverage_incomplete_targets} with bounded coverage</span>`:""}${queue?`<div style="margin-top:6px">${queue}</div>`:""}`;
    bar.hidden=false;
  }catch(error){if(key===fleetKey){bar.hidden=true;fleetKey="";}}
}
async function launchDemo(){
  const button=document.getElementById("demo");if(button.disabled)return;
  button.disabled=true;window.location.hash="workspace";showPage();
  try{notify("Loading bundled threat evidence…");const target=await api("POST","/api/demo",{});await loadTargets();selectTarget(target.id);const outcomes=await runTargets([target.id]);if(outcomes.every(Boolean))notify("Offline demo is ready. Select a CVE to open its decision path.");}
  catch(error){notify(error.message,true);}
  finally{button.disabled=false;}
}
const WATCHERS=new Map(),RUN_QUEUE=[],SUBMITTING=new Map();let queueRetryAt=0;
function saveQueue(){try{sessionStorage.setItem("patchtriage-queue",JSON.stringify([...RUN_QUEUE,...SUBMITTING.values()].map(({id,backend,queuedAt,revision})=>({id,backend,queuedAt,revision}))));}catch{}}
async function waitForJob(jobId,id){
  let failures=0;
  for(let attempt=0;attempt<1800;attempt++){
    try{
      const job=await api("GET",`/api/jobs/${jobId}`);
      failures=0;
      if(job.state==="succeeded"){
        if(!job.summary||job.summary.target_id!==id||!job.summary.report_url)throw new Error("The completed run has no valid report. Reconnect to check it.");
        return job.summary;
      }
      if(job.state==="failed"){const error=new Error(job.error||"Assessment failed");error.assessmentFailed=true;throw error;}
      if(!["queued","running"].includes(job.state)){const error=new Error("Unknown assessment state. Reconnect to check it.");error.retryable=true;throw error;}
      if(STATUS.get(id)?.state!==job.state){STATUS.set(id,{state:job.state,jobId});renderResults();}
    }catch(error){
      if(error.assessmentFailed)throw error;
      if(error.status===404){error.interrupted=true;error.message="The server no longer has this job, possibly after a restart. Retry assessment to generate a new report.";throw error;}
      if(!error.retryable||++failures>=5){error.disconnected=true;throw error;}
      STATUS.set(id,{state:"reconnecting",jobId});renderResults();
    }
    await new Promise(resolve=>setTimeout(resolve,failures?Math.min(8000,1000*2**failures):Math.min(2000,500+attempt*25)));
  }
  const error=new Error("This run is taking longer than expected. Reconnect to check its status.");error.disconnected=true;throw error;
}
function watchJob(id,jobId){
  if(WATCHERS.has(id))return WATCHERS.get(id);
  STATUS.set(id,{state:"running",jobId});
  const promise=waitForJob(jobId,id).then(summary=>{STATUS.delete(id);RESULTS.set(id,summary);return true;},error=>{STATUS.set(id,{state:error.interrupted?"interrupted":error.disconnected?"disconnected":"failed",jobId,error:error.message});return false;}).finally(()=>{WATCHERS.delete(id);renderResults();pumpQueue();});
  WATCHERS.set(id,promise);return promise;
}
async function reconnectTarget(id){
  const jobId=STATUS.get(id)?.jobId;
  if(jobId){const pending=watchJob(id,jobId);renderResults();return pending;}
  try{
    const jobs=await api("GET","/api/jobs?latest=1"),job=jobs.find(j=>j.target_id===id);
    if(job){const pending=watchJob(id,job.job_id);renderResults();return pending;}
    STATUS.set(id,{state:"interrupted",error:"No assessment job could be recovered. Retry assessment to generate a report."});
  }catch(error){STATUS.set(id,{state:"disconnected",error:error.message});}
  renderResults();return false;
}
function enqueue(id,backend,queuedAt=Date.now()/1000){
  if(WATCHERS.has(id))return WATCHERS.get(id);
  if(SUBMITTING.has(id))return SUBMITTING.get(id).promise;
  const existing=RUN_QUEUE.find(item=>item.id===id);if(existing)return existing.promise;
  let finish;const promise=new Promise(resolve=>finish=resolve);
  const revision=TARGETS.find(t=>t.id===id)?.input_revision;
  RUN_QUEUE.push({id,backend,queuedAt,revision,promise,finish});RESULTS.delete(id);STATUS.set(id,{state:"queued"});saveQueue();return promise;
}
function pumpQueue(){
  if(booting||Date.now()<queueRetryAt)return;
  const capacity=Math.max(1,Math.min(2,CFG.limits?.active_jobs_per_session||2));
  while(RUN_QUEUE.length&&WATCHERS.size+SUBMITTING.size<capacity){
    const item=RUN_QUEUE.shift();SUBMITTING.set(item.id,item);saveQueue();
    (async()=>{
      try{
        const id=item.id,job=await api("POST",`/api/targets/${id}/runs`,{backend:item.backend});
        const pending=watchJob(id,job.job_id);SUBMITTING.delete(id);saveQueue();pumpQueue();item.finish(await pending);
      }catch(error){
        // A lost POST response may still have started a run. Check the
        // session's jobs before presenting a retry or starting another one.
        try{
          const jobs=await api("GET","/api/jobs?latest=1");const job=jobs.find(j=>j.target_id===item.id&&j.created_at>=item.queuedAt);
          if(job){const pending=watchJob(item.id,job.job_id);SUBMITTING.delete(item.id);saveQueue();item.finish(await pending);return;}
          if(error.status===429&&!error.code){SUBMITTING.delete(item.id);RUN_QUEUE.unshift(item);saveQueue();queueRetryAt=Date.now()+2000;setTimeout(pumpQueue,2000);return;}
        }catch{}
        SUBMITTING.delete(item.id);saveQueue();
        STATUS.set(item.id,{state:error.retryable?"disconnected":"failed",error:error.message});item.finish(false);
      }finally{renderResults();pumpQueue();}
    })();
  }
}
async function runTargets(ids){
  ids=ids.filter(id=>TARGETS.find(t=>t.id===id)?.source_file);
  if(!ids.length){notify("Upload an SBOM or import a repository first.",true);return [];}
  const backend=document.getElementById("backend").value||CFG.backends[0]||"rules";
  const pending=ids.map(id=>{const view=VIEWS.get(id)||{tab:"overview",finding:0};view.manage=false;VIEWS.set(id,view);return enqueue(id,backend);});
  renderResults();pumpQueue();const settled=await Promise.all(pending);
  const failed=settled.filter(ok=>!ok).length;if(failed)notify(`${failed} assessment(s) need attention. Select the target for details.`,true);
  return settled;
}
document.getElementById("demo").onclick=launchDemo;
document.getElementById("new-target").onclick=openTargetForm;
document.getElementById("context-close").onclick=()=>document.getElementById("contextdialog").close();
document.getElementById("landing-demo").onclick=launchDemo;
function showPage(focus=false){
  if(window.monitorRoute)return window.monitorRoute();
  const workspace=window.location.hash==="#workspace";
  document.getElementById("home").hidden=workspace;
  document.getElementById("workspace").hidden=!workspace;
  document.getElementById("home-link").hidden=!workspace;
  document.getElementById("workspace-link").hidden=workspace;
  if(focus)document.getElementById(workspace?"workspace-title":"home-title").focus({preventScroll:true});
}
window.addEventListener("hashchange",()=>showPage(true));
showPage();

async function saveSsvcInputs(card){
  const id=card.dataset.result;
  const inputs=[...card.querySelectorAll(".ssvcinputtable tbody tr")].map(row=>{const exploitation=row.querySelector('[data-field="exploitation"]').value,automatable=row.querySelector('[data-field="automatable"]').value;return {finding_key:row.dataset.key,exploitation,automatable,changed:exploitation!==row.dataset.exploitation||automatable!==row.dataset.automatable};}).filter(item=>item.changed).map(({changed,...item})=>item);
  if(!inputs.length){notify("No SSVC input changes to save.");return;}
  const save=card.querySelector(".save-ssvc-inputs");if(save?.disabled)return;if(save)save.disabled=true;
  try{await api("POST",`/api/targets/${id}/ssvc-inputs`,{inputs});notify("SSVC inputs saved. Re-running the decision…");await runTargets([id]);}
  catch(error){notify(error.message,true);if(save?.isConnected)save.disabled=false;}
}
document.getElementById("results").addEventListener("change",event=>{
  const select=event.target.closest(".treeselect");if(!select)return;
  const card=select.closest(".result"),summary=RESULTS.get(card.dataset.result),path=((summary||{}).decision_paths||[])[Number(select.value)];
  if(path){const view=VIEWS.get(card.dataset.result)||{tab:"path"};view.finding=Number(select.value);VIEWS.set(card.dataset.result,view);renderResults();}
});
document.getElementById("results").onclick=event=>{
  if(event.target.closest(".demo-trigger"))launchDemo();
  if(event.target.closest(".new-target-trigger"))openTargetForm();
  const tab=event.target.closest("[data-tab]");if(tab){const view=VIEWS.get(selectedTarget)||{finding:0};view.tab=tab.dataset.tab;VIEWS.set(selectedTarget,view);renderResults();document.getElementById("tab-"+view.tab).focus();}
  const flow=event.target.closest("[data-flow]");if(flow)toggleFlowFilter(flow);
  if(event.target.closest(".clearflow")){const view=VIEWS.get(selectedTarget);if(view){view.filter={};renderResults();document.getElementById("tab-overview")?.focus();}}
  const open=event.target.closest(".openpath");if(open){const view=VIEWS.get(selectedTarget)||{};view.tab="path";view.finding=Number(open.dataset.path);VIEWS.set(selectedTarget,view);renderResults();document.getElementById("tab-path").focus();}
  const action=event.target.closest("[data-action]");if(action)handleTargetAction(action);
  const reconnect=event.target.closest(".reconnect-run");if(reconnect)reconnectTarget(reconnect.dataset.id);
  const retry=event.target.closest(".retry-run");if(retry)runTargets([retry.dataset.id]);
  const save=event.target.closest(".save-ssvc-inputs");if(save)saveSsvcInputs(save.closest(".result"));
};
function toggleFlowFilter(el){
  const id=el.closest(".result")?.dataset.result;if(!id)return;
  const view=VIEWS.get(id)||{tab:"overview",finding:0},next=JSON.parse(el.dataset.flow),current=view.filter||{};
  // Selecting the active filter again clears it.
  const same=Object.keys(next).length===Object.keys(current).length&&Object.entries(next).every(([k,v])=>current[k]===v);
  view.filter=same?{}:next;VIEWS.set(id,view);renderResults();
  // The chart was redrawn; keep keyboard focus on the same box or ribbon.
  [...document.querySelectorAll('[data-flow]:is(button,[tabindex="0"])')].find(n=>n.dataset.flow===el.dataset.flow&&n.tagName===el.tagName)?.focus({preventScroll:true});
}
document.getElementById("results").addEventListener("keydown",event=>{
  if(event.target.matches("[data-flow]")&&(event.key==="Enter"||event.key===" ")){event.preventDefault();toggleFlowFilter(event.target);return;}
  if(!event.target.matches('[role="tab"]'))return;
  const tabs=[...event.target.parentElement.querySelectorAll('[role="tab"]')],index=tabs.indexOf(event.target);
  const next=event.key==="ArrowRight"?(index+1)%tabs.length:event.key==="ArrowLeft"?(index+tabs.length-1)%tabs.length:event.key==="Home"?0:event.key==="End"?tabs.length-1:null;
  if(next!==null){event.preventDefault();tabs[next].click();}
});
const SSVC_FIELDS=[
  {key:"exposure",select:"f-exposure",fallback:"open",
   values:{
     open:"Reachable from the internet, or from a network so broad that access cannot plausibly be restricted.",
     controlled:"Networked, but access controls in front of it reliably interrupt an attack — a VPN, an allow-list, an authenticating proxy.",
     small:"Local-only or highly controlled: a handful of accounts on a segmented network can reach it."}},
  {key:"mission",select:"f-mission",fallback:"mef_support_crippled",
   values:{
     degraded:"Little to no mission impact. What degrades is not essential work.",
     mef_support_crippled:"Activities that support an essential function are crippled, but the essential function itself keeps running for now.",
     mef_failure:"One mission essential function fails, for longer than the organization can tolerate.",
     mission_failure:"Several or all mission essential functions fail — the organization cannot deliver its mission."}},
  {key:"safety",select:"f-safety",fallback:"marginal",
   values:{
     negligible:"Minor injury at worst, or a small reduction in a safety margin that operators absorb without extra effort.",
     marginal:"Major injury, or a safety-critical capability fails and operators must actively work around it.",
     critical:"Loss of a life is credible, or the system takes serious but recoverable damage.",
     catastrophic:"Multiple deaths, or total loss of the system or its environment."}}];
const SSVC_FALLBACK_NOTE={
  exposure:"SSVC treats unknown exposure as the most dangerous case.",
  mission:"SSVC treats unknown mission impact as support for essential work already being crippled.",
  safety:"SSVC treats unknown safety impact as a major-injury case."};
function ssvcLabel(id){const select=document.getElementById(id),option=select.options[select.selectedIndex];return option?option.textContent:"";}
function syncSsvcContext(){
  let answered=0;
  for(const field of SSVC_FIELDS){
    const select=document.getElementById(field.select),wrap=document.getElementById("fw-"+field.key),
          note=document.getElementById("d-"+field.key),value=select.value,assessed=value!=="unknown";
    if(assessed)answered++;
    wrap.classList.toggle("set",assessed);wrap.classList.toggle("pending",!assessed);
    note.classList.toggle("fallback",!assessed);
    note.innerHTML=assessed
      ?"<b>"+esc(ssvcLabel(field.select))+".</b> "+esc(field.values[value]||"")
      :"<b>Falls back to "+esc(SSVC_LABELS[field.fallback]||field.fallback)+".</b> "
        +" Confirm when known.";
  }
  const progress=document.getElementById("ssvc-progress");
  progress.textContent=answered+" of 3 answered";
  progress.classList.toggle("done",answered===3);
  const mission=document.getElementById("f-mission").value,safety=document.getElementById("f-safety").value,
        effectiveMission=mission==="unknown"?"mef_support_crippled":mission,
        effectiveSafety=safety==="unknown"?"marginal":safety,
        human=HUMAN_IMPACT[effectiveSafety+"|"+effectiveMission],
        assumed=mission==="unknown"||safety==="unknown";
  document.getElementById("d-human").textContent=SSVC_LABELS[human]||"—";
  document.getElementById("d-humanpath").textContent=
    SSVC_LABELS[effectiveMission]+" mission + "+SSVC_LABELS[effectiveSafety]+" safety"
    +(assumed?" (partly assumed)":"");
}
SSVC_FIELDS.forEach(field=>document.getElementById(field.select).addEventListener("change",syncSsvcContext));
function optionalBool(id){const value=document.getElementById(id).value;return value==="unknown"?null:value==="true";}
function contextPayload(){return {system_exposure:document.getElementById("f-exposure").value,mission_impact:document.getElementById("f-mission").value,safety_impact:document.getElementById("f-safety").value,criticality:document.getElementById("f-criticality").value,internet_exposed:optionalBool("f-internet"),reachable:optionalBool("f-reachable"),runtime_observed:optionalBool("f-runtime"),context_sources:document.getElementById("f-sources").value.split(",").map(value=>value.trim()).filter(Boolean),bod2604_applicability:document.getElementById("f-bod").value,publicly_exposed:document.getElementById("f-public").value};}
function resetForm(){editingTarget=null;document.getElementById("form-title").textContent="Add a target";document.getElementById("add").textContent="Add target";document.getElementById("cancel-edit").hidden=true;["f-name","f-url","f-sources"].forEach(id=>{document.getElementById(id).disabled=false;document.getElementById(id).value="";});["f-exposure","f-mission","f-safety","f-criticality","f-internet","f-reachable","f-runtime","f-bod","f-public"].forEach(id=>document.getElementById(id).value="unknown");syncSsvcContext();}
function boolChoice(value){return value===true?"true":value===false?"false":"unknown";}
function editContext(target){editingTarget=target.id;document.getElementById("form-title").textContent="Review SSVC context";document.getElementById("add").textContent="Save context";document.getElementById("cancel-edit").hidden=false;document.getElementById("f-name").value=target.name;document.getElementById("f-url").value=target.url||"";["f-name","f-url"].forEach(id=>document.getElementById(id).disabled=true);document.getElementById("f-exposure").value=target.system_exposure||"unknown";document.getElementById("f-mission").value=target.mission_impact||"unknown";document.getElementById("f-safety").value=target.safety_impact||"unknown";document.getElementById("f-criticality").value=target.criticality||"unknown";document.getElementById("f-internet").value=boolChoice(target.internet_exposed);document.getElementById("f-reachable").value=boolChoice(target.reachable);document.getElementById("f-runtime").value=boolChoice(target.runtime_observed);document.getElementById("f-sources").value=(target.context_sources||[]).join(", ");document.getElementById("f-bod").value=target.bod2604_applicability||"unknown";document.getElementById("f-public").value=target.publicly_exposed||"unknown";document.getElementById("bodform").open=["f-bod","f-public","f-criticality","f-internet","f-reachable","f-runtime"].some(id=>document.getElementById(id).value!=="unknown")||!!document.getElementById("f-sources").value;syncSsvcContext();document.getElementById("contextdialog").showModal();document.getElementById("f-exposure").focus();}
document.getElementById("add").onclick=async()=>{
  const name=document.getElementById("f-name").value.trim();if(!editingTarget&&!name){notify("Give the target a system name.",true);return;}
  const save=document.getElementById("add");if(save.disabled)return;save.disabled=true;
  try{
    const wasEditing=editingTarget;let created=null;if(editingTarget){await api("POST",`/api/targets/${editingTarget}/context`,contextPayload());RESULTS.delete(editingTarget);STATUS.delete(editingTarget);}else{created=await api("POST","/api/targets",{name,url:document.getElementById("f-url").value.trim(),...contextPayload()});}
    resetForm();document.getElementById("contextdialog").close();await loadTargets();if(created)selectedTarget=created.id;rememberSelection();renderResults();
    if(created){const card=document.querySelector(`#results [data-id="${created.id}"]`);if(card){card.scrollIntoView({behavior:"smooth",block:"center"});const next=card.querySelector('[data-action="import"]');if(next)next.focus({preventScroll:true});}}
    notify(wasEditing?"SSVC context saved. Run the target again to apply it.":"Target added. Next: upload its SBOM, or import a repository.");
  }catch(error){notify(error.message,true);}
  finally{save.disabled=false;}
};
document.getElementById("cancel-edit").onclick=()=>{resetForm();document.getElementById("contextdialog").close();};
async function handleTargetAction(button){
  const card=button.closest("[data-id]"),id=card.dataset.id,action=button.dataset.action;
  if(action==="select"){selectTarget(id);return;}
  if(action==="manage"||action==="view"){const view=VIEWS.get(id)||{tab:"overview",finding:0};view.manage=action==="manage";VIEWS.set(id,view);renderResults();return;}
  if(isPending(id)&&["edit","import","repository","delete"].includes(action)){notify("Wait for this assessment to finish before changing its inputs.",true);return;}
  if(action==="edit")editContext(TARGETS.find(target=>target.id===id));
  if(action==="import"){pickTarget=id;document.getElementById("filepick").click();}
  if(action==="repository"){openRepositoryDialog(id);}
  if(action==="run")runTargets([id]);
  if(action==="delete"&&confirm("Delete this target and its local evidence?")){
    try{await api("DELETE","/api/targets/"+id);RESULTS.delete(id);STATUS.delete(id);await loadTargets();renderResults();notify("Target deleted.");}
    catch(error){notify(error.message,true);}
  }
}
document.getElementById("targetlist").onclick=event=>{const button=event.target.closest("[data-action]");if(button)handleTargetAction(button);};
document.getElementById("fleet-open").onclick=()=>{document.getElementById("fleet-url").value="";document.getElementById("fleetdialog").showModal();document.getElementById("fleet-url").focus();};
// Repository and fleet imports run as server jobs: POST returns 202 with an
// import id, then the page polls it, so a slow provider never hits a proxy
// timeout. Cancel stops the job before it saves anything further.
// Each import is keyed by "fleet" or "repo:<target id>", so the repository
// dialog only ever shows, cancels, or closes for the target it is open on.
const IMPORTS=new Map();
function importKey(kind){return kind==="fleet"?"fleet":repoTarget?`repo:${repoTarget}`:null;}
async function waitForImport(importId,onState){
  let failures=0;
  for(let attempt=0;attempt<1800;attempt++){
    try{
      const job=await api("GET",`/api/imports/${importId}`);failures=0;
      if(job.state==="succeeded")return job.result;
      if(job.state==="failed"||job.state==="cancelled"){const error=new Error(job.error||"Import failed");error.importState=job.state;error.result=job.result;throw error;}
      onState(job);
    }catch(error){
      if(error.importState)throw error;
      if(error.status===404){error.message="The server no longer has this import, possibly after a restart. Import again.";throw error;}
      if(!error.retryable||++failures>=5)throw error;
    }
    await new Promise(resolve=>setTimeout(resolve,failures?Math.min(8000,1000*2**failures):Math.min(2000,500+attempt*50)));
  }
  throw new Error("The import is taking longer than expected. Check the target list before retrying.");
}
function renderImportDialog(kind){
  const job=IMPORTS.get(importKey(kind)),busy=Boolean(job),button=document.getElementById(kind+"-import");
  button.disabled=busy;button.setAttribute("aria-busy",String(busy));
  document.getElementById(kind+"-cancel").textContent=busy?"Cancel import":"Cancel";
  const status=document.getElementById(kind+"-status");
  if(!busy){status.textContent="";return;}
  if(job.cancelling){status.textContent="Cancelling… nothing more will be saved.";return;}
  const seconds=Math.max(0,Math.round(job.elapsed_seconds||0));
  status.textContent=`${job.state==="queued"?"Waiting for an import slot":"Importing"}… ${seconds}s elapsed (limit ${Math.round(job.deadline_seconds)}s).`;
}
async function cancelImport(kind,dialog){
  const key=importKey(kind),job=IMPORTS.get(key);
  if(!job){document.getElementById(dialog).close();return false;}
  try{await api("DELETE",`/api/imports/${job.import_id}`);IMPORTS.set(key,{...job,cancelling:true});renderImportDialog(kind);}
  catch(error){notify("Could not cancel the import: "+error.message,true);}
  return true;
}
async function runImport(kind,key,path,body){
  const started=await api("POST",path,body);IMPORTS.set(key,started);renderImportDialog(kind);
  try{return await waitForImport(started.import_id,job=>{if(!IMPORTS.get(key)?.cancelling)IMPORTS.set(key,job);renderImportDialog(kind);});}
  finally{IMPORTS.delete(key);renderImportDialog(kind);}
}
document.getElementById("fleet-cancel").onclick=()=>cancelImport("fleet","fleetdialog");
document.getElementById("fleet-import").onclick=async()=>{
  const ownerUrl=document.getElementById("fleet-url").value.trim();
  if(!ownerUrl){notify("Enter a GitHub organization or user URL.",true);return;}
  const limit=parseInt(document.getElementById("fleet-limit").value,10)||10;
  try{
    document.getElementById("fleet-import").disabled=true;notify("Listing repositories and fetching SBOMs…");
    const report=await runImport("fleet","fleet","/api/fleet/import",{owner_url:ownerUrl,limit});
    document.getElementById("fleetdialog").close();await loadTargets();renderResults();
    const failed=report.failed?`, ${report.failed} failed`:"";
    const existing=report.already_imported?`, ${report.already_imported} already imported`:"";
    notify(`Imported ${report.imported} repositories from ${report.owner}${existing}${failed}. Press "Run all" to assess the fleet.`,Boolean(report.stopped_reason));
    if(report.stopped_reason)notify(report.stopped_reason,true);
  }catch(error){
    const kept=error.result&&error.result.imported?` ${error.result.imported} repositories imported before stopping were kept.`:"";
    notify((error.importState==="cancelled"?"Organization import cancelled.":"Organization import failed: "+error.message)+kept,true);
    await loadTargets().catch(()=>{});renderResults();
  }
  finally{renderImportDialog("fleet");}
};
function openRepositoryDialog(id){repoTarget=id;document.getElementById("repo-url").value="";renderImportDialog("repo");document.getElementById("repodialog").showModal();document.getElementById("repo-url").focus();}
document.getElementById("repo-cancel").onclick=async()=>{if(await cancelImport("repo","repodialog"))return;repoTarget=null;};
document.getElementById("repo-import").onclick=async()=>{
  const repositoryUrl=document.getElementById("repo-url").value.trim();
  if(!repoTarget||!repositoryUrl){notify("Enter a GitHub repository URL.",true);return;}
  const targetId=repoTarget,dialog=document.getElementById("repodialog");
  try{
    document.getElementById("repo-import").disabled=true;notify("Fetching GitHub Dependency Graph SBOM...");
    const imported=await runImport("repo",`repo:${targetId}`,`/api/targets/${targetId}/repository`,{repository_url:repositoryUrl});
    RESULTS.delete(targetId);STATUS.delete(targetId);
    if(repoTarget===targetId&&dialog.open){dialog.close();repoTarget=null;}
    await loadTargets();renderResults();
    notify(`${imported.filename} imported (${imported.provenance.component_count} components).`);
  }catch(error){notify((error.importState==="cancelled"?"Repository import cancelled: ":"Repository import failed: ")+error.message,true);}
  finally{renderImportDialog("repo");}
};
async function attachEvidence(targetId,file){
  const maxBytes=(CFG.limits&&CFG.limits.source_bytes)||16*1024*1024;
  if(file.size>maxBytes){notify(`Evidence file must be ${Math.floor(maxBytes/1024/1024)} MiB or smaller.`,true);return;}
  try{const imported=await api("POST",`/api/targets/${targetId}/source`,{content:await file.text(),filename:file.name});RESULTS.delete(targetId);STATUS.delete(targetId);await loadTargets();renderResults();notify(`${file.name} attached (SHA-256 ${imported.sha256.slice(0,12)}).`);}
  catch(error){notify("Import failed: "+error.message,true);}
}
document.getElementById("filepick").onchange=async event=>{
  const file=event.target.files[0],targetId=pickTarget;if(!file||!targetId)return;
  await attachEvidence(targetId,file);event.target.value="";pickTarget=null;
};
for(const type of ["dragover","dragleave","drop"])document.getElementById("results").addEventListener(type,event=>{
  const zone=event.target.closest(".dropzone");if(!zone)return;
  event.preventDefault();zone.classList.toggle("over",type==="dragover");
  const file=type==="drop"&&event.dataTransfer.files[0];
  if(file)attachEvidence(zone.closest("[data-id]").dataset.id,file);
});
document.getElementById("runall").onclick=()=>runTargets(TARGETS.filter(t=>t.source_file).map(t=>t.id));

function showBootError(error){booting=false;renderedView="";document.getElementById("results").innerHTML=`<div class="result statecard failed" role="alert"><strong>Workspace could not be loaded</strong><span>${esc(error.message)}</span><button class="btn" id="retry-boot">Reconnect to workspace</button></div>`;document.getElementById("retry-boot").onclick=()=>boot().catch(showBootError);}
async function boot(){
  booting=true;syncSsvcContext();
  // Establish the anonymous cookie before making parallel session requests.
  await loadConfig();await loadTargets();await resumeActiveJobs();
  booting=false;renderResults();pumpQueue();
}
try{selectedTarget=sessionStorage.getItem("patchtriage-selection");}catch{}
boot().catch(showBootError);
</script></body></html>"""


INDEX_HTML = (
    _TEMPLATE
    .replace("__STYLE__", "".join((files(__package__) / name).read_text(encoding="utf-8")
                                   for name in ("typography.css", "page.css")))
    .replace("__SSVC_LABELS__", json.dumps(_decision_point_labels()))
    .replace("__HUMAN_IMPACT__", json.dumps(_human_impact_matrix()))
)
