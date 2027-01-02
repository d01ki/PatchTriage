"""Local-only bridge. Never share workspace data with the public feed."""
import logging
import os
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta
from urllib.parse import parse_qs, urlsplit

from .. import config, deployment, evaluation, feeds, monitor, policy, recheck, research, review, targets, watch
from . import assessment

log = logging.getLogger(__name__)
ACTIVE = False
_check_now = set()   # workspaces whose user asked for an SBOM check
_wake = threading.Event()
_agent_wake = threading.Event()
WORKERS = 3          # workspaces researched at the same time
_busy = set()
_busy_lock = threading.Lock()
_slots = threading.BoundedSemaphore(WORKERS)
_reading = {}        # NVD lookups for the agents that are open now
LOOPBACK = ("localhost","127.0.0.1","::1")


def feed():
    return config.config_dir() / "intelligence.sqlite3"


def private(workspace):
    return targets.targets_dir(workspace) / "decisions.sqlite3"


def evidence_refs(path,local,rows):
    """Evidence IDs of each CVE: collected records plus recent NVD lookups."""
    refs = monitor.refs(path,(r["cve"] for r in rows))
    for key,found in research.lookup_refs(local).items():
        refs.setdefault(key,{}).setdefault("nvd",found)
    return refs


def _queue(c):
    """Kept in the workspace, so a restart neither forgets nor repeats anything."""
    c.execute("CREATE TABLE IF NOT EXISTS queue(id TEXT PRIMARY KEY,at TEXT,inputs TEXT,state TEXT,"
              "retry TEXT,failures INTEGER,rejected INTEGER,status TEXT)")


def unanswered(rows):
    """Current findings with unconfirmed inputs: those an agent can propose, and the rest.

    Mission and safety impact are known only to the analyst, and exploitation
    comes from the collectors. Research for these alone would only use the limit.
    """
    rows = [r for r in rows if r["latest"] and r["missing"] and r["editable"] and not r.get("excluded")]
    split = {True:[],False:[]}
    for row in rows:
        split[not research.VALUES.keys().isdisjoint(row["missing"])].append(row)
    return split[True], split[False]


def queued(path,local,rows):
    """Findings the agents have not covered, most urgent first, and those set aside.

    A finding returns when its version, records, exposure or AI settings change,
    or when its retry time has come.
    """
    rows = unanswered(rows)[0]
    refs, ready, held = evidence_refs(path,local,rows), [], []
    with monitor.db(local) as c:
        _queue(c)
        past = {r["id"]:r for r in c.execute("SELECT * FROM queue")}
    now, shared = research.now().isoformat(), research.basis("triage")
    for row in rows:
        q = past.get(row["id"])
        if not q or (q["at"],q["inputs"])!=(row["at"],research.inputs("triage",refs.get(row["cve"],{}),research.situation(row),shared)):
            ready.append((False,row))
        elif q["state"]!="done":
            if (q["retry"] or "")<=now:
                ready.append((q["rejected"]>0,row))  # must not keep others from the budget
            else:
                held.append(q["retry"])
    order = ("Immediate","Out-of-Cycle","Scheduled","Defer")
    ready.sort(key=lambda r: (r[0],order.index(r[1]["decision"]),-policy.RANK[r[1]["policy"]["focus"]],r[1]["cve"]))
    return [r for _,r in ready], held


def waiting(path,local,rows):
    return queued(path,local,rows)[0]


def settle(local,row,records,ok,status):
    """Remember the result for one version of a finding, whoever started the run."""
    if status in research.STOPPED-{"no_records","scores_only"} or research.OUTAGE.fullmatch(status):
        return  # That says nothing about this finding.
    now, inputs = research.now(), research.inputs("triage",research.refs_of(records),research.situation(row))
    with monitor.db(local) as c:
        _queue(c)
        q = c.execute("SELECT * FROM queue WHERE id=? AND at=? AND inputs=?",(row["id"],row["at"],inputs)).fetchone()
        failures, rejected, retry, state = 0, q["rejected"] if q else 0, None, "done"
        if status in ("no_records","scores_only"):  # NVD is asked again after a day
            state, retry = "held", now+timedelta(days=1)
        elif not ok:
            state, failures = "open", (q["failures"] if q else 0)+1
            if failures >= research.ATTEMPTS or status=="repeated":
                state, failures, rejected = "held", 0, rejected+1
                retry = now.replace(hour=0,minute=0,second=0,microsecond=0)+timedelta(days=1)
        c.execute("INSERT OR REPLACE INTO queue VALUES(?,?,?,?,?,?,?,?)",
                  (row["id"],row["at"],inputs,state,retry and retry.isoformat(),failures,rejected,status))


@contextmanager
def reading(local,key):
    """Show the step before the first agent request while it runs."""
    mark = object()
    _reading[mark] = (local,dict(cve=key,step="records",at=datetime.now(monitor.UTC).isoformat()))
    try:
        yield
    finally:
        del _reading[mark]


def live(local):
    """What the agents do now. Cheap enough to be asked every few seconds."""
    return dict(problem=research.readiness(),paused=research.paused(local),
                left=max(0,research.remaining(local)),automatic=research.automatic(local),
                running=[r for path,r in list(_reading.values()) if path==local]+research.running(local),
                version=research.version(local))


def public_records(path,local,key):
    """Collected records plus NVD. None when NVD failed and nothing else is known."""
    records = monitor.read(path,key)
    try:
        with reading(local,key):
            return research.with_nvd(local,key,records)
    except Exception as exc:
        log.warning("NVD lookup failed: %s",type(exc).__name__)
        return records if research.usable(records) else None


def assist(path,local,assets):
    """Research at most one finding: the most urgent one with unconfirmed inputs.

    Agents only store suggestions. A finding that keeps failing is set aside
    until the next UTC day, or until its evidence changes.
    """
    return advance(path,local,assets)["cve"]


def advance(path,local,assets):
    """``assist`` with the reason, for a run that the user started."""
    if research.remaining(local) <= 0:
        return dict(cve=None,status="budget")
    result, skipped, offline = dict(cve=None,status="done"), 0, False
    for row in waiting(path,local,evaluation.rows(local,assets,latest=True)):
        records = monitor.read(path,row["cve"])
        if not offline:
            try:
                with reading(local,row["cve"]):
                    records = research.with_nvd(local,row["cve"],records)
            except Exception as exc:
                log.warning("NVD lookup failed: %s",type(exc).__name__)
                offline = True  # no further lookup in this pass
        if offline and not research.usable(records):  # stays in the queue, others go on
            result = dict(cve=None,status="lookup_failed")
            continue
        if not research.usable(records):
            skipped += 1
            status = research.absent(records)
            settle(local,row,records,False,status)
            result = dict(cve=row["cve"],id=row["id"],status=status)
            if skipped==3:  # NVD limits requests; the next pass continues
                return dict(result,cve=None)
            continue
        notes, status = research.investigate(local,row["cve"],records,research.situation(row),finding=(row["id"],row["at"]))
        settle(local,row,records,bool(notes),status)
        result = dict(cve=row["cve"],id=row["id"],status=status)
        if status in ("off","budget","not_configured"):
            return dict(result,cve=None)
        if status=="running":
            continue
        return result
    return result


def recheck_sboms(path,stop):
    """One pass over every stored SBOM that is due. One request chain at a time."""
    from ..enrich.clients import enrich
    from ..ingest.sbom import load_sbom_result
    from .runner import asset_from_target

    def evidence(findings):
        enrich(findings,nvd_api_key=os.getenv("NVD_API_KEY"),vendor_sources="auto",
               github_token=os.getenv("GITHUB_TOKEN") or os.getenv("GH_TOKEN"))

    for local in sorted(path.parent.glob("sessions/*/targets/decisions.sqlite3")):
        workspace = local.parent.parent.name
        force = workspace in _check_now
        _check_now.discard(workspace)
        try:
            recheck.setup(local)
            assets = targets.load_targets(workspace)
        except Exception as exc:
            log.warning("SBOM check failed: %s",type(exc).__name__)
            continue
        for target in assets:
            if stop.is_set():
                return
            try:
                if recheck.due(local,target,lambda t=target: targets.load_summary(t["id"],workspace),
                               datetime.now(monitor.UTC),force):
                    recheck.check(local,path,target,asset_from_target(target),load_sbom_result,evidence)
            except Exception as exc:
                # The type only: messages can contain package names.
                log.warning("SBOM check failed: %s",type(exc).__name__)


def research_all(path,stop):
    """One finding for each workspace, apart from each other: a slow model in one must not hold up the rest."""
    def work(local):
        try:
            with _slots:
                if not stop.is_set():
                    assist(path,local,targets.load_targets(local.parent.parent.name))
        except Exception as exc:
            log.warning("Automatic review failed: %s",type(exc).__name__)
        finally:
            with _busy_lock:
                _busy.discard(local)

    for local in sorted(path.parent.glob("sessions/*/targets/decisions.sqlite3")):
        try:
            if local in _busy or not research.automatic(local) or research.readiness() or research.paused(local):
                continue
        except Exception as exc:
            log.warning("Automatic review failed: %s",type(exc).__name__)
            continue
        with _busy_lock:
            _busy.add(local)
        threading.Thread(target=work,args=(local,),daemon=True).start()


def start(host,stop):
    global ACTIVE
    if (os.getenv("PATCHTRIAGE_DEPLOYMENT_MODE","local").strip().lower()!="local"
            or os.getenv("PATCHTRIAGE_MONITOR","1")!="1"
            or (host not in LOOPBACK and os.getenv("PATCHTRIAGE_LOCAL_CONTAINER")!="1")):
        return
    path = feed()
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    monitor.initialize(path)
    ACTIVE = True

    def changed():
        for local in path.parent.glob("sessions/*/targets/decisions.sqlite3"):
            try:
                # Drain the backlog: a first NVD run adds tens of thousands of
                # changes, and a KEV addition must not wait behind them.
                changed = False
                while watch.advance(local,path) and not stop.is_set():
                    changed = True
                if changed:  # record what the new evidence means for exclusions
                    evaluation.rows(local,targets.load_targets(local.parent.parent.name),latest=True)
            except Exception as exc:
                log.warning("Workspace refresh failed: %s",type(exc).__name__)

    if os.getenv("PATCHTRIAGE_AGENTS")=="1":
        for local in path.parent.glob("sessions/*/targets/decisions.sqlite3"):
            try:
                research.interrupted(local)
            except Exception as exc:
                log.warning("Agent history failed: %s",type(exc).__name__)

    def automatic():
        # Separate from synchronization so a stalled model cannot block KEV.
        while not stop.is_set():
            _agent_wake.wait(30)
            _agent_wake.clear()
            if stop.is_set():
                return
            research_all(path,stop)

    def sboms():
        for local in path.parent.glob("sessions/*/targets/decisions.sqlite3"):
            try:
                recheck.interrupted(local)
            except Exception as exc:
                log.warning("SBOM check failed: %s",type(exc).__name__)
        while not stop.is_set():
            recheck_sboms(path,stop)
            _wake.wait(60)
            _wake.clear()

    if recheck.enabled():
        threading.Thread(target=sboms,daemon=True).start()
    if os.getenv("PATCHTRIAGE_AGENTS")=="1":  # each workspace decides whether it runs
        threading.Thread(target=automatic,daemon=True).start()
    threading.Thread(target=feeds.worker,args=(path,stop,changed),daemon=True).start()


def register(workspace,target,findings):
    if not ACTIVE or not workspace or target.get("demo"):
        return
    try:
        deployment.record(private(workspace),target)
    except Exception as exc:  # an odd SBOM header must not stop the monitoring of its findings
        log.warning("Product identity not recorded: %s",type(exc).__name__)
    try:
        watch.capture(private(workspace),feed(),target,findings)
    except Exception as exc:
        log.warning("Continuous capture failed: %s",type(exc).__name__)


def allowed(handler):
    return (ACTIVE and os.getenv("PATCHTRIAGE_DEPLOYMENT_MODE","local").strip().lower()=="local"
            and urlsplit("//"+handler.headers.get("Host","")).hostname in LOOPBACK)


def _activity(local,rows):
    names = {r["id"]:r["target"] for r in rows}
    return [dict(i,target=names.get(i["finding"],"")) for i in research.investigations(local)]


def state(workspace,url):
    params = parse_qs(urlsplit(url).query)
    if params.get("agents") == ["1"]:
        local = private(workspace)
        watch.setup(local)
        return dict(agents=live(local) if os.getenv("PATCHTRIAGE_AGENTS")=="1" else None)
    if "asset" in params:
        watch.setup(private(workspace))
        return assessment.asset(workspace,private(workspace),params["asset"][0])
    page = params.get("page",["0"])[0]
    page = int(page) if page.isascii() and page.isdigit() and len(page)<6 else 0
    view = feeds.overview(feed(),query=params.get("q",[""])[0],
                          source=params.get("source",[""])[0],page=page)
    if params.get("series") == ["1"]:
        from .metrics import activity
        view["series"] = activity(feed())
    assets = targets.load_targets(workspace)
    local = private(workspace)
    watch.setup(local)
    rows = evaluation.rows(local,assets,latest=True)
    documents, settings = assessment.documents(local,rows), evaluation.profile(local)
    rows = [assessment.slim(r) for r in rows]
    agents = None
    if os.getenv("PATCHTRIAGE_AGENTS")=="1":
        open_ = [r for r in rows if r["latest"] and r["missing"] and not r["evidence"] and not r["excluded"]]
        ready = research.suggested(local,open_,evidence_refs(feed(),local,open_))
        for row in open_:
            row["suggested"] = row["id"] in ready
        queue, held = queued(feed(),local,rows)
        agents = dict(live(local),waiting=len(queue),yours=len(unanswered(rows)[1]),held=len(held),retry=min(held,default=""),
                      queue=[{k:r[k] for k in ("id","cve","target","package","decision")} for r in queue[:5]])
        for row,known in zip(view["items"],research.product_notes_for(local,[r["feeds"] for r in view["items"]])):
            row["knowledge"] = known
    records, subjects = deployment.latest(local), deployment.subjects(local)
    return dict(**view,assets=[dict(id=t["id"],name=t["name"],revision=records.get(t["id"],(0,))[0],
                     product=deployment.product((records.get(t["id"]) or (0,"",None))[2],subjects.get(t["id"])),exposure=t.get("system_exposure","unknown"),
                     kind=t.get("source_kind",""),demo=bool(t.get("demo"))) for t in assets],
                decisions=rows,excluded=evaluation.excluded(local,assets),documents=documents,profile=settings,agents=agents,activity=_activity(local,rows),
                rechecks=recheck.status(local,assets,lambda t: targets.summary_path(t["id"],workspace).exists())
                    if recheck.enabled() else [],
                settings=dict(recheck=recheck.enabled(),container=os.getenv("PATCHTRIAGE_LOCAL_CONTAINER")=="1",
                    github=bool(os.getenv("GITHUB_TOKEN") or os.getenv("GH_TOKEN")),
                    nvd=bool(os.getenv("NVD_API_KEY")),x="x" in feeds.sources(feed()),
                    agents=os.getenv("PATCHTRIAGE_AGENTS")=="1",
                    automatic=research.automatic(local),
                    provider=os.getenv("PATCHTRIAGE_AI_PROVIDER",""),
                    daily=str(research.budget()),
                    classes=policy.CLASSES,
                    criteria=dict(version=policy.VERSION,
                        rules=[(policy.FOCUS[level],text) for level,text in policy.CRITERIA])))


def vulnerability(workspace,url):
    """Everything known about one CVE: public records and this workspace's decisions."""
    params = parse_qs(urlsplit(url).query)
    key = params.get("cve",[""])[0].upper()
    limit = params.get("history",["50"])[0]
    limit = max(1,min(5000,int(limit))) if limit.isascii() and limit.isdigit() and len(limit)<6 else 50
    if not monitor.CVE.fullmatch(key):
        raise ValueError("invalid CVE")
    local = private(workspace)
    watch.setup(local)
    assets = targets.load_targets(workspace)
    feeds_ = monitor.read(feed(),key)
    agents = os.getenv("PATCHTRIAGE_AGENTS")=="1"
    if agents:
        feeds_ = research.known(local,key,feeds_)
    decisions = evaluation.rows(local,assets,detail=True,cve=key,limit=limit)
    latest = [r for r in decisions if r["latest"]]
    for row in latest:
        row["changes"] = evaluation.changes(local,row["id"])
    return dict(cve=key,feeds=feeds_,decisions=decisions,
                elsewhere=deployment.elsewhere(local,assets,{(r["ecosystem"],r["package"]) for r in latest},
                                               {r["target_id"] for r in latest}),versions=watch.versions(local,key),
                knowledge=research.product_notes(local,feeds_) if agents else [],
                notes=research.suggestions(local,key,feeds_,[(r["id"],r["at"],research.situation(r)) for r in decisions
                                                            if r["latest"]]) if agents else [],
                settings=dict(agents=agents))


def check_connection(source):
    """Fixed endpoints only. X and paid model requests are intentionally excluded."""
    import httpx
    if source=="ai" and os.getenv("PATCHTRIAGE_AGENTS")=="1":
        from ..triage.providers import check_provider
        return check_provider()
    if source=="nvd":
        key=os.getenv("NVD_API_KEY")
        response=httpx.get(monitor.NVD, params={"resultsPerPage":1},
                           headers={"apiKey":key} if key else {}, timeout=30)
        if response.status_code==404 and key:
            return {"ok":False,"detail":"API key rejected"}
        response.raise_for_status()
        return {"ok":"vulnerabilities" in response.json(),"detail":"Connected, key accepted" if key else ""}
    if source=="kev":
        response=httpx.get(monitor.KEV,timeout=8)
        response.raise_for_status()
        return {"ok":bool(response.json().get("vulnerabilities"))}
    raise ValueError("unsupported connection test")


def finding(local,assets,ident):
    """The current version of one finding, or None."""
    rows = evaluation.rows(local,assets,latest=True,ident=ident)
    return next((r for r in rows if r["latest"] and r["id"]==ident),None)


def adopted(local,assets,body):
    """The suggestions a review started from, read from the database and not from the browser."""
    chosen = body.get("adopted") or []
    if not chosen:
        return []
    row = finding(local,assets,body["id"])
    if not row or row["at"]!=body["at"] or not isinstance(chosen,list) or len(chosen)>2:
        raise ValueError("reload the latest finding")
    records = research.known(local,row["cve"],monitor.read(feed(),row["cve"]))
    return [research.adopt(local,row["cve"],records,(row["id"],row["at"],research.situation(row)),n["run"],n["index"])
            for n in chosen]


def confirm(local,assets,body,valid):
    key = (finding(local,assets,body["id"]) or {}).get("cve","")
    try:
        notes = adopted(local,assets,body)
    except ValueError:
        # A review saved in the meantime explains a changed finding better.
        review.conflicting(local,body["id"],body["seen"])
        raise
    review.confirm(local,feed(),body["id"],body["at"],body["reach"],body["evidence"],valid,
                   "automatable" if body.get("auto") else "",body.get("auto",""),body.get("code_path","unknown"),
                   notes,seen=body["seen"])
    for n in notes:
        research.judge(local,key,n["run"],n["index"],(body["id"],body["at"]),"accepted","Used in a confirmed review")


def update(workspace,body):
    if body.get("action")=="check":
        return check_connection(body.get("source"))
    if body.get("action")=="sync":
        return {"status":feeds.request_sync(feed(),body.get("source"))}
    if body.get("action")=="recheck":
        if not recheck.enabled():
            raise ValueError("disabled")
        _check_now.add(workspace)
        _wake.set()
        return {"ok":True}
    local = private(workspace)
    if body.get("action") in assessment.ACTIONS:
        return assessment.update(workspace,local,body)
    assets = targets.load_targets(workspace)
    if body.get("action")=="review":
        valid = {(t["id"],t.get("input_revision",0)) for t in assets}
        if type(body.get("seen")) is not int:
            raise ValueError("reload the latest finding")
        try:
            confirm(local,assets,body,valid)
        except review.Conflict as exc:
            return {"ok":False,"conflict":exc.record}
        return {"ok":True}
    if body.get("action")=="judge":
        watch.setup(local)
        try:
            row = finding(local,assets,body["id"]) if body.get("id") else None
            if body.get("id") and (not row or row["at"]!=body.get("at")):
                raise ValueError("the finding changed, reload and try again")
            research.judge(local,body.get("cve"),body.get("run"),body.get("index"),(row["id"],row["at"]) if row else ("",""),
                           body.get("state"),body.get("reason",""))
        except ValueError as exc:
            return {"ok":False,"errors":[str(exc)[:1].upper()+str(exc)[1:]]}
        return {"ok":True}
    if body.get("action")!="research" or os.getenv("PATCHTRIAGE_AGENTS")!="1":
        raise ValueError("disabled")
    if "automatic" in body:
        watch.setup(local)
        research.set_automatic(local,body["automatic"])
        _agent_wake.set()
        return {"ok":True}
    if body.get("next") is True:
        return advance(feed(),local,assets)
    key = body["cve"]
    if not isinstance(key,str) or not monitor.CVE.fullmatch(key):
        raise ValueError("unknown CVE")
    row = finding(local,assets,body["id"]) if body.get("id") else None
    if body.get("id") and (not row or row["cve"]!=key):
        return {"notes":[],"status":"changed"}
    records = public_records(feed(),local,key)
    if records is None:
        return {"notes":[],"status":"lookup_failed"}
    if row is None:
        notes, status = research.attempt(local,key,records)  # answers nothing about an asset
        return {"notes":notes,"status":status}
    notes, status = research.investigate(local,key,records,research.situation(row),finding=(row["id"],row["at"]))
    settle(local,row,records,bool(notes),status)
    after = finding(local,targets.load_targets(workspace),row["id"])
    if not after or (after["at"],research.situation(after))!=(row["at"],research.situation(row)):
        return {"notes":[],"status":"changed"}  # the answer describes an asset as it was before
    return {"notes":notes,"status":status}
