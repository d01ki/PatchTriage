"""Local-only bridge. Never share workspace data with the public feed."""
import logging
import os
import threading
from urllib.parse import parse_qs, urlsplit

from .. import config, feeds, monitor, research, review, targets, watch

log = logging.getLogger(__name__)
ACTIVE = False
LOOPBACK = ("localhost","127.0.0.1","::1")


def feed():
    return config.config_dir() / "intelligence.sqlite3"


def private(workspace):
    return targets.targets_dir(workspace) / "decisions.sqlite3"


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
                while watch.advance(local,path) and not stop.is_set():
                    pass
            except Exception as exc:
                log.warning("Workspace refresh failed: %s",type(exc).__name__)

    def automatic():
        # Separate from synchronization so a stalled model cannot block KEV.
        while not stop.wait(30):
            for local in path.parent.glob("sessions/*/targets/decisions.sqlite3"):
                try:
                    if not local.is_file():
                        continue
                    workspace = local.parent.parent.name
                    assets = targets.load_targets(workspace)
                    rows = review.project(local,watch.timeline(local,assets))
                    with monitor.db(local) as c:
                        c.execute("CREATE TABLE IF NOT EXISTS processed(id TEXT PRIMARY KEY, at TEXT)")
                    for row in rows:
                        if not row["latest"] or stop.is_set():
                            continue
                        with monitor.db(local) as c:
                            if c.execute("SELECT 1 FROM processed WHERE id=? AND at=?",
                                         (row["id"],row["at"])).fetchone():
                                continue
                        key = row["cve"]
                        records = monitor.read(path,key)
                        if not records:
                            continue
                        if not research.propose(local,key,records):
                            break
                        if not research.propose(local,key,records,row["exposure"]):
                            break
                        with monitor.db(local) as c:
                            c.execute("INSERT OR REPLACE INTO processed VALUES(?,?)",
                                      (row["id"],row["at"]))
                        break
                except Exception as exc:
                    log.warning("Automatic review failed: %s",type(exc).__name__)

    if os.getenv("PATCHTRIAGE_AUTO_AGENTS")=="1" and os.getenv("PATCHTRIAGE_AGENTS")=="1":
        threading.Thread(target=automatic,daemon=True).start()
    threading.Thread(target=feeds.worker,args=(path,stop,changed),daemon=True).start()


def register(workspace,target,findings):
    if not ACTIVE or not workspace or target.get("demo"):
        return
    try:
        watch.capture(private(workspace),feed(),target,findings)
    except Exception as exc:
        log.warning("Continuous capture failed: %s",type(exc).__name__)


def allowed(handler):
    return (ACTIVE and os.getenv("PATCHTRIAGE_DEPLOYMENT_MODE","local").strip().lower()=="local"
            and urlsplit("//"+handler.headers.get("Host","")).hostname in LOOPBACK)


def state(workspace,url):
    params = parse_qs(urlsplit(url).query)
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
    rows = review.project(local,watch.timeline(local,assets))
    if os.getenv("PATCHTRIAGE_AGENTS")=="1":
        for row in view["items"]:
            row["knowledge"] = research.product_notes(local,row["feeds"])
    return dict(**view,assets=[dict(id=t["id"],name=t["name"],exposure=t.get("system_exposure","unknown"),
                     kind=t.get("source_kind",""),demo=bool(t.get("demo"))) for t in assets],
                decisions=rows,activity=research.activity(local),
                settings=dict(container=os.getenv("PATCHTRIAGE_LOCAL_CONTAINER")=="1",
                    github=bool(os.getenv("GITHUB_TOKEN") or os.getenv("GH_TOKEN")),
                    nvd=bool(os.getenv("NVD_API_KEY")),x="x" in feeds.sources(feed()),
                    agents=os.getenv("PATCHTRIAGE_AGENTS")=="1",
                    automatic=os.getenv("PATCHTRIAGE_AUTO_AGENTS")=="1",
                    provider=os.getenv("PATCHTRIAGE_AI_PROVIDER",""),
                    daily=os.getenv("PATCHTRIAGE_DAILY_CALLS") or "10"))


def vulnerability(workspace,url):
    """Everything known about one CVE: public records and this workspace's decisions."""
    key = parse_qs(urlsplit(url).query).get("cve",[""])[0].upper()
    if not monitor.CVE.fullmatch(key):
        raise ValueError("invalid CVE")
    local = private(workspace)
    watch.setup(local)
    rows = [r for r in watch.timeline(local,targets.load_targets(workspace)) if r["cve"]==key]
    feeds_ = monitor.read(feed(),key)
    agents = os.getenv("PATCHTRIAGE_AGENTS")=="1"
    return dict(cve=key,feeds=feeds_,decisions=review.project(local,rows,detail=True),
                knowledge=research.product_notes(local,feeds_) if agents else [],
                settings=dict(agents=agents))


def check_connection(source):
    """Fixed public endpoints only. X and model requests are intentionally excluded."""
    import httpx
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


def update(workspace,body):
    if body.get("action")=="check":
        return check_connection(body.get("source"))
    if body.get("action")=="sync":
        return {"status":feeds.request_sync(feed(),body.get("source"))}
    local = private(workspace)
    assets = targets.load_targets(workspace)
    if body.get("action")=="review":
        valid = {(t["id"],t.get("input_revision",0)) for t in assets}
        review.confirm(local,feed(),body["id"],body["at"],body["reach"],body["evidence"],valid,
                       "automatable" if body.get("auto") else "",body.get("auto",""),body.get("code_path","unknown"))
        return {"ok":True}
    if body.get("action")!="research" or os.getenv("PATCHTRIAGE_AGENTS")!="1":
        raise ValueError("disabled")
    key = body["cve"]
    if not isinstance(key,str) or not monitor.CVE.fullmatch(key):
        raise ValueError("unknown CVE")
    context = None
    if body.get("id"):
        rows = review.project(local,watch.timeline(local,assets))
        context = next(r["exposure"] for r in rows if r["latest"] and
                       r["id"]==body["id"] and r["cve"]==key)
    notes = research.propose(local,key,monitor.read(feed(),key),context)
    return {"notes":notes}
