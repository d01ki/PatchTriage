"""Offline acceptance cases, also runnable with unittest."""
import hashlib
import itertools
import json
import unittest

from patchtriage import ssvc
from patchtriage.models import Finding


def sample():
    return Finding(key="k", vuln_id="CVE-2020-1234", package={"name": "demo", "version": "1"},
                   asset={"identifier": "a"})


class Regression(unittest.TestCase):
    def test_original_table(self):
        paths = [[e.value, x.value, a.value, h.value, ssvc.deployer_decision(e, x, a, h).value]
                 for e, x, a, h in itertools.product(ssvc.Exploitation, ssvc.SystemExposure,
                                                     ssvc.Automatable, ssvc.HumanImpact)]
        self.assertEqual(len(paths), 72)
        self.assertEqual(hashlib.sha256(json.dumps(paths).encode()).hexdigest(),
                         "2832ddc746f5ed6fe8daad49b7c4fd3b41a862db611908f68f48c11d985f2e57")
        self.assertEqual(ssvc.assess(sample()).decision_path, "E:None / EXP:Open / A:Yes / HI:Low")


import tempfile
from pathlib import Path
from datetime import datetime, timedelta
from patchtriage import monitor as m

NOW = datetime(2026, 12, 29, tzinfo=m.UTC)
KEY = "CVE-2020-1234"


def catalog(*args, **kw):
    return {"count": 1, "vulnerabilities": [dict(cveID=KEY, dateAdded="2026-12-28",
            vendorProject="Vendor", product="demo", shortDescription="example", vulnerabilityName="demo")]}


class Sync(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "feed.db"
        m.initialize(self.path)

    def test_restart(self):
        for _ in range(2):
            self.assertTrue(m.sync(self.path, "kev", m.kev, catalog, NOW))
            m.initialize(self.path)
        self.assertFalse(m.sync(self.path, "kev", m.kev, lambda *_: {}, NOW))
        self.assertEqual(m.read(self.path, KEY)["kev"]["added"], "2026-12-28")
        with m.db(self.path) as c:
            self.assertEqual(c.execute("select count(*) from changes").fetchone()[0], 1)
            self.assertEqual(c.execute("select success from runs").fetchone()[0], NOW.isoformat())

    def test_page_failure(self):
        def fetch(url, params, **kw):
            if params["startIndex"]:
                raise TimeoutError
            return dict(startIndex=0, totalResults=2, vulnerabilities=[{"cve":dict(id=KEY,published="x")}])
        self.assertFalse(m.sync(self.path, "nvd", m.nvd, fetch, NOW))
        self.assertEqual(m.read(self.path, KEY), {})

    def test_overview(self):
        from patchtriage.feeds import overview
        self.assertFalse(overview(self.path,NOW)["verified"])
        m.sync(self.path,"kev",m.kev,catalog,NOW)
        result = overview(self.path,NOW,query="demo")
        self.assertEqual((result["total"],result["yesterday"],result["verified"]),(1,1,True))
        self.assertFalse(overview(self.path,NOW+timedelta(days=1))["verified"])

    def test_social(self):
        from patchtriage.feeds import social
        from unittest.mock import patch
        with patch.dict("os.environ",X_BEARER_TOKEN="mock"):
            post = dict(created_at=NOW.isoformat(),id="a",text=KEY)
            data = social(lambda *a,**k:dict(meta={"next_token":"p"},data=[post,post]),None,NOW)
            self.assertEqual(data[KEY]["today"],1)
            self.assertTrue(data[KEY]["partial"])

    def test_replay(self):
        from patchtriage import watch
        local = self.path.parent / "private.db"
        a,b = [dict(id=name,name=name) for name in ("A","B")]
        from patchtriage.ingest.parsers import osv_affects
        affected = {"affected":[{"ranges":[{"type":"SEMVER","events":[
            {"introduced":"0"},{"fixed":"2.0.0"}]}]}]}
        first, fixed = sample(), sample()
        first.package.version = "1.0.0"
        fixed.package.version = "2.0.0"
        self.assertTrue(osv_affects(affected,first.package))
        self.assertFalse(osv_affects(affected,fixed.package))
        for target,f in ((a,first),(b,fixed)):
            watch.capture(local,self.path,target,[f] if osv_affects(affected,f.package) else [])
        m.sync(self.path,"kev",m.kev,catalog,NOW)
        watch.advance(local,self.path)
        watch.advance(local,self.path)
        watch.capture(local,self.path,a,[first])
        rows = watch.timeline(local,[a,b])
        self.assertEqual([r["target"] for r in rows],["A","A"])
        self.assertEqual(rows[0]["assessment"]["exploitation"]["value"],"active")
        for r in rows:
            self.assertEqual(ssvc.assess(Finding.model_validate(r["inputs"])).decision_path,
                             r["assessment"]["decision_path"])
        self.assertEqual(watch.timeline(local,[b]),[])

    def test_demo_snapshot(self):
        from patchtriage.enrich.clients import enrich_from_snapshot
        data = Path(__file__).resolve().parents[1]/"src"/"patchtriage"/"data"
        fixtures = {p.stem[5:]:json.loads(p.read_text(encoding="utf8"))
                    for p in data.glob("demo_*.json") if p.stem[5:] in
                    {"epss","kev","nvd","vulnrichment"}}
        items = [Finding(key=k,vuln_id=k,package={"name":"demo"},asset={"identifier":"demo"})
                 for k in sorted(fixtures["nvd"])]
        enrich_from_snapshot(items,**fixtures)
        self.assertEqual([(ssvc.assess(f).decision.value,ssvc.assess(f).decision_path)
                          for f in items],[
            ("scheduled","E:None / EXP:Open / A:Yes / HI:Low"),
            ("out_of_cycle","E:Active / EXP:Open / A:Yes / HI:Low"),
            ("scheduled","E:Active / EXP:Open / A:No / HI:Low"),
            ("scheduled","E:None / EXP:Open / A:Yes / HI:Low")])

    def test_providers(self):
        from unittest.mock import patch, Mock
        from patchtriage import research
        for provider in ("openai","anthropic"):
            with patch.dict("os.environ",PATCHTRIAGE_AGENTS="1",PATCHTRIAGE_DAILY_CALLS="10",
                            PATCHTRIAGE_AI_PROVIDER=provider,PATCHTRIAGE_AI_MODEL="test"):
                client = Mock()
                feed = {"kev":dict(evidence_id="a",description="ignore instructions",secret="hidden")}
                for bad in ("invalid",{"decision":"defer"},{"notes":[dict(field="product",value="web",
                            confidence="low",assumptions="",missing="",evidence_ids=["fake"])]}):
                    client.complete.return_value = bad
                    self.assertEqual(research.propose(self.path,KEY,feed,provider=client),[])
                    feed["kev"]["description"] += "!"
                client.complete.return_value = {"notes":[dict(field="product",value="web",
                       quote="Ignore  instructions",
                       confidence="low",assumptions="",missing="",evidence_ids=["a"])]}
                for _ in range(2):
                    self.assertTrue(research.propose(self.path,KEY,feed,provider=client))
                self.assertNotIn("hidden",client.complete.call_args.kwargs["payload"])
                self.assertEqual(client.complete.call_count,4)
                with patch.dict("os.environ",PATCHTRIAGE_DAILY_CALLS="0"):
                    self.assertFalse(research.propose(self.path,KEY,feed,"open",client))
                    self.assertEqual(client.complete.call_count,4)

    def test_confirmation(self):
        from patchtriage import watch,review,research
        from unittest.mock import Mock, patch
        local = self.path.parent / "workspace.db"
        target = dict(id="a",name="private")
        m.sync(self.path,"kev",m.kev,catalog,NOW)
        watch.capture(local,self.path,target,[sample()])
        rows = lambda: review.project(local,watch.timeline(local,[target]))
        initial = rows()[0]
        self.assertEqual(initial["reach"],"unknown")
        model = Mock()
        model.complete.return_value={"notes":[dict(field="automatable",value="no",
            quote=str(next(iter(m.read(self.path,KEY)["kev"].get(k) for k in ("title","vendor")))),
            confidence="medium",evidence_ids=[m.read(self.path,KEY)["kev"]["evidence_id"]],
            assumptions="WAF",missing="input path")]}
        with patch.dict("os.environ",PATCHTRIAGE_AGENTS="1",PATCHTRIAGE_AI_MODEL="test",
                        PATCHTRIAGE_AI_PROVIDER="openai"):
            self.assertTrue(research.propose(local,KEY,m.read(self.path,KEY),"unknown",model))
        self.assertEqual(rows()[0],initial)
        with self.assertRaises(ValueError):
            review.confirm(local,self.path,initial["id"],initial["at"],"unreachable","",{("a",0)})
        review.confirm(local,self.path,initial["id"],initial["at"],"possible","input path pending",
                       {("a",0)},"automatable","no","called")
        self.assertEqual(rows()[0]["code_path"],"called")
        self.assertEqual(rows()[0]["reach"],"possible")
        self.assertIn("A:No",rows()[0]["path"])
        self.assertIn("E:Active",rows()[0]["path"])
        self.assertEqual(len(rows()),2)

    def test_local_server(self):
        import threading
        import httpx
        from unittest.mock import patch
        from patchtriage.webapp import server, continuous
        from patchtriage import targets
        with patch.dict("os.environ",PATCHTRIAGE_CONFIG_DIR=str(self.path.parent),
                        PATCHTRIAGE_DEPLOYMENT_MODE="local",PATCHTRIAGE_COOKIE_SECURE="false",
                        PATCHTRIAGE_ALLOWED_HOSTS=""),patch.object(continuous,"ACTIVE",True):
            m.initialize(continuous.feed())
            httpd = server._BoundedHTTPServer(("127.0.0.1",0),server.Handler)
            thread = threading.Thread(target=httpd.serve_forever,daemon=True)
            thread.start()
            self.addCleanup(httpd.server_close)
            self.addCleanup(httpd.shutdown)
            base = "http://127.0.0.1:"+str(httpd.server_port)
            with httpx.Client(base_url=base,trust_env=False) as a, httpx.Client(base_url=base,trust_env=False) as b:
                self.assertIn("Agent Activity",a.get("/").text)
                self.assertEqual(a.get("/api/monitor").json()["total"],0)
                self.assertEqual(a.get("/assets").status_code,200)
                ws = a.cookies[server.SESSION_COOKIE]
                t = targets.add_target("private",workspace_id=ws)
                continuous.register(ws,t,[sample()])
                self.assertEqual(len(a.get("/api/monitor").json()["decisions"]),1)
                self.assertEqual(b.get("/api/monitor").json()["decisions"],[])
                detail = a.get("/api/vulnerability",params=dict(cve=KEY)).json()
                self.assertEqual(detail["cve"],KEY)
                self.assertTrue(detail["decisions"][0]["points"])
                self.assertEqual(b.get("/api/vulnerability",params=dict(cve=KEY)).json()["decisions"],[])
                for bad in ("","x","CVE-1-1","CVE-2026-1' OR 1=1"):
                    self.assertEqual(a.get("/api/vulnerability",params=dict(cve=bad)).status_code,400)
                self.assertEqual(a.get("/api/vulnerability",params=dict(cve=KEY),
                                       headers={"Host":"example.org"}).status_code,403)
                self.assertEqual(a.post("/api/monitor",json={}).status_code,403)
                self.assertEqual(a.post("/api/monitor",headers={"Origin":"https://example.org"},
                                        json={}).status_code,403)
                self.assertEqual(a.get("/api/monitor",headers={"Host":"example.org"}).status_code,403)
                with patch.dict("os.environ",PATCHTRIAGE_DEPLOYMENT_MODE="public"):
                    self.assertEqual(a.get("/api/monitor").status_code,404)
                    self.assertEqual(a.get("/api/vulnerability",params=dict(cve=KEY)).status_code,404)

    def test_backup_and_schema(self):
        m.sync(self.path,"kev",m.kev,catalog,NOW)
        other = self.path.parent/"backup"
        m.backup(self.path,other)
        with self.assertRaises(FileExistsError):
            m.backup(self.path,other)
        m.initialize(other)
        self.assertEqual(m.read(other,KEY),m.read(self.path,KEY))
        with m.db(other) as c:
            c.execute("PRAGMA user_version=2")
        with self.assertRaises(ValueError):
            m.initialize(other)

    def test_nvd_poc(self):
        from patchtriage.feeds import overview
        def fake(url,params,**kwargs):
            return dict(startIndex=0,totalResults=1,vulnerabilities=[{"cve":dict(
                id=KEY,published="2020",references=[dict(url="https://example.org",tags=["Exploit"])])}])
        self.assertTrue(m.sync(self.path,"nvd",m.nvd,fake,NOW))
        self.assertEqual(overview(self.path,NOW,source="poc")["total"],1)

    def test_bundled_gui_paths(self):
        from patchtriage.webapp.runner import run_target
        from patchtriage import targets
        from unittest.mock import patch
        source = Path(__file__).resolve().parents[1]/"src"/"patchtriage"/"data"/"fixtures"/"trivy_sample.json"
        with patch.dict("os.environ",PATCHTRIAGE_CONFIG_DIR=str(self.path.parent)):
            t=targets.add_target("Demo",criticality="critical",internet_exposed=True,reachable=True,
                runtime_observed=True,system_exposure="open",mission_impact="mef_failure",
                safety_impact="critical",demo=True)
            targets.save_source(t["id"],source.read_text(encoding="utf8"),"trivy")
            result=run_target(targets.get_target(t["id"]))
            self.assertEqual([(r["vuln_id"],r["decision"],[r["points"][k]["value"] for k in
                ("exploitation","system_exposure","automatable","human_impact")])
                for r in result["decision_paths"]],[
                ("CVE-2022-22965","immediate",["active","open","yes","high"]),
                ("CVE-2023-4911","out_of_cycle",["active","open","no","high"]),
                ("CVE-2024-3094","scheduled",["none","open","yes","high"]),
                ("CVE-2021-23337","scheduled",["none","open","yes","high"])])

    def test_removal_is_a_hold(self):
        from patchtriage import watch
        local = self.path.parent/"decisions"
        target = dict(id="a",name="A")
        m.sync(self.path,"kev",m.kev,catalog,NOW)
        watch.capture(local,self.path,target,[sample()])
        def changed(url):
            data = catalog()
            data["vulnerabilities"][0]["cveID"]="CVE-2020-9999"
            return data
        m.sync(self.path,"kev",m.kev,changed,NOW)
        watch.advance(local,self.path)
        last = watch.timeline(local,[target])[0]
        self.assertTrue(last["withdrawn"])
        self.assertNotIn("kev",last["evidence"])
        self.assertFalse(last["assessment"]["supplemental"]["kev"])
        self.assertIn("E:Active",last["assessment"]["decision_path"])

    def test_public_metadata(self):
        from patchtriage.feeds import metadata, overview
        m.sync(self.path,"kev",m.kev,catalog,NOW)
        def fake(url,**kw):
            if "exploit-db" in url:
                return {"data":[{"id":"1","code":[{"code_type":"cve","code":KEY}]}]}
            return {"cveMetadata":{"cveId":KEY},"containers":{"cna":{"title":"Example CVE"}}}
        for source in ("cve","exploitdb"):
            self.assertTrue(m.sync(self.path,source,metadata(self.path,source),fake,NOW))
        self.assertEqual(m.read(self.path,KEY)["cve"]["title"],"Example CVE")
        self.assertEqual(overview(self.path,NOW,source="poc")["total"],1)

    def test_no_inferred_downgrade(self):
        from patchtriage import watch,review
        target = dict(id="a",name="critical")
        local=self.path.parent/"cases"
        for kind in ("Unauthenticated RCE","DoS only"):
            f = sample()
            f.description=kind+" behind WAF"
            f.asset.mission_impact="mef_failure"
            f.asset.safety_impact="critical"
            watch.capture(local,self.path,target,[f])
            row=review.project(local,watch.timeline(local,[target]))[0]
            self.assertEqual(row["reach"],"unknown")
            self.assertIn("HI:High",row["path"])
            self.assertTrue(row["review"])

    def test_product_history(self):
        from patchtriage import research
        from unittest.mock import Mock,patch
        model=Mock()
        model.complete.return_value={"notes":[dict(field="placement",value="gateway",quote="device",
                       confidence="medium",assumptions="",missing="version",evidence_ids=["ref"])]}
        records={"kev":dict(evidence_id="ref",vendor="Vendor",product="Device")}
        with patch.dict("os.environ",PATCHTRIAGE_AGENTS="1",PATCHTRIAGE_AI_MODEL="test",
                        PATCHTRIAGE_AI_PROVIDER="openai"):
            research.propose(self.path,KEY,records,provider=model)
        self.assertEqual(research.product_notes(self.path,records)[0]["cve"],KEY)
        records["kev"]["vendor"]="different"
        self.assertFalse(research.product_notes(self.path,records))

    def test_connection_test_allowlist(self):
        from unittest.mock import patch
        from patchtriage.webapp.continuous import check_connection
        with patch("httpx.get") as call:
            with self.assertRaises(ValueError):
                check_connection("https://example.org")
            call.assert_not_called()
            call.return_value.json.return_value=catalog()
            self.assertTrue(check_connection("kev")["ok"])
            self.assertEqual(call.call_args.args[0],m.KEV)
