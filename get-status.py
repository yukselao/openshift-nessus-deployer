#!/usr/bin/env python3
"""Report the current state of the Nessus deployment.

Reads config.yaml in the same directory and prints:
- OpenShift: namespace, deployment, pod, service, route, ServiceAccount,
  SCC binding, secret — what exists, what's missing, age, restarts.
- Tenable SC: scanner registration (id, ip, port, status, enabled), zone
  memberships.
- Summary: tek-satir kurulum bilgisi (HEALTHY / PARTIAL / NOT_INSTALLED).

Read-only — hicbir kaynaga dokunmaz. Komut sondurum kodlari:
  0 = HEALTHY (her sey yerinde)
  1 = PARTIAL (bazi parcalar eksik)
  2 = NOT_INSTALLED (hicbir taraf kurulu degil)
  3 = ERROR (config eksik vs.)
"""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import urllib3
import yaml

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from lib.sc_client import SCClient, SCError                      # noqa: E402

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ---- ansi colors -----------------------------------------------------------
class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    RED = "\033[31m"
    BLUE = "\033[34m"
    DIM = "\033[2m"


def ok(s): return f"{C.GREEN}{s}{C.RESET}"
def warn(s): return f"{C.YELLOW}{s}{C.RESET}"
def bad(s): return f"{C.RED}{s}{C.RESET}"
def head(s): return f"{C.BOLD}{C.BLUE}{s}{C.RESET}"
def dim(s): return f"{C.DIM}{s}{C.RESET}"


# ---- helpers ---------------------------------------------------------------
def oc(args: list[str], *, capture: bool = True, check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(["oc", *args], capture_output=capture, text=True, check=check)


def oc_json(args: list[str]) -> dict | None:
    r = oc(args + ["-o", "json"])
    if r.returncode != 0:
        return None
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        return None


def parse_rfc3339(s: str) -> datetime | None:
    if not s:
        return None
    try:
        # k8s gives Z-suffixed UTC, e.g. 2026-05-13T07:00:00Z
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def humanize_age(start: datetime | None) -> str:
    if not start:
        return "?"
    delta = datetime.now(timezone.utc) - start
    total = int(delta.total_seconds())
    if total < 60:
        return f"{total}s"
    if total < 3600:
        return f"{total // 60}m{total % 60}s"
    if total < 86400:
        return f"{total // 3600}h{(total % 3600) // 60}m"
    return f"{total // 86400}d{(total % 86400) // 3600}h"


# ---- SC scanner status code -> label ---------------------------------------
SC_STATUS_LABEL = {
    1: "Working",
    4: "Connection error",
    8: "Reload required",
    16: "Unable to connect",
    256: "Updating",
    512: "Plugins out of date",
    4096: "Connected",
    8192: "Auth/registration",
    16384: "Certificate mismatch",
}


def sc_status_label(code) -> str:
    try:
        n = int(code)
    except (TypeError, ValueError):
        return str(code)
    return f"{n} ({SC_STATUS_LABEL.get(n, 'unknown')})"


# ---- OpenShift report ------------------------------------------------------
def report_openshift(ns: str) -> dict:
    """Return summary dict; print sections inline. Sets keys for summary."""
    state = {"oc_reachable": False, "namespace": False, "deploy_ready": False,
             "pod_ready": False, "route": None, "secret": False, "sa": False,
             "scc": False}

    # 1. oc reachability
    r = oc(["whoami", "--show-server"])
    if r.returncode != 0:
        print(bad("  oc'a login degil — `oc login` yap veya config.yaml'i kullanan install.py'yi calistir."))
        return state
    server = r.stdout.strip()
    user = oc(["whoami"]).stdout.strip()
    state["oc_reachable"] = True
    print(f"  Cluster:  {server}  {dim(f'(user={user})')}")

    # 2. namespace
    ns_data = oc_json(["get", "namespace", ns])
    if not ns_data:
        print(f"  Namespace {ns}: {bad('YOK')}")
        return state
    state["namespace"] = True
    ns_age = humanize_age(parse_rfc3339(ns_data["metadata"]["creationTimestamp"]))
    print(f"  Namespace {ns}: {ok('VAR')} {dim(f'(age={ns_age})')}")

    # 3. deployment
    dep = oc_json(["-n", ns, "get", "deployment", "nessus-scanner"])
    if dep:
        spec_replicas = dep["spec"].get("replicas", 0)
        ready = dep["status"].get("readyReplicas", 0)
        avail = dep["status"].get("availableReplicas", 0)
        image = dep["spec"]["template"]["spec"]["containers"][0]["image"]
        sa = dep["spec"]["template"]["spec"].get("serviceAccountName", "default")
        if ready == spec_replicas and avail == spec_replicas:
            state["deploy_ready"] = True
            tag = ok(f"{ready}/{spec_replicas} ready")
        else:
            tag = warn(f"{ready}/{spec_replicas} ready (avail={avail})")
        print(f"  Deployment nessus-scanner: {tag} {dim(f'(image={image}, sa={sa})')}")
    else:
        print(f"  Deployment nessus-scanner: {bad('YOK')}")

    # 4. pod(s)
    pods = oc_json(["-n", ns, "get", "pods", "-l", "app=nessus-scanner"])
    items = (pods or {}).get("items", [])
    if not items:
        print(f"  Pod: {bad('YOK')}")
    for p in items:
        name = p["metadata"]["name"]
        phase = p["status"].get("phase", "?")
        cs = (p["status"].get("containerStatuses") or [{}])[0]
        ready_flag = cs.get("ready", False)
        restarts = cs.get("restartCount", 0)
        started = cs.get("state", {}).get("running", {}).get("startedAt", "")
        age = humanize_age(parse_rfc3339(started))
        ready_str = ok("1/1 ready") if ready_flag else bad(f"NOT ready (phase={phase})")
        if ready_flag and phase == "Running":
            state["pod_ready"] = True
        restart_str = ok(f"restarts={restarts}") if restarts == 0 else warn(f"restarts={restarts}")
        print(f"  Pod {name}: {ready_str} {restart_str} {dim(f'(age={age})')}")

    # 5. service
    svc = oc_json(["-n", ns, "get", "service", "nessus-scanner"])
    if svc:
        port = svc["spec"]["ports"][0].get("port", "?")
        print(f"  Service nessus-scanner: {ok('VAR')} {dim(f'(ClusterIP, port={port})')}")
    else:
        print(f"  Service nessus-scanner: {bad('YOK')}")

    # 6. route
    route = oc_json(["-n", ns, "get", "route", "nessus-scanner"])
    if route:
        host = route["spec"].get("host", "")
        state["route"] = host
        tls = route["spec"].get("tls", {}).get("termination", "?")
        print(f"  Route nessus-scanner: {ok('VAR')} {dim(f'(tls={tls})')}")
        print(f"    URL: https://{host}/")
    else:
        print(f"  Route nessus-scanner: {bad('YOK')}")

    # 7. secret
    sec = oc_json(["-n", ns, "get", "secret", "nessus-credentials"])
    if sec:
        keys = sorted(list((sec.get("data") or {}).keys()))
        state["secret"] = True
        print(f"  Secret nessus-credentials: {ok('VAR')} {dim(f'(keys={keys})')}")
    else:
        print(f"  Secret nessus-credentials: {bad('YOK')}")

    # 8. SA + SCC binding
    sa = oc_json(["-n", ns, "get", "sa", "nessus-sa"])
    if sa:
        state["sa"] = True
        print(f"  ServiceAccount nessus-sa: {ok('VAR')}")
    else:
        print(f"  ServiceAccount nessus-sa: {bad('YOK')}")

    # `oc adm policy add-scc-to-user` modern OCP'de scc.users'a yazmiyor;
    # namespace icinde system:openshift:scc:anyuid ClusterRole'unu hedef alan
    # bir RoleBinding olusturuyor. Once oraya bak, fallback olarak scc.users.
    scc_bound = False
    rbs = oc_json(["-n", ns, "get", "rolebinding"])
    for rb in (rbs or {}).get("items", []):
        role_ref = (rb.get("roleRef") or {})
        if role_ref.get("name") != "system:openshift:scc:anyuid":
            continue
        for sub in rb.get("subjects") or []:
            if (sub.get("kind") == "ServiceAccount"
                    and sub.get("name") == "nessus-sa"
                    and (sub.get("namespace") or ns) == ns):
                scc_bound = True
                break
        if scc_bound:
            break
    if not scc_bound:
        # eski API fallback
        scc = oc_json(["get", "scc", "anyuid"])
        sa_ref = f"system:serviceaccount:{ns}:nessus-sa"
        if sa_ref in ((scc or {}).get("users") or []):
            scc_bound = True
    if scc_bound:
        state["scc"] = True
        print(f"  SCC anyuid -> nessus-sa: {ok('BAGLI')}")
    else:
        print(f"  SCC anyuid -> nessus-sa: {bad('BAGLI DEGIL')}")

    return state


# ---- SC report -------------------------------------------------------------
def report_sc(sc_cfg: dict, scanner_name: str) -> dict:
    state = {"sc_reachable": False, "scanner": None, "zones": []}
    try:
        sc = SCClient(sc_cfg["url"], sc_cfg["access_key"], sc_cfg["secret_key"])
        scanners = sc.list_scanners()
    except (SCError, Exception) as e:                            # noqa: BLE001
        print(bad(f"  SC erisilemiyor: {e}"))
        return state

    state["sc_reachable"] = True
    print(f"  Endpoint: {sc_cfg['url']}  {dim(f'(toplam scanner={len(scanners)})')}")

    found = next((s for s in scanners if s.get("name") == scanner_name), None)
    if not found:
        print(f"  Scanner '{scanner_name}': {bad('SC-DE YOK')}")
        return state

    state["scanner"] = found
    print(f"  Scanner '{scanner_name}': {ok('KAYITLI')}")
    print(f"    id={found.get('id')}  ip={found.get('ip')}  port={found.get('port')}")
    print(f"    status={sc_status_label(found.get('status'))}  enabled={found.get('enabled')}")

    # zone membership
    try:
        zones = sc.list_zones()
    except SCError as e:
        print(warn(f"  Zone listesi alinamadi: {e}"))
        return state
    sid = str(found.get("id"))
    member_of = []
    for z in zones:
        if any(str(s.get("id")) == sid for s in z.get("scanners", [])):
            member_of.append(z)
    state["zones"] = member_of
    if member_of:
        for z in member_of:
            print(f"    zone -> {z['name']} (id={z['id']})")
    else:
        print(f"    zone -> {warn('HICBIR ZONE-DA DEGIL')}")
    return state


# ---- summary ---------------------------------------------------------------
def summary(ocp_state: dict, sc_state: dict) -> int:
    """Return exit code: 0=healthy, 1=partial, 2=not_installed, 3=error."""
    if not ocp_state["oc_reachable"]:
        print(bad("  Sonuc: ERROR — `oc` cluster'a baglanamadi."))
        return 3

    ocp_present = ocp_state["namespace"]
    sc_present = bool(sc_state.get("scanner"))

    if not ocp_present and not sc_present:
        print(f"  Sonuc: {warn('NOT_INSTALLED')} — OpenShift'te kaynak yok, SC'de scanner kaydi yok.")
        return 2

    # Healthy = all of: namespace, deploy_ready, pod_ready, route, sa, scc, sc_scanner present
    healthy = all([
        ocp_state["namespace"], ocp_state["deploy_ready"], ocp_state["pod_ready"],
        ocp_state["route"], ocp_state["sa"], ocp_state["scc"], sc_present,
    ])
    if healthy:
        print(f"  Sonuc: {ok('HEALTHY')} — kurulum tam, pod calisiyor, SC'de kayitli.")
        return 0

    missing = []
    if not ocp_state["namespace"]: missing.append("namespace")
    if ocp_present and not ocp_state["deploy_ready"]: missing.append("deployment Ready")
    if ocp_present and not ocp_state["pod_ready"]: missing.append("pod Ready")
    if ocp_present and not ocp_state["route"]: missing.append("route")
    if ocp_present and not ocp_state["sa"]: missing.append("nessus-sa")
    if ocp_present and not ocp_state["scc"]: missing.append("anyuid binding")
    if ocp_present and not ocp_state["secret"]: missing.append("secret")
    if not sc_present and sc_state["sc_reachable"]: missing.append("SC scanner kaydi")
    print(f"  Sonuc: {warn('PARTIAL')} — eksik: {', '.join(missing) or '(?)'}")
    return 1


# ---- main ------------------------------------------------------------------
def main() -> int:
    cfg_path = ROOT / "config.yaml"
    if not cfg_path.exists():
        print(bad(f"{cfg_path.name} bulunamadi. 'cp config.yaml.example config.yaml' yap, doldur, tekrar dene."))
        return 3
    cfg = yaml.safe_load(cfg_path.read_text())
    ns = cfg["nessus"]["namespace"]
    scanner_name = cfg["nessus"]["scanner_name"]

    print(head(f"\n=== OpenShift (namespace={ns}) ==="))
    ocp_state = report_openshift(ns)

    print(head(f"\n=== Tenable Security Center (scanner={scanner_name}) ==="))
    sc_state = report_sc(cfg["security_center"], scanner_name)

    print(head("\n=== Ozet ==="))
    return summary(ocp_state, sc_state)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
