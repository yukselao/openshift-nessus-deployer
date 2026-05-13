#!/usr/bin/env python3
"""Install Tenable Nessus scanner on OpenShift (or CRC) and register with SC.

Reads config.yaml in the same directory. Idempotent: re-running won't break
existing resources; missing pieces are created, present ones are left alone.
"""
from __future__ import annotations

import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import urllib3
import yaml

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from lib import ocp                                              # noqa: E402
from lib.sc_client import SCClient                               # noqa: E402

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logging.basicConfig(
    level=logging.INFO,
    format="\033[1;34m[install]\033[0m %(message)s",
)
log = logging.getLogger("install")


# ---- manifest templating ---------------------------------------------------
def render_manifest(path: Path, *, namespace: str, scanner_name: str,
                    image: str, secret_user: str, secret_pass: str) -> str:
    raw = path.read_text()
    docs = list(yaml.safe_load_all(raw))
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        kind = doc.get("kind")
        meta = doc.setdefault("metadata", {})
        if kind == "Namespace":
            meta["name"] = namespace
        elif "namespace" in meta or kind in ("Secret", "Deployment", "Service", "Route"):
            meta["namespace"] = namespace

        if kind == "Secret":
            sd = doc.setdefault("stringData", {})
            sd["USERNAME"] = secret_user
            sd["PASSWORD"] = secret_pass
        elif kind == "Deployment":
            for c in doc["spec"]["template"]["spec"]["containers"]:
                if c.get("name") != "nessus":
                    continue
                c["image"] = image
                for env in c.get("env", []):
                    if env.get("name") == "NAME":
                        env["value"] = scanner_name
    return yaml.safe_dump_all(docs)


# ---- zone resolution -------------------------------------------------------
def resolve_zone_ids(sc: SCClient, attach) -> list[int]:
    """attach can be 'all', 'none', or an iterable of int IDs."""
    if attach in (None, "none", []):
        log.info("Zones: attach=none (scanner hicbir zone'a baglanmayacak).")
        return []
    if attach == "all":
        zones = sc.list_zones()
        ids = [int(z["id"]) for z in zones if z.get("id") is not None]
        if ids:
            names = ", ".join(f"{z['name']}({z['id']})" for z in zones)
            log.info(f"Zones: attach=all (n={len(ids)}): {names}")
        else:
            log.warning("SC'de tanimli zone yok; zone'suz devam edilecek.")
        return ids
    if isinstance(attach, Iterable):
        ids = [int(z) for z in attach]
        log.info(f"Zones: attach={ids}")
        return ids
    raise ValueError(f"zones.attach: anlasilamadi: {attach!r}")


# ---- main ------------------------------------------------------------------
def main() -> int:
    cfg_path = ROOT / "config.yaml"
    if not cfg_path.exists():
        log.error(f"{cfg_path.name} bulunamadi. 'cp config.yaml.example config.yaml' yap, doldur, tekrar dene.")
        return 2
    cfg = yaml.safe_load(cfg_path.read_text())

    sc_cfg = cfg["security_center"]
    ocp_cfg = cfg["openshift"]
    nessus_cfg = cfg["nessus"]
    timing = cfg.get("timing") or {}
    zones_attach = (cfg.get("zones") or {}).get("attach", "all")

    # 1. oc session
    if not ocp.logged_in():
        log.info("oc'a login degil; config'teki bilgilerle login deniyor...")
        ocp.login(
            ocp_cfg["api"],
            ocp_cfg["username"],
            ocp_cfg["password"],
            insecure=ocp_cfg.get("insecure_skip_tls_verify", True),
        )
    log.info(f"Cluster: {ocp.server()}  (user: {ocp.whoami()})")

    ns = nessus_cfg["namespace"]
    scanner_name = nessus_cfg["scanner_name"]
    log.info(f"Namespace: {ns}  /  Scanner adi: {scanner_name}")

    # 2. Manifest apply
    log.info(f"[1/6] Manifest uygulaniyor (Namespace, Secret, Deployment, Service, Route)...")
    rendered = render_manifest(
        ROOT / "manifests" / "nessus-scanner.yaml",
        namespace=ns,
        scanner_name=scanner_name,
        image=nessus_cfg.get("image", "tenable/nessus:latest-ubuntu"),
        secret_user=nessus_cfg["admin_user"],
        secret_pass=nessus_cfg["admin_password"],
    )
    ocp.apply_yaml(rendered)

    # 3. anyuid SCC bind
    log.info("[2/6] anyuid SCC bind (nessus-sa)...")
    ocp.ensure_serviceaccount(ns, "nessus-sa")
    ocp.add_scc_anyuid("nessus-sa", ns)
    ocp.set_deployment_sa(ns, "nessus-scanner", "nessus-sa")

    # 4. Wait Ready
    timeout = f"{timing.get('pod_ready_timeout_seconds', 300)}s"
    log.info(f"[3/6] Pod Ready bekleniyor (timeout={timeout})...")
    time.sleep(3)
    ocp.rollout_status(ns, "nessus-scanner", timeout=timeout)
    ocp.wait_pod_ready(ns, "app=nessus-scanner", timeout=timeout)

    # 5. Nessus internal init
    boot = int(timing.get("nessus_internal_boot_seconds", 120))
    log.info(f"[4/6] Pod Ready. Nessus icsel init icin {boot}s bekleniyor...")
    time.sleep(boot)

    # 6. Route host
    host = ocp.route_host(ns, "nessus-scanner")
    route_port = int(nessus_cfg.get("route_port", 443))
    log.info(f"[5/6] Route host: {host}  (SC -> port {route_port})")

    # 7. SC scanner register
    log.info("[6/6] Tenable SC'ye scanner kaydi...")
    sc = SCClient(sc_cfg["url"], sc_cfg["access_key"], sc_cfg["secret_key"])
    existing_id, _ = sc.find_scanner(scanner_name)
    if existing_id:
        log.warning(f"Scanner '{scanner_name}' zaten SC'de var (id={existing_id}); olusturma atlandi.")
    else:
        zone_ids = resolve_zone_ids(sc, zones_attach)
        desc = nessus_cfg.get("description") or (
            f"OpenShift scanner — deployed {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}"
        )
        new_id = sc.create_scanner(
            name=scanner_name,
            ip=host,
            port=route_port,
            description=desc,
            username=nessus_cfg["admin_user"],
            password=nessus_cfg["admin_password"],
            zone_ids=zone_ids,
        )
        log.info(f"Scanner olusturuldu: name='{scanner_name}' id={new_id}")

    log.info(f"Bitti. Web UI: https://{host}/")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:                              # noqa: BLE001
        logging.error(f"\033[1;31m[install FAIL]\033[0m {e}")
        sys.exit(1)
