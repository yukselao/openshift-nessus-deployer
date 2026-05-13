#!/usr/bin/env python3
"""Tear down Nessus scanner from OpenShift and remove SC registration.

Reads config.yaml in the same directory. Idempotent: missing pieces are
skipped silently.
"""
from __future__ import annotations

import logging
import sys
from pathlib import Path

import urllib3
import yaml

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from lib import ocp                                              # noqa: E402
from lib.sc_client import SCClient, SCError                      # noqa: E402

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logging.basicConfig(
    level=logging.INFO,
    format="\033[1;33m[uninstall]\033[0m %(message)s",
)
log = logging.getLogger("uninstall")


def main() -> int:
    cfg_path = ROOT / "config.yaml"
    if not cfg_path.exists():
        log.error(f"{cfg_path.name} bulunamadi.")
        return 2
    cfg = yaml.safe_load(cfg_path.read_text())

    sc_cfg = cfg["security_center"]
    ocp_cfg = cfg["openshift"]
    nessus_cfg = cfg["nessus"]
    delete_timeout = cfg.get("timing", {}).get("delete_timeout_seconds", 120)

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

    # 1. SC delete
    log.info("[1/4] SC'den scanner kaydi siliniyor...")
    try:
        sc = SCClient(sc_cfg["url"], sc_cfg["access_key"], sc_cfg["secret_key"])
        sid, _ = sc.find_scanner(scanner_name)
        if sid:
            sc.delete_scanner(sid)
            log.info(f"SC scanner silindi: name='{scanner_name}' id={sid}")
        else:
            log.info(f"Scanner '{scanner_name}' SC'de bulunamadi (no-op).")
    except SCError as e:
        log.warning(f"SC silme basarisiz: {e}; OpenShift temizligi devam ediyor.")

    # 2. SCC unbind
    log.info("[2/4] anyuid SCC binding kaldiriliyor (nessus-sa)...")
    if ocp.sa_exists(ns, "nessus-sa"):
        ocp.remove_scc_anyuid("nessus-sa", ns)
    else:
        log.info("nessus-sa yok, atlandi.")

    # 3. Namespace delete
    log.info(f"[3/4] Namespace siliniyor: {ns}")
    if ocp.namespace_exists(ns):
        ocp.delete_namespace(ns, timeout=f"{delete_timeout}s")
    else:
        log.info(f"Namespace {ns} zaten yok.")

    # 4. Verify
    log.info("[4/4] Dogrulama...")
    if ocp.namespace_exists(ns):
        log.error(f"Namespace hala mevcut: {ns}")
        return 1
    log.info("Bitti. Namespace silindi, SC kaydi (varsa) kaldirildi.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:                              # noqa: BLE001
        logging.error(f"\033[1;31m[uninstall FAIL]\033[0m {e}")
        sys.exit(1)
