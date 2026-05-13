"""Thin wrappers around `oc` CLI calls used by install.py / uninstall.py.

We shell out to `oc` rather than depending on the kubernetes Python client to
keep dependencies minimal and to mirror the troubleshooting steps in the wiki.
"""
from __future__ import annotations

import shlex
import subprocess
from typing import Sequence


class OCError(RuntimeError):
    pass


def run(cmd: str | Sequence[str], *, capture: bool = False, check: bool = True,
        stdin: str | None = None) -> subprocess.CompletedProcess:
    if isinstance(cmd, str):
        cmd = shlex.split(cmd)
    result = subprocess.run(
        list(cmd),
        capture_output=capture,
        text=True,
        input=stdin,
    )
    if check and result.returncode != 0:
        parts = [f"$ {' '.join(cmd)}", f"exit={result.returncode}"]
        if capture:
            if result.stdout:
                parts.append(f"stdout:\n{result.stdout.rstrip()}")
            if result.stderr:
                parts.append(f"stderr:\n{result.stderr.rstrip()}")
        raise OCError("\n".join(parts))
    return result


# ---- session ---------------------------------------------------------------
def whoami() -> str | None:
    r = run("oc whoami", capture=True, check=False)
    return r.stdout.strip() if r.returncode == 0 else None


def server() -> str | None:
    r = run("oc whoami --show-server", capture=True, check=False)
    return r.stdout.strip() if r.returncode == 0 else None


def logged_in() -> bool:
    return whoami() is not None


def login(api: str, username: str, password: str, *, insecure: bool = True) -> None:
    cmd = ["oc", "login", api, "-u", username, "-p", password]
    if insecure:
        cmd.append("--insecure-skip-tls-verify=true")
    run(cmd, capture=True)


# ---- resources -------------------------------------------------------------
def apply_yaml(yaml_text: str) -> None:
    run(["oc", "apply", "-f", "-"], stdin=yaml_text)


def namespace_exists(ns: str) -> bool:
    return run(["oc", "get", "namespace", ns], capture=True, check=False).returncode == 0


def delete_namespace(ns: str, *, timeout: str = "120s") -> None:
    run(["oc", "delete", "namespace", ns, f"--timeout={timeout}", "--wait=true"], check=False)


def ensure_serviceaccount(ns: str, sa: str) -> None:
    r = run(["oc", "-n", ns, "create", "serviceaccount", sa,
             "--dry-run=client", "-o", "yaml"], capture=True)
    apply_yaml(r.stdout)


def sa_exists(ns: str, sa: str) -> bool:
    return run(["oc", "-n", ns, "get", "sa", sa], capture=True, check=False).returncode == 0


def add_scc_anyuid(sa: str, ns: str) -> None:
    run(["oc", "adm", "policy", "add-scc-to-user", "anyuid", "-z", sa, "-n", ns])


def remove_scc_anyuid(sa: str, ns: str) -> None:
    run(["oc", "adm", "policy", "remove-scc-from-user", "anyuid", "-z", sa, "-n", ns],
        check=False)


def set_deployment_sa(ns: str, deployment: str, sa: str) -> None:
    run(["oc", "-n", ns, "set", "serviceaccount", f"deployment/{deployment}", sa])


def rollout_status(ns: str, deployment: str, *, timeout: str = "300s") -> None:
    run(["oc", "-n", ns, "rollout", "status", f"deployment/{deployment}",
         f"--timeout={timeout}"])


def wait_pod_ready(ns: str, selector: str, *, timeout: str = "300s") -> None:
    run(["oc", "-n", ns, "wait", "--for=condition=Ready", "pod",
         "-l", selector, f"--timeout={timeout}"])


def route_host(ns: str, name: str) -> str:
    r = run(["oc", "-n", ns, "get", "route", name,
             "-o", "jsonpath={.spec.host}"], capture=True)
    host = r.stdout.strip()
    if not host:
        raise OCError(f"Route {ns}/{name} has no .spec.host")
    return host
