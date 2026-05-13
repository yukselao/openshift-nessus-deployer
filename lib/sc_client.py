"""Minimal Tenable Security Center REST client.

Only the operations required by install.py / uninstall.py:
- list scan zones
- find / create / delete a scanner
"""
from __future__ import annotations

import json
from typing import Any, Iterable

import requests


class SCError(RuntimeError):
    pass


class SCClient:
    def __init__(self, url: str, access_key: str, secret_key: str, verify_tls: bool = False):
        self.url = url.rstrip("/")
        self.verify = verify_tls
        self.headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-APIKey": f"accesskey={access_key}; secretkey={secret_key}",
        }

    def _request(self, method: str, path: str, payload: Any = None) -> tuple[int, Any, str]:
        url = f"{self.url}{path}"
        kwargs: dict[str, Any] = {"headers": self.headers, "verify": self.verify, "timeout": 30}
        if payload is not None:
            kwargs["data"] = json.dumps(payload)
        resp = requests.request(method, url, **kwargs)
        try:
            data = resp.json()
        except ValueError:
            data = None
        return resp.status_code, data, resp.text

    # ---- zones --------------------------------------------------------------
    def list_zones(self) -> list[dict]:
        st, data, text = self._request("GET", "/rest/zone?fields=id,name,ipList,scanners")
        if st != 200:
            raise SCError(f"GET /rest/zone failed: status={st} body={text[:300]}")
        return (data or {}).get("response") or []

    # ---- scanners -----------------------------------------------------------
    def _flatten_scanners(self, raw: Any) -> list[dict]:
        if isinstance(raw, list):
            return raw
        if isinstance(raw, dict):
            return list(raw.get("manageable") or []) + list(raw.get("usable") or [])
        return []

    def find_scanner(self, name: str) -> tuple[int | None, dict | None]:
        st, data, text = self._request(
            "GET",
            "/rest/scanner?fields=id,name,description,ip,port,status,enabled",
        )
        if st != 200:
            raise SCError(f"GET /rest/scanner failed: status={st} body={text[:300]}")
        for s in self._flatten_scanners((data or {}).get("response")):
            if s.get("name") == name:
                sid = s.get("id")
                try:
                    sid = int(sid) if sid is not None else None
                except (TypeError, ValueError):
                    pass
                return sid, s
        return None, None

    def list_scanners(self) -> list[dict]:
        st, data, text = self._request(
            "GET",
            "/rest/scanner?fields=id,name,description,ip,port,status,enabled",
        )
        if st != 200:
            raise SCError(f"GET /rest/scanner failed: status={st} body={text[:300]}")
        return self._flatten_scanners((data or {}).get("response"))

    def create_scanner(
        self,
        *,
        name: str,
        ip: str,
        port: int | str = 8834,
        description: str = "",
        username: str,
        password: str,
        zone_ids: Iterable[int] = (),
        verify_host: bool = False,
        use_proxy: bool = False,
        enabled: bool = True,
        agent_capable: bool = False,
        was_capable: bool = False,
    ) -> int:
        payload = {
            "name": name,
            "description": description,
            "context": "",
            "status": -1,
            "createdTime": 0,
            "modifiedTime": 0,
            "authType": "password",
            "username": username,
            "password": password,
            "ip": ip,
            "port": str(port),
            "verifyHost": "true" if verify_host else "false",
            "useProxy": "true" if use_proxy else "false",
            "enabled": "true" if enabled else "false",
            "zones": [{"id": int(z)} for z in zone_ids],
            "agentCapable": "true" if agent_capable else "false",
            "wasCapable": "true" if was_capable else "false",
            "nessusManagerOrgs": [],
            "accessKey": "",
            "secretKey": "",
        }
        st, data, text = self._request("POST", "/rest/scanner", payload)
        if st != 200:
            raise SCError(f"POST /rest/scanner failed: status={st} body={text[:300]}")
        new_id = ((data or {}).get("response") or {}).get("id")
        try:
            return int(new_id)
        except (TypeError, ValueError):
            raise SCError(f"POST /rest/scanner: created but id missing from response: {data}")

    def delete_scanner(self, scanner_id: int) -> None:
        st, _, text = self._request("DELETE", f"/rest/scanner/{scanner_id}")
        if st != 200:
            raise SCError(f"DELETE /rest/scanner/{scanner_id} failed: status={st} body={text[:300]}")
