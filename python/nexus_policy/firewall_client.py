"""Task 8: fail-closed OPA sidecar client for the Entity & Legal Firewall.

Every cross-namespace read/write/billing/inference/transfer asks OPA:
    POST {base}/v1/data/nexus/firewall/decision   {"input": {...}}

Fail-closed: the ONLY path to allowed=True is an HTTP 200 whose JSON body has
result.allow == true (boolean). Timeouts, refused/reset connections, TLS
failures, non-200s, redirects, oversized or malformed bodies, an undefined
result, or a non-boolean allow all return allowed=False with a reason.
`check()` never raises.

Transport: HTTPS only, with a client certificate (mTLS) via the SSLContext from
nexus_crypto.keyservice.make_client_context(). Redirects are never followed.
"""

from __future__ import annotations

import http.client
import json
import ssl
from dataclasses import dataclass
from urllib.parse import urlsplit

DECISION_PATH = "/v1/data/nexus/firewall/decision"
MAX_BODY = 64 * 1024
DEFAULT_TIMEOUT_S = 0.5


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


def _deny(reason: str) -> Decision:
    return Decision(False, reason)


class FirewallClient:
    def __init__(self, base_url: str, ssl_context: ssl.SSLContext,
                 timeout_s: float = DEFAULT_TIMEOUT_S):
        u = urlsplit(base_url)
        if u.scheme != "https" or not u.hostname:
            raise ValueError("firewall OPA endpoint must be an https:// URL (mTLS required)")
        if ssl_context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("ssl_context must verify the OPA server certificate")
        self.host, self.port = u.hostname, u.port or 443
        self.ctx, self.timeout_s = ssl_context, timeout_s

    def check(self, *, action: str, source_namespace: str, target_namespace: str,
              arm_length_vendor_contract_id: str | None = None) -> Decision:
        inp = {"action": action, "source_namespace": source_namespace,
               "target_namespace": target_namespace}
        if arm_length_vendor_contract_id is not None:
            inp["arm_length_vendor_contract_id"] = arm_length_vendor_contract_id
        try:
            return self._query(inp)
        except Exception as exc:  # noqa: BLE001  fail-closed on anything unexpected
            return _deny(f"OPA_ERROR:{type(exc).__name__}")

    def _query(self, inp: dict) -> Decision:
        body = json.dumps({"input": inp}).encode()
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout_s,
                                           context=self.ctx)
        try:
            conn.request("POST", DECISION_PATH, body=body,
                         headers={"Content-Type": "application/json", "Connection": "close"})
            resp = conn.getresponse()
            if resp.status != 200:
                return _deny(f"OPA_HTTP_{resp.status}")
            raw = resp.read(MAX_BODY + 1)
            if len(raw) > MAX_BODY:
                return _deny("OPA_RESPONSE_TOO_LARGE")
        except (TimeoutError, ssl.SSLError, OSError, http.client.HTTPException) as exc:
            return _deny(f"OPA_UNREACHABLE:{type(exc).__name__}")
        finally:
            conn.close()
        try:
            doc = json.loads(raw)
        except ValueError:
            return _deny("OPA_BAD_JSON")
        result = doc.get("result") if isinstance(doc, dict) else None
        if not isinstance(result, dict):
            return _deny("OPA_UNDEFINED_RESULT")
        reason = result.get("reason")
        reason = reason if isinstance(reason, str) else "UNKNOWN"
        if result.get("allow") is True:
            return Decision(True, reason)
        return _deny(reason)
