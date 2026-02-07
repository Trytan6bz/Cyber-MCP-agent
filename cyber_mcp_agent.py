python
# cyber_mcp_agent.py
import json
import os
import sys
import time
import requests
from typing import Dict, List, Any, Optional

class RunZeroMCPAgent:
    def __init__(
        self,
        mcp_url: str = "http://localhost:9000/mcp",
        local_auth_token: Optional[str] = None,
        verbose: bool = True
    ):
        self.mcp_url = mcp_url.rstrip("/") + "/mcp"
        self.local_auth_token = local_auth_token or os.getenv("MCP_AUTH_TOKEN")
        self.verbose = verbose
        self._headers = {"Content-Type": "application/json"}
        if self.local_auth_token:
            self._headers["Authorization"] = f"Bearer {self.local_auth_token}"

    def _log(self, msg: str):
        if self.verbose:
            print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}]  {msg}")

    def _call_mcp(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """
        Invoke an MCP method via JSON-RPC 2.0.
        """
        payload = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": int(time.time() * 1000)
        }
        try:
            resp = requests.post(self.mcp_url, json=payload, headers=self._headers, timeout=60)
            resp.raise_for_status()
            result = resp.json()
            if "error" in result:
                raise RuntimeError(f"MCP Error [{result['error'].get('code')}]: {result['error'].get('message')}")
            return result.get("result", {})
        except requests.exceptions.RequestException as e:
            raise ConnectionError(f"Failed to reach MCP server at {self.mcp_url}: {e}")

    # === MCP Tools ===

    def scan(self, targets: List[str], scan_type: str = "full", tags: List[str] = None) -> Dict[str, Any]:
        """Trigger a scan and return scan metadata."""
        params = {
            "targets": targets,
            "scan_type": scan_type,
        }
        if tags:
            params["tags"] = tags
        self._log(f"Triggering scan on {len(targets)} targets ({scan_type})...")
        return self._call_mcp("runzero.scan", params)

    def inventory(self, filters: Dict[str, Any] = None, limit: int = 500) -> List[Dict[str, Any]]:
        """Query inventory."""
        params = {"limit": limit}
        if filters:
            params["filters"] = filters
        return self._call_mcp("runzero.inventory", params)

    def assets(self, asset_ids: List[str]) -> List[Dict[str, Any]]:
        """Get detailed asset info."""
        return self._call_mcp("runzero.assets", {"asset_ids": asset_ids})

    # === Agent Logic ===

    def discover_and_flag_shadow_it(self) -> Dict[str, Any]:
        """
        End-to-end workflow:
        1. Run quick internet_exposure scan on all public-facing CIDRs (or "0.0.0.0/0")
        2. Query for internet-exposed assets
        3. Detect shadow IT patterns:
            - Services like jira/confluence/minio/greasemonkey exposed
            - Dev-test tags without prod tagging
            - Unknown cloud instances
        4. Return prioritized findings
        """
        self._log(" Starting RunZero MCP-based Shadow IT Discovery...")

        # Step 1: Scan public internet (or configured external CIDRs)
        try:
            scan_result = self.scan(targets=["0.0.0.0/0"], scan_type="internet_exposure", tags=["shadow-it-discovery"])
            scan_id = scan_result.get("id")
            self._log(f"Scan started: {scan_id}")
        except Exception as e:
            self._log(f" Scan failed: {e}")
            return {"error": str(e), "success": False}

        # Step 2: Poll scan status (MCP doesn't return it directly — we infer via inventory)
        self._log(" Waiting for scan to complete...")
        time.sleep(10)  # Real agents should check `runzero.status(scan_id)` if available

        # Step 3: Query internet-exposed assets
        try:
            filters = {
                "internet_exposed": True,
                "tag": "shadow-it-discovery"
            }
            assets = self.inventory(filters=filters, limit=1000)
        except Exception as e:
            self._log(f" Inventory query failed: {e}")
            return {"error": "Inventory fetch failed", "details": str(e), "success": False}

        self._log(f"🔍 Found {len(assets)} internet-exposed assets from scan.")

        # Step 4: Flag shadow IT
        shadow_assets = []
        suspicious_services = {
            "jira", "confluence", "grafana", "elasticsearch", "minio", "kibana",
            "jenkins", "gitlab", "nexus", "dev", "test"
        }

        for asset in assets:
            flags = []
            hostname = (asset.get("hostname") or "").lower()
            services = asset.get("services", [])
            tags = asset.get("tags", [])
            cloud = asset.get("cloud", {})

            # — Internet-exposed risky services —
            for svc in services:
                port = svc.get("port")
                proto = svc.get("protocol", "tcp")
                service = svc.get("service", "").lower()
                if port in {22, 23, 3389, 445, 21} or \
                   "jira" in service or "confluence" in service or \
                   "grafana" in service or "minio" in service or "elasticsearch" in service:
                    flags.append(f"Internet-exposed: {port}/{proto} — {service or 'unknown'}")

            # — Cloud check —
            if cloud:
                provider = cloud.get("provider", "")
                instance_id = cloud.get("instance_id", "")
                if instance_id and not any("prod" in t.lower() for t in tags):
                    flags.append(f" Unmarked cloud instance ({provider}/{instance_id})")

            # — SaaS/Dev pattern detection —
            if any(sig in hostname or sig in json.dumps(services) 
                   for sig in suspicious_services):
                flags.append("Potential dev/shadow service (e.g., Jira, MinIO)")

            if flags:
                shadow_assets.append({
                    "ip": asset.get("ip"),
                    "hostname": asset.get("hostname"),
                    "tags": tags,
                    "services": [{"port": s.get("port"), "service": s.get("service")} for s in services],
                    "cloud": cloud,
                    "flags": flags,
                    "risk_score": len(flags) + (10 if "22/tcp" in str(flags) or "3389/tcp" in str(flags) else 0)
                })

        # Sort by risk
        shadow_assets.sort(key=lambda x: x["risk_score"], reverse=True)

        report = {
            "success": True,
            "scan_id": scan_id,
            "total_assets_queried": len(assets),
            "shadow_it_findings": len(shadow_assets),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "findings": shadow_assets[:50]  # Top 50
        }

        self._log(f" Complete! Found {len(shadow_assets)} shadow IT candidates.")
        return report


# === CLI Entry Point ===
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="RunZero MCP Shadow IT Discovery Agent")
    parser.add_argument("--mcp-url", default="http://localhost:9000/mcp", help="MCP server URL")
    parser.add_argument("--mcp-token", default=os.getenv("MCP_AUTH_TOKEN"), help="MCP local auth token")
    args = parser.parse_args()

    try:
        agent = RunZeroMCPAgent(
            mcp_url=args.mcp_url,
            local_auth_token=args.mcp_token
        )

        result = agent.discover_and_flag_shadow_it()

        print(json.dumps(result, indent=2))
        
        if not result.get("success"):
            sys.exit(1)

    except Exception as e:
        print(f"Fatal error: {e}", file=sys.stderr)
        sys.exit(1)
