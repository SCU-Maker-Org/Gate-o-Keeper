#!/usr/bin/env python3
"""Idempotently configure Authentik Webhook & Back-Channel Logout for LockerBackend.

Usage example:
  python3 scripts/setup-authentik-webhook.py \
    --webhook-url http://host.containers.internal:48401/api/auth/authentik-webhook \
    --backchannel-logout-url http://host.containers.internal:48401/api/auth/backchannel-logout
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

WEBHOOK_BODY_EXPRESSION = """ev = notification.event
model = ev.context.get("model", {})
action = str(ev.action)
uid = None
if not model.get("pk") and action in ("user_write", "user_offboarded"):
    uid = (ev.user or {}).get("uid")
return {
    "action": action,
    "modelName": model.get("model_name", ""),
    "pk": model.get("pk"),
    "uid": uid,
    "name": model.get("name"),
    "changes": ev.context.get("changes"),
}"""

EVENT_POLICIES = [
    {
        "name": "locker-match-core-model-updated",
        "action": "model_updated",
        "app": None,
        "model": "authentik_core.user",
    },
    {
        "name": "locker-match-core-model-deleted",
        "action": "model_deleted",
        "app": None,
        "model": "authentik_core.user",
    },
    {
        "name": "locker-match-group-model-updated",
        "action": "model_updated",
        "app": None,
        "model": "authentik_core.group",
    },
    {
        "name": "locker-match-group-model-deleted",
        "action": "model_deleted",
        "app": None,
        "model": "authentik_core.group",
    },
    {
        "name": "locker-match-user-write",
        "action": "user_write",
        "app": None,
        "model": None,
    },
    {
        "name": "locker-match-user-offboarded",
        "action": "user_offboarded",
        "app": None,
        "model": None,
    },
]


def load_dotenv(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        values[k] = v
    return values


def derive_origin(raw_url: str) -> str:
    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return ""


class AuthentikClient:
    def __init__(self, base_url: str, token: str, insecure: bool, dry_run: bool) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.dry_run = dry_run
        self.ssl_ctx = ssl._create_unverified_context() if insecure else None

    def request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        url = f"{self.base_url}{path}"
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json",
        }
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        if self.dry_run and method != "GET":
            print(f"[dry-run] {method} {path} -> {json.dumps(payload, ensure_ascii=False)}")
            return {"pk": f"dry-run:{path}", **(payload or {})}

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=self.ssl_ctx, timeout=60) as resp:
                body = resp.read().decode("utf-8")
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"{method} {path} failed ({exc.code}): {err_body}") from exc

    def find_by_name(self, list_path: str, name: str) -> dict[str, Any] | None:
        sep = "&" if "?" in list_path else "?"
        q = urllib.parse.quote(name)
        res = self.request("GET", f"{list_path}{sep}search={q}&page_size=100")
        for item in res.get("results", []):
            if item.get("name") == name:
                return item
        return None

    def upsert_by_name(
        self, list_path: str, name: str, payload: dict[str, Any], label: str
    ) -> dict[str, Any]:
        existing = self.find_by_name(list_path, name)
        if existing:
            pk = existing["pk"]
            updated = self.request("PATCH", f"{list_path.rstrip('/')}/{pk}/", payload)
            print(f"[updated] {label}: {name} ({pk})")
            return updated
        created = self.request("POST", list_path, payload)
        print(f"[created] {label}: {name} ({created.get('pk')})")
        return created


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    dotenv = load_dotenv(repo_root / ".env")

    def env_or_dotenv(key: str, default: str = "") -> str:
        return os.environ.get(key) or dotenv.get(key) or default

    default_base = (
        env_or_dotenv("AUTHENTIK_API_BASE_URL")
        or derive_origin(env_or_dotenv("AUTHENTIK_DISCOVERY_URL"))
        or derive_origin(env_or_dotenv("AUTHENTIK_ISSUER"))
    )

    parser = argparse.ArgumentParser(
        description="Configure Authentik webhook mappings, transport, policies, and notification rule for LockerBackend."
    )
    parser.add_argument(
        "--api-base",
        default=default_base,
        help="Authentik API base URL (default: derived from AUTHENTIK_API_BASE_URL or AUTHENTIK_ISSUER)",
    )
    parser.add_argument(
        "--api-token",
        default=env_or_dotenv("AUTHENTIK_API_TOKEN") or env_or_dotenv("AUTHENTIK_BOOTSTRAP_TOKEN"),
        help="Authentik API Bearer token (default: AUTHENTIK_API_TOKEN)",
    )
    parser.add_argument(
        "--webhook-url",
        required=True,
        help="Locker backend webhook URL reachable from Authentik worker (e.g. http://host.containers.internal:48401/api/auth/authentik-webhook)",
    )
    parser.add_argument(
        "--webhook-secret",
        default=env_or_dotenv("AUTHENTIK_WEBHOOK_SECRET") or env_or_dotenv("INTERNAL_MQTT_SECRET"),
        help="Webhook secret matching AUTHENTIK_WEBHOOK_SECRET (default: read from env/.env)",
    )
    parser.add_argument(
        "--destination-group",
        default="authentik Admins",
        help="Authentik destination group for the notification rule (must have >=1 user; default: 'authentik Admins')",
    )
    parser.add_argument(
        "--backchannel-logout-url",
        default="",
        help="Optional: also set OAuth2 provider logout_method=backchannel and logout_uri to this URL",
    )
    parser.add_argument(
        "--client-id",
        default=env_or_dotenv("AUTHENTIK_CLIENT_ID"),
        help="OAuth2 provider client_id (used with --backchannel-logout-url)",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Skip TLS certificate verification for Authentik API",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned mutations without modifying Authentik",
    )

    args = parser.parse_args()

    if not args.api_base:
        print("Error: --api-base is required (could not derive from env/.env).", file=sys.stderr)
        return 1
    if not args.api_token:
        print("Error: --api-token (or AUTHENTIK_API_TOKEN) is required.", file=sys.stderr)
        return 1
    if not args.webhook_secret:
        print(
            "Error: --webhook-secret (or AUTHENTIK_WEBHOOK_SECRET in .env) is required.",
            file=sys.stderr,
        )
        return 1

    client = AuthentikClient(args.api_base, args.api_token, args.insecure, args.dry_run)

    group = client.find_by_name("/api/v3/core/groups/", args.destination_group)
    if not group:
        print(
            f"Error: Authentik group '{args.destination_group}' not found.",
            file=sys.stderr,
        )
        return 1
    if not group.get("users"):
        print(
            f"Warning: group '{args.destination_group}' currently has 0 users; Authentik skips notifications when destination_group is empty.",
            file=sys.stderr,
        )

    body_mapping = client.upsert_by_name(
        "/api/v3/propertymappings/notification/",
        "locker-webhook-body",
        {"name": "locker-webhook-body", "expression": WEBHOOK_BODY_EXPRESSION},
        "WebhookMapping",
    )
    headers_expr = f"return {repr({'X-Authentik-Webhook-Secret': args.webhook_secret})}"
    headers_mapping = client.upsert_by_name(
        "/api/v3/propertymappings/notification/",
        "locker-webhook-headers",
        {"name": "locker-webhook-headers", "expression": headers_expr},
        "WebhookMapping",
    )

    transport = client.upsert_by_name(
        "/api/v3/events/transports/",
        "locker-webhook-transport",
        {
            "name": "locker-webhook-transport",
            "mode": "webhook",
            "send_once": True,
            "webhook_url": args.webhook_url,
            "webhook_mapping_body": body_mapping["pk"],
            "webhook_mapping_headers": headers_mapping["pk"],
        },
        "NotificationTransport",
    )

    policy_pks: list[str] = []
    for spec in EVENT_POLICIES:
        policy = client.upsert_by_name(
            "/api/v3/policies/event_matcher/",
            spec["name"],
            spec,
            "EventMatcherPolicy",
        )
        policy_pks.append(policy["pk"])

    rule = client.upsert_by_name(
        "/api/v3/events/rules/",
        "locker-user-sync-rule",
        {
            "name": "locker-user-sync-rule",
            "severity": "notice",
            "destination_group": group["pk"],
            "destination_event_user": False,
            "transports": [transport["pk"]],
        },
        "NotificationRule",
    )

    rule_pk = rule["pk"]
    existing_bindings: dict[str, dict[str, Any]] = {}
    if not args.dry_run:
        bindings_res = client.request(
            "GET", f"/api/v3/policies/bindings/?target={urllib.parse.quote(str(rule_pk))}&page_size=100"
        )
        for b in bindings_res.get("results", []):
            if b.get("policy"):
                existing_bindings[b["policy"]] = b

    for order, policy_pk in enumerate(policy_pks):
        binding_payload = {
            "policy": policy_pk,
            "target": rule_pk,
            "order": order,
            "enabled": True,
            "negate": False,
            "timeout": 30,
        }
        existing_b = existing_bindings.get(policy_pk)
        if existing_b:
            b_pk = existing_b["pk"]
            client.request("PATCH", f"/api/v3/policies/bindings/{b_pk}/", binding_payload)
            print(f"[updated] PolicyBinding order={order} -> policy={policy_pk}")
        else:
            client.request("POST", "/api/v3/policies/bindings/", binding_payload)
            print(f"[created] PolicyBinding order={order} -> policy={policy_pk}")

    if args.backchannel_logout_url:
        if not args.client_id:
            print(
                "Error: --client-id (or AUTHENTIK_CLIENT_ID) is required when --backchannel-logout-url is set.",
                file=sys.stderr,
            )
            return 1
        providers = client.request("GET", "/api/v3/providers/oauth2/?page_size=100").get("results", [])
        matched = [p for p in providers if p.get("client_id") == args.client_id]
        if not matched:
            print(f"Error: OAuth2 provider with client_id='{args.client_id}' not found.", file=sys.stderr)
            return 1
        for p in matched:
            p_pk = p["pk"]
            client.request(
                "PATCH",
                f"/api/v3/providers/oauth2/{p_pk}/",
                {
                    "logout_method": "backchannel",
                    "logout_uri": args.backchannel_logout_url,
                },
            )
            print(f"[updated] OAuth2Provider '{p['name']}' (pk={p_pk}) logout_uri={args.backchannel_logout_url}")

    print("Done.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
