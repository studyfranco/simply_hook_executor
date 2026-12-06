"""Strictly black-box HTTP API acceptance tests derived from docs/specs/FEATURES.md."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from run_blackbox import CTX, CanonicalClient, req


def _http_call(
    method: str,
    url: str,
    *,
    json_body: Any = None,
    raw_body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    if json_body is not None and raw_body is None:
        raw_body = json.dumps(json_body).encode("utf-8")
    body_bytes = raw_body if raw_body is not None else b""
    req_headers: dict[str, str] = {}
    if json_body is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req_obj = urllib.request.Request(
        url,
        data=body_bytes if body_bytes else None,
        headers=req_headers,
        method=method.upper(),
    )
    try:
        with urllib.request.urlopen(req_obj, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


class ApiBlackboxTests(unittest.TestCase):
    """Black-box acceptance tests covering REQ-001 through REQ-013."""

    @req("REQ-001")
    def test_health_and_readiness_probes(self) -> None:
        base = CTX["daemon"].base_url
        for path in ("/health", "/healthz"):
            s, _, b = _http_call("GET", f"{base}{path}", headers={"X-API-Key": "garbage-key"})
            self.assertEqual(s, 200)
            body = json.loads(b.decode("utf-8"))
            self.assertEqual(body.get("status"), "ok")
            self.assertEqual(body.get("service"), "simply_hook_executor")
        for path in ("/ready", "/readyz"):
            s, _, b = _http_call("GET", f"{base}{path}", headers={"X-API-Key": "garbage-key"})
            self.assertEqual(s, 200)
            body = json.loads(b.decode("utf-8"))
            self.assertEqual(body.get("status"), "ready")
            self.assertEqual(body.get("database"), "up")

    @req("REQ-002")
    def test_canonical_auth_replay_bound_ips_and_strict_json(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        s_unauth, _, _ = master.request("GET", "/api/auth/me", signed=False)
        self.assertEqual(s_unauth, 401)

        stale_ts = str(int(time.time()) - 400)
        s_stale, _, _ = master.request("GET", "/api/auth/me", timestamp=stale_ts)
        self.assertEqual(s_stale, 401)

        fixed_ts = str(int(time.time()))
        signed_hdrs = master.sign_headers("GET", "/api/auth/me", b"", timestamp=fixed_ts)
        s1, _, _ = master.request("GET", "/api/auth/me", signed=False, extra_headers=signed_hdrs)
        self.assertEqual(s1, 200)
        s2, _, _ = master.request("GET", "/api/auth/me", signed=False, extra_headers=signed_hdrs)
        self.assertEqual(s2, 401)

        s_bad_json, _, _ = master.request(
            "POST", "/api/keys", json_body={"name": "bad", "extra_unknown": 1}
        )
        self.assertIn(s_bad_json, (400, 422))

        ip_key = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-bound-ip-check", "bound_ips": "127.0.0.1/32"},
            expected_status=(200, 201),
        )
        try:
            ip_client = CanonicalClient(
                master.base_url, ip_key["plaintext_key"], ip_key["signing_secret"]
            )
            s_ok, _, _ = ip_client.request("GET", "/api/auth/me")
            self.assertEqual(s_ok, 200)
            s_denied, _, _ = ip_client.request(
                "GET", "/api/auth/me", extra_headers={"X-Forwarded-For": "198.51.100.10"}
            )
            self.assertEqual(s_denied, 403)
        finally:
            master.json("DELETE", f"/api/keys/{ip_key['id']}", expected_status=(200, 204))

    @req("REQ-003", "REQ-004")
    def test_master_immutability_and_key_lifecycle(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        keys = master.json("GET", "/api/keys", expected_status=200)
        master_row = next(k for k in keys if k["is_master"])

        # Master cannot rename, rotate, regenerate, or delete itself
        for method, path, body in (
            ("PUT", f"/api/keys/{master_row['id']}", {"name": "renamed-master"}),
            ("PATCH", f"/api/keys/{master_row['id']}", {"name": "renamed-master"}),
            ("POST", f"/api/keys/{master_row['id']}/rotate", {}),
            ("POST", f"/api/keys/{master_row['id']}/regenerate-key", {}),
            ("POST", f"/api/keys/{master_row['id']}/regenerate-secret", {}),
            ("DELETE", f"/api/keys/{master_row['id']}", None),
        ):
            st, _, _ = master.request(method, path, json_body=body)
            self.assertEqual(st, 403, f"expected 403 for {method} {path}, got {st}")

        # Master can update its bound_ips cleanly and restore default dual-stack
        upd_m = master.json(
            "PATCH",
            f"/api/keys/{master_row['id']}",
            {"bound_ips": "0.0.0.0/0,::/0"},
            expected_status=200,
        )
        self.assertEqual(upd_m["bound_ips"], "0.0.0.0/0,::/0")

        # Parent cannot grant can_manage_keys / can_manage_hooks / can_manage_ssh (R4)
        parent = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-parent", "can_manage_keys": True},
            expected_status=(200, 201),
        )
        daughter = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-daughter-upd"},
            expected_status=(200, 201),
        )
        parent_client = CanonicalClient(
            master.base_url, parent["plaintext_key"], parent["signing_secret"]
        )
        try:
            for scope_field in ("can_manage_keys", "can_manage_hooks", "can_manage_ssh"):
                st, _, _ = parent_client.request(
                    "POST",
                    "/api/keys",
                    json_body={"name": f"esc-{scope_field}", scope_field: True},
                )
                self.assertEqual(st, 403)

            # Update daughter via PATCH /api/keys/{id}
            patched = master.json(
                "PATCH",
                f"/api/keys/{daughter['id']}",
                {"name": "bb-daughter-renamed", "max_concurrent_jobs": 4},
                expected_status=200,
            )
            self.assertEqual(patched["name"], "bb-daughter-renamed")
            self.assertEqual(patched["max_concurrent_jobs"], 4)

            # Rotate & independent regeneration invalidate old credentials immediately
            rot = master.json("POST", f"/api/keys/{daughter['id']}/rotate", expected_status=200)
            old_client = CanonicalClient(
                master.base_url, daughter["plaintext_key"], daughter["signing_secret"]
            )
            self.assertEqual(old_client.request("GET", "/api/auth/me")[0], 401)

            regen_k = master.json(
                "POST", f"/api/keys/{daughter['id']}/regenerate-key", expected_status=200
            )
            stale_k = CanonicalClient(
                master.base_url, rot["plaintext_key"], rot["signing_secret"]
            )
            self.assertEqual(stale_k.request("GET", "/api/auth/me")[0], 401)

            regen_s = master.json(
                "POST", f"/api/keys/{daughter['id']}/regenerate-secret", expected_status=200
            )
            fresh = CanonicalClient(
                master.base_url, regen_k["plaintext_key"], regen_s["signing_secret"]
            )
            self.assertEqual(fresh.request("GET", "/api/auth/me")[0], 200)
        finally:
            master.json("DELETE", f"/api/keys/{daughter['id']}", expected_status=(200, 204))
            master.json("DELETE", f"/api/keys/{parent['id']}", expected_status=(200, 204))

    @req("REQ-004", "REQ-005", "REQ-006", "REQ-007", "REQ-010")
    def test_hooks_containment_execution_env_and_key_cascade_inventory(self) -> None:
        daemon = CTX["daemon"]
        master: CanonicalClient = daemon.client()

        # Script path containment (REQ-006)
        for bad_path in (
            "relative/path.sh",
            f"{daemon.allowed_dir}/../outside.sh",
            str(daemon.outside_script),
        ):
            st, _, _ = master.request(
                "POST",
                "/api/hooks",
                json_body={"name": "bb-bad-path", "script_path": bad_path},
            )
            self.assertEqual(st, 400, f"expected 400 for bad_path={bad_path}, got {st}")

        # Symlink inside allowed root pointing outside -> create accepted at syntax check or rejected, execution must refuse!
        esc_hook = master.json(
            "POST",
            "/api/hooks",
            {"name": "bb-escape-symlink", "script_path": str(daemon.escape_symlink)},
            expected_status=(200, 201),
        )
        try:
            st_esc, _, esc_body = master.request(
                "POST", f"/api/hooks/{esc_hook['id']}/execute", raw_body=b"{}"
            )
            self.assertIn(st_esc, (400, 403), esc_body.decode("utf-8", "replace"))
        finally:
            master.json("DELETE", f"/api/hooks/{esc_hook['id']}", expected_status=(200, 204))

        # run_as_user restriction for non-Master (REQ-010)
        hook_admin = master.json(
            "POST",
            "/api/keys",
            {
                "name": "bb-hook-admin",
                "can_manage_hooks": True,
                "can_manage_keys": True,
            },
            expected_status=(200, 201),
        )
        hook_admin_client = CanonicalClient(
            master.base_url, hook_admin["plaintext_key"], hook_admin["signing_secret"]
        )
        owned_hook_id = None
        try:
            st_priv, _, _ = hook_admin_client.request(
                "POST",
                "/api/hooks",
                json_body={
                    "name": "bb-priv-attempt",
                    "script_path": str(daemon.echo_script),
                    "run_as_user": "nobody",
                },
            )
            self.assertEqual(st_priv, 403)
            st_bad_user, _, _ = master.request(
                "POST",
                "/api/hooks",
                json_body={
                    "name": "bb-bad-user",
                    "script_path": str(daemon.echo_script),
                    "run_as_user": "-invalid",
                },
            )
            self.assertEqual(st_bad_user, 400)

            # Hook creation with parameter contract & dry-run / execution / env isolation (REQ-005, REQ-007)
            created_hook = hook_admin_client.json(
                "POST",
                "/api/hooks",
                {
                    "name": "bb-echo-env",
                    "description": "Echo msg cleanly",
                    "script_path": str(daemon.echo_script),
                    "default_timeout_seconds": 10,
                    "parameters": [
                        {
                            "param_key": "msg",
                            "description": "Message string",
                            "is_required": True,
                        }
                    ],
                },
                expected_status=(200, 201),
            )
            owned_hook_id = created_hook["id"]

            # Ownership conflict inventory (409) when deleting owner key before resolving hook (REQ-004)
            s_conf, _, b_conf = master.request("DELETE", f"/api/keys/{hook_admin['id']}")
            self.assertEqual(s_conf, 409)
            conf_json = json.loads(b_conf.decode("utf-8"))
            self.assertTrue(any(item["id"] == owned_hook_id for item in conf_json["inventory"]))

            # Missing required param & unknown param rejected with 400
            self.assertEqual(
                master.request(
                    "POST", f"/api/hooks/{owned_hook_id}/execute", json_body={}
                )[0],
                400,
            )
            self.assertEqual(
                master.request(
                    "POST",
                    f"/api/hooks/{owned_hook_id}/execute",
                    json_body={"msg": "ok", "unexpected": "1"},
                )[0],
                400,
            )

            # Dry-run preview returns command plan without running script
            test_res = master.json(
                "POST",
                f"/api/hooks/{owned_hook_id}/test",
                {"msg": "dry-run-val"},
                expected_status=200,
            )
            self.assertTrue(test_res["would_execute"])
            self.assertIsNotNone(test_res["command"])

            # Live execution passes shell meta chars safely via argv & strips DATABASE_URL / INITIAL_MASTER_KEY
            meta_msg = "; echo INJECTED #"
            exec_res = master.json(
                "POST",
                f"/api/hooks/{owned_hook_id}/execute",
                {"msg": meta_msg},
                expected_status=200,
            )
            self.assertEqual(exec_res["status"], "SUCCESS")
            self.assertIn(f"ARG1={meta_msg}", exec_res["stdout"])
            self.assertIn(f"PARAM_MSG={meta_msg}", exec_res["stdout"])
            self.assertNotIn("LEAKED", exec_res["stdout"])

            # Soft-delete -> restore lifecycle
            master.json("DELETE", f"/api/hooks/{owned_hook_id}", expected_status=(200, 204))
            active_hooks = master.json("GET", "/api/hooks", expected_status=200)
            self.assertFalse(any(h["id"] == owned_hook_id for h in active_hooks))
            master.json(
                "POST", f"/api/hooks/{owned_hook_id}/restore", expected_status=200
            )
            restored_hooks = master.json("GET", "/api/hooks", expected_status=200)
            self.assertTrue(any(h["id"] == owned_hook_id for h in restored_hooks))

            # Trash + delete key via explicit inventory resolution -> purge-hooks
            master.json(
                "DELETE",
                f"/api/keys/{hook_admin['id']}",
                {"resolutions": {owned_hook_id: {"action": "delete"}}},
                expected_status=(200, 204),
            )
            owned_hook_id = None
            master.json("POST", "/api/system/purge-hooks", {}, expected_status=200)
        finally:
            if owned_hook_id:
                master.request(
                    "DELETE",
                    f"/api/keys/{hook_admin['id']}",
                    json_body={"resolutions": {owned_hook_id: {"action": "delete"}}},
                )
            else:
                master.request("DELETE", f"/api/keys/{hook_admin['id']}")
            master.request("POST", "/api/system/purge-hooks", json_body={})

    @req("REQ-008", "REQ-009", "REQ-011")
    def test_auth_modes_per_hook_rbac_and_execution_visibility(self) -> None:
        daemon = CTX["daemon"]
        master: CanonicalClient = daemon.client()

        hook_canon = master.json(
            "POST",
            "/api/hooks",
            {
                "name": "bb-mode-canon",
                "script_path": str(daemon.echo_script),
                "auth_mode": "CANONICAL_V1",
            },
            expected_status=(200, 201),
        )
        hmac_secret = "super-hook-secret-123"
        hook_hmac = master.json(
            "POST",
            "/api/hooks",
            {
                "name": "bb-mode-hmac",
                "script_path": str(daemon.echo_script),
                "auth_mode": "HMAC_ONLY",
                "hmac_secret": hmac_secret,
                "parameters": [{"param_key": "msg", "is_required": False}],
            },
            expected_status=(200, 201),
        )
        hook_none = master.json(
            "POST",
            "/api/hooks",
            {
                "name": "bb-mode-none",
                "script_path": str(daemon.echo_script),
                "auth_mode": "NONE",
            },
            expected_status=(200, 201),
        )

        parent = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-rbac-parent", "can_manage_keys": True},
            expected_status=(200, 201),
        )
        d_a = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-rbac-da"},
            expected_status=(200, 201),
        )
        d_b = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-rbac-db"},
            expected_status=(200, 201),
        )
        p_client = CanonicalClient(
            master.base_url, parent["plaintext_key"], parent["signing_secret"]
        )
        da_client = CanonicalClient(
            master.base_url, d_a["plaintext_key"], d_a["signing_secret"]
        )
        db_client = CanonicalClient(
            master.base_url, d_b["plaintext_key"], d_b["signing_secret"]
        )

        try:
            # Indistinguishable 401 on unknown hook vs CANONICAL_V1 hook without key (REQ-008)
            st_unk, _, b_unk = _http_call(
                "POST", f"{master.base_url}/webhook/does-not-exist", raw_body=b"{}"
            )
            st_can, _, b_can = _http_call(
                "POST", f"{master.base_url}/webhook/bb-mode-canon", raw_body=b"{}"
            )
            self.assertEqual(st_unk, 401)
            self.assertEqual(st_can, 401)
            self.assertEqual(b_unk, b_can)

            # HMAC_ONLY accepts raw-body signature header
            hmac_payload = b'{"msg":"hello"}'
            hmac_hex = hmac.new(hmac_secret.encode("utf-8"), hmac_payload, hashlib.sha256).hexdigest()
            st_h, _, b_h = _http_call(
                "POST",
                f"{master.base_url}/webhook/bb-mode-hmac",
                raw_body=hmac_payload,
                headers={"X-Signature-256": f"sha256={hmac_hex}", "Content-Type": "application/json"},
            )
            self.assertEqual(st_h, 200, b_h.decode("utf-8", "replace"))

            # NONE works cleanly without signature headers, rejects stray signature header with 401
            st_n, _, _ = _http_call(
                "POST", f"{master.base_url}/webhook/bb-mode-none", raw_body=b"{}"
            )
            self.assertEqual(st_n, 200)
            st_n_sig, _, _ = _http_call(
                "POST",
                f"{master.base_url}/webhook/bb-mode-none",
                raw_body=b"{}",
                headers={"X-Signature-256": "sha256=deadbeef"},
            )
            self.assertEqual(st_n_sig, 401)

            # Grant Daughter A execute-only + view=false, Parent execute=false manage=true (R2 conjunction)
            master.json(
                "POST",
                f"/api/keys/{d_a['id']}/permissions",
                {
                    "hook_id": hook_canon["id"],
                    "can_execute": True,
                    "can_manage": False,
                    "can_view_execution": False,
                },
                expected_status=200,
            )
            master.json(
                "POST",
                f"/api/keys/{parent['id']}/permissions",
                {
                    "hook_id": hook_canon["id"],
                    "can_execute": False,
                    "can_manage": True,
                    "can_view_execution": True,
                },
                expected_status=200,
            )

            # §4 oracle discipline on out-of-scope key (404), plus R1 non-amplification on parent's own subtree (403)
            st_oos, _, _ = p_client.request(
                "POST",
                f"/api/keys/{d_b['id']}/permissions",
                json_body={"hook_id": hook_canon["id"], "can_execute": True, "can_manage": False},
            )
            self.assertEqual(st_oos, 404)

            p_sub = p_client.json(
                "POST",
                "/api/keys",
                {"name": "bb-parent-daughter"},
                expected_status=(200, 201),
            )
            try:
                st_amp, _, _ = p_client.request(
                    "POST",
                    f"/api/keys/{p_sub['id']}/permissions",
                    json_body={"hook_id": hook_canon["id"], "can_execute": True, "can_manage": False},
                )
                self.assertEqual(st_amp, 403)
            finally:
                master.request("DELETE", f"/api/keys/{p_sub['id']}")

            # Oracle discipline (§4): Daughter B receives 404 on hook_canon
            self.assertEqual(db_client.request("GET", f"/api/hooks/{hook_canon['id']}")[0], 404)

            # Creator-private execution visibility (REQ-011): Daughter A runs hook -> B gets 404
            ex = da_client.json(
                "POST", f"/api/hooks/{hook_canon['id']}/execute", {}, expected_status=200
            )
            self.assertEqual(
                db_client.request("GET", f"/api/executions/{ex['id']}")[0], 404
            )
            self.assertEqual(
                db_client.request("DELETE", f"/api/executions/{ex['id']}")[0], 404
            )
            self.assertEqual(
                da_client.request("GET", f"/api/executions/{ex['id']}")[0], 200
            )

            # R6: Master revokes Daughter A permission
            master.json(
                "DELETE",
                f"/api/keys/{d_a['id']}/permissions/{hook_canon['id']}",
                expected_status=(200, 204),
            )
        finally:
            for k_id in (d_a["id"], d_b["id"], parent["id"]):
                master.request("DELETE", f"/api/keys/{k_id}")
            for h_id in (hook_canon["id"], hook_hmac["id"], hook_none["id"]):
                master.request("DELETE", f"/api/hooks/{h_id}")
            master.request("POST", "/api/system/purge-hooks", json_body={})

    @req("REQ-012", "REQ-013")
    def test_ssh_infrastructure_settings_and_audit_logs(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()

        daughter = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-ssh-reader"},
            expected_status=(200, 201),
        )
        d_client = CanonicalClient(
            master.base_url, daughter["plaintext_key"], daughter["signing_secret"]
        )

        # Settings & audit logs RBAC + non-secret metadata (REQ-013)
        self.assertEqual(d_client.request("GET", "/api/settings")[0], 403)
        self.assertEqual(d_client.request("GET", "/api/audit-logs")[0], 403)
        settings = master.json("GET", "/api/settings", expected_status=200)
        self.assertIn("allowed_script_roots", settings)
        self.assertNotIn("signing_secret", settings)
        self.assertNotIn("SIGNING_SECRET_KEY", json.dumps(settings))

        # SSH credentials, targets & permissions lifecycle without leaking secrets (REQ-012)
        self.assertEqual(d_client.request("GET", "/api/ssh-credentials")[0], 403)
        cred = master.json(
            "POST",
            "/api/ssh-credentials",
            {
                "name": "bb-ssh-cred",
                "auth_type": "PASSWORD",
                "password": "super-secret-password",
            },
            expected_status=(200, 201),
        )
        tgt = None
        try:
            cred_list = master.json("GET", "/api/ssh-credentials", expected_status=200)
            self.assertFalse(any("super-secret-password" in json.dumps(c) for c in cred_list))

            tgt = master.json(
                "POST",
                "/api/ssh-targets",
                {
                    "name": "bb-ssh-target",
                    "host": "192.0.2.50",
                    "port": 22,
                    "username": "ops",
                    "credential_id": cred["id"],
                },
                expected_status=(200, 201),
            )
            perm = master.json(
                "POST",
                f"/api/ssh-targets/{tgt['id']}/permissions",
                {"api_key_id": daughter["id"], "can_use_in_hook": True},
                expected_status=200,
            )
            self.assertEqual(perm["api_key_id"], daughter["id"])
            self.assertTrue(perm["can_use_in_hook"])
            master.json(
                "DELETE",
                f"/api/ssh-targets/{tgt['id']}/permissions/{daughter['id']}",
                expected_status=(200, 204),
            )

            logs = master.json("GET", "/api/audit-logs?limit=25", expected_status=200)
            self.assertTrue(len(logs) >= 1)
        finally:
            if tgt:
                master.request("DELETE", f"/api/ssh-targets/{tgt['id']}")
            master.request("DELETE", f"/api/ssh-credentials/{cred['id']}")
            master.request("DELETE", f"/api/keys/{daughter['id']}")
