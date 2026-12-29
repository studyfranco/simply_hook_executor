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


_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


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
        with _DIRECT_OPENER.open(req_obj, timeout=timeout) as resp:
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

        signed_hdrs = master.sign_headers("GET", "/api/auth/me", b"")
        s1, _, _ = master.request("GET", "/api/auth/me", signed=False, extra_headers=signed_hdrs)
        self.assertEqual(s1, 200)
        s2, _, _ = master.request("GET", "/api/auth/me", signed=False, extra_headers=signed_hdrs)
        self.assertEqual(s2, 401)

        # Separate CanonicalClient instances for the same key share ReplayGuard timestamp cursors
        master_peer = CTX["daemon"].client()
        self.assertEqual(master.request("GET", "/api/auth/me")[0], 200)
        self.assertEqual(master_peer.request("GET", "/api/auth/me")[0], 200)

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

    @req("REQ-009")
    def test_partial_ssh_hook_update_enforces_inherited_target_usage_and_guard_precedence(
        self,
    ) -> None:
        daemon = CTX["daemon"]
        master: CanonicalClient = daemon.client()

        cred = master.json(
            "POST",
            "/api/ssh-credentials",
            {
                "name": "bb-partial-ssh-cred",
                "auth_type": "PASSWORD",
                "password": "bb-partial-ssh-secret",
            },
            expected_status=(200, 201),
        )
        tgt = master.json(
            "POST",
            "/api/ssh-targets",
            {
                "name": "bb-partial-ssh-target",
                "host": "192.0.2.60",
                "port": 22,
                "username": "ops",
                "credential_id": cred["id"],
            },
            expected_status=(200, 201),
        )
        ssh_hook = master.json(
            "POST",
            "/api/hooks",
            {
                "name": "bb-partial-ssh-hook",
                "script_path": str(daemon.echo_script),
                "execution_type": "SSH",
                "ssh_target_id": tgt["id"],
            },
            expected_status=(200, 201),
        )
        mgr = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-partial-ssh-mgr", "can_manage_keys": True},
            expected_status=(200, 201),
        )
        no_r2 = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-partial-ssh-no-r2", "can_manage_keys": False},
            expected_status=(200, 201),
        )
        outsider = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-partial-ssh-outsider", "can_manage_keys": True},
            expected_status=(200, 201),
        )

        mgr_client = CanonicalClient(
            master.base_url, mgr["plaintext_key"], mgr["signing_secret"]
        )
        no_r2_client = CanonicalClient(
            master.base_url, no_r2["plaintext_key"], no_r2["signing_secret"]
        )
        outsider_client = CanonicalClient(
            master.base_url, outsider["plaintext_key"], outsider["signing_secret"]
        )

        try:
            # Grant R2 manage rights on hook to mgr and no_r2 (no_r2 lacks global can_manage_keys)
            for key_id in (mgr["id"], no_r2["id"]):
                master.json(
                    "POST",
                    f"/api/keys/{key_id}/permissions",
                    {
                        "hook_id": ssh_hook["id"],
                        "can_execute": False,
                        "can_manage": True,
                        "can_view_execution": True,
                    },
                    expected_status=200,
                )

            # Grant target usage to mgr and confirm partial PATCH succeeds initially
            master.json(
                "POST",
                f"/api/ssh-targets/{tgt['id']}/permissions",
                {"api_key_id": mgr["id"], "can_use_in_hook": True},
                expected_status=200,
            )
            ok_patch = mgr_client.json(
                "PATCH",
                f"/api/hooks/{ssh_hook['id']}",
                {"args_template": "--baseline"},
                expected_status=200,
            )
            self.assertEqual(ok_patch["args_template"], "--baseline")

            # Revoke mgr's can_use_in_hook on target T
            master.json(
                "DELETE",
                f"/api/ssh-targets/{tgt['id']}/permissions/{mgr['id']}",
                expected_status=(200, 204),
            )

            # Partial PUT and PATCH omitting execution_type and ssh_target_id MUST enforce inherited target usage -> 403
            st_put, _, _ = mgr_client.request(
                "PUT",
                f"/api/hooks/{ssh_hook['id']}",
                json_body={"args_template": "--forbid-put"},
            )
            self.assertEqual(
                st_put,
                403,
                f"expected 403 when PUT omits execution_type/ssh_target_id after target revoke, got {st_put}",
            )

            st_patch, _, _ = mgr_client.request(
                "PATCH",
                f"/api/hooks/{ssh_hook['id']}",
                json_body={
                    "script_path": str(daemon.echo_script),
                    "args_template": "--forbid-patch",
                },
            )
            self.assertEqual(
                st_patch,
                403,
                f"expected 403 when PATCH omits execution_type/ssh_target_id after target revoke, got {st_patch}",
            )

            # Verify hook remained untouched
            current = master.json("GET", f"/api/hooks/{ssh_hook['id']}", expected_status=200)
            self.assertEqual(current["args_template"], "--baseline")
            self.assertEqual(current["execution_type"], "SSH")
            self.assertEqual(current["ssh_target_id"], tgt["id"])

            # Guard precedence: missing R2 -> 403; invisible hook -> 404
            st_no_r2, _, _ = no_r2_client.request(
                "PATCH",
                f"/api/hooks/{ssh_hook['id']}",
                json_body={"args_template": "--no-r2"},
            )
            self.assertEqual(st_no_r2, 403)

            st_outsider, _, _ = outsider_client.request(
                "PATCH",
                f"/api/hooks/{ssh_hook['id']}",
                json_body={"args_template": "--invisible"},
            )
            self.assertEqual(st_outsider, 404)
        finally:
            master.request("DELETE", f"/api/hooks/{ssh_hook['id']}")
            master.request("POST", "/api/system/purge-hooks", json_body={})
            master.request("DELETE", f"/api/ssh-targets/{tgt['id']}")
            master.request("DELETE", f"/api/ssh-credentials/{cred['id']}")
            for k_id in (mgr["id"], no_r2["id"], outsider["id"]):
                master.request("DELETE", f"/api/keys/{k_id}")

    @req("REQ-002", "REQ-012")
    def test_ssh_target_test_connection_and_permissions_standing_auth_and_bound_ips(
        self,
    ) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        missing_target_id = "00000000-0000-4000-8000-000000000099"

        cred = master.json(
            "POST",
            "/api/ssh-credentials",
            {
                "name": "bb-ssh-standing-cred",
                "auth_type": "PASSWORD",
                "password": "bb-ssh-standing-secret",
            },
            expected_status=(200, 201),
        )
        tgt = master.json(
            "POST",
            "/api/ssh-targets",
            {
                "name": "bb-ssh-standing-target",
                "host": "192.0.2.70",
                "port": 22,
                "username": "ops",
                "credential_id": cred["id"],
            },
            expected_status=(200, 201),
        )

        daughter = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-ssh-standing-daughter"},
            expected_status=(200, 201),
        )
        former_owner = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-ssh-former-owner", "can_manage_ssh": True},
            expected_status=(200, 201),
        )
        other_ssh = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-ssh-other-mgr", "can_manage_ssh": True},
            expected_status=(200, 201),
        )
        ip_ssh = master.json(
            "POST",
            "/api/keys",
            {
                "name": "bb-ssh-bound-ip",
                "can_manage_ssh": True,
                "bound_ips": "127.0.0.1/32",
            },
            expected_status=(200, 201),
        )
        deleted_ssh = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-ssh-deleted", "can_manage_ssh": True},
            expected_status=(200, 201),
        )

        daughter_client = CanonicalClient(
            master.base_url, daughter["plaintext_key"], daughter["signing_secret"]
        )
        fo_client = CanonicalClient(
            master.base_url, former_owner["plaintext_key"], former_owner["signing_secret"]
        )
        other_client = CanonicalClient(
            master.base_url, other_ssh["plaintext_key"], other_ssh["signing_secret"]
        )
        ip_client = CanonicalClient(
            master.base_url, ip_ssh["plaintext_key"], ip_ssh["signing_secret"]
        )
        deleted_client = CanonicalClient(
            master.base_url, deleted_ssh["plaintext_key"], deleted_ssh["signing_secret"]
        )

        fo_cred = None
        fo_tgt = None
        try:
            # Create a target owned by former_owner while it still has can_manage_ssh, then revoke can_manage_ssh
            fo_cred = fo_client.json(
                "POST",
                "/api/ssh-credentials",
                {
                    "name": "bb-fo-cred",
                    "auth_type": "PASSWORD",
                    "password": "bb-fo-secret",
                },
                expected_status=(200, 201),
            )
            fo_tgt = fo_client.json(
                "POST",
                "/api/ssh-targets",
                {
                    "name": "bb-fo-target",
                    "host": "192.0.2.71",
                    "port": 22,
                    "username": "ops",
                    "credential_id": fo_cred["id"],
                },
                expected_status=(200, 201),
            )
            master.json(
                "PATCH",
                f"/api/keys/{former_owner['id']}",
                {"can_manage_ssh": False},
                expected_status=200,
            )

            # Delete deleted_ssh immediately so its key is inactive/nonexistent
            master.json(
                "DELETE", f"/api/keys/{deleted_ssh['id']}", expected_status=(200, 204)
            )

            def _routes_for(target_id: str) -> list[tuple[str, str, Any]]:
                return [
                    ("POST", f"/api/ssh-targets/{target_id}/test-connection", None),
                    ("GET", f"/api/ssh-targets/{target_id}/permissions", None),
                    (
                        "POST",
                        f"/api/ssh-targets/{target_id}/permissions",
                        {"api_key_id": daughter["id"], "can_use_in_hook": True},
                    ),
                    (
                        "DELETE",
                        f"/api/ssh-targets/{target_id}/permissions/{daughter['id']}",
                        None,
                    ),
                ]

            # 1. Pre-lookup standing (403) for Daughter and revoked former_owner on BOTH existing and nonexistent UUIDs
            for caller_name, client, existing_id in (
                ("daughter", daughter_client, tgt["id"]),
                ("former_owner", fo_client, fo_tgt["id"]),
            ):
                for target_id in (existing_id, missing_target_id):
                    for method, path, body in _routes_for(target_id):
                        st, _, raw = client.request(method, path, json_body=body)
                        self.assertEqual(
                            st,
                            403,
                            f"{caller_name} {method} {path} expected 403, got {st}: {raw.decode('utf-8', 'replace')}",
                        )

            # 2. Non-owner WITH can_manage_ssh on out-of-scope SSH entities (§4 oracle discipline):
            #    must return 404 with identical body to nonexistent UUID across all 8 mutating/admin SSH routes.
            def _all_ssh_admin_routes(
                cred_id: str, target_id: str
            ) -> list[tuple[str, str, Any]]:
                return [
                    ("PUT", f"/api/ssh-credentials/{cred_id}", {"name": "probe-cred"}),
                    ("DELETE", f"/api/ssh-credentials/{cred_id}", None),
                    ("PUT", f"/api/ssh-targets/{target_id}", {"name": "probe-tgt"}),
                    ("DELETE", f"/api/ssh-targets/{target_id}", None),
                    *_routes_for(target_id),
                ]

            for (method, ex_path, body), (_, ms_path, _) in zip(
                _all_ssh_admin_routes(cred["id"], tgt["id"]),
                _all_ssh_admin_routes(missing_target_id, missing_target_id),
                strict=True,
            ):
                st_ex, _, body_ex = other_client.request(method, ex_path, json_body=body)
                st_ms, _, body_ms = other_client.request(method, ms_path, json_body=body)
                self.assertEqual(
                    st_ex,
                    404,
                    f"other_ssh invisible {method} {ex_path} expected 404, got {st_ex}",
                )
                self.assertEqual(
                    st_ms,
                    404,
                    f"other_ssh missing {method} {ms_path} expected 404, got {st_ms}",
                )
                self.assertEqual(
                    body_ex,
                    body_ms,
                    f"other_ssh oracle leak on {method} {ex_path} vs {ms_path}: {body_ex!r} != {body_ms!r}",
                )

            # 3. Deleted key -> 401 across all 4 SSH routes
            for method, path, body in _routes_for(tgt["id"]):
                st, _, _ = deleted_client.request(method, path, json_body=body)
                self.assertEqual(st, 401, f"deleted_ssh {method} {path} got {st}")

            # 4. Wrong IP outside bound_ips behind TRUSTED_PROXIES -> 403 across all 4 SSH routes
            for method, path, body in _routes_for(tgt["id"]):
                st, _, _ = ip_client.request(
                    method,
                    path,
                    json_body=body,
                    extra_headers={"X-Forwarded-For": "198.51.100.10"},
                )
                self.assertEqual(st, 403, f"wrong-IP {method} {path} got {st}")

            # 5. Unknown JSON field rejected on POST /api/ssh-targets/{id}/permissions (REQ-002)
            st_unk, _, _ = master.request(
                "POST",
                f"/api/ssh-targets/{tgt['id']}/permissions",
                json_body={
                    "api_key_id": daughter["id"],
                    "can_use_in_hook": True,
                    "unexpected": 1,
                },
            )
            self.assertIn(st_unk, (400, 422))

            # 6. Unpinned test-connection fails closed without SSH session (200 with success=false)
            tc = master.json(
                "POST",
                f"/api/ssh-targets/{tgt['id']}/test-connection",
                expected_status=200,
            )
            self.assertFalse(tc["success"])

            # 7. Master grant, list, and idempotent revoke
            master.json(
                "POST",
                f"/api/ssh-targets/{tgt['id']}/permissions",
                {"api_key_id": daughter["id"], "can_use_in_hook": True},
                expected_status=200,
            )
            perms = master.json(
                "GET", f"/api/ssh-targets/{tgt['id']}/permissions", expected_status=200
            )
            self.assertTrue(any(p["api_key_id"] == daughter["id"] for p in perms))
            master.json(
                "DELETE",
                f"/api/ssh-targets/{tgt['id']}/permissions/{daughter['id']}",
                expected_status=204,
            )
            master.json(
                "DELETE",
                f"/api/ssh-targets/{tgt['id']}/permissions/{daughter['id']}",
                expected_status=204,
            )
        finally:
            if fo_tgt:
                master.request("DELETE", f"/api/ssh-targets/{fo_tgt['id']}")
            if fo_cred:
                master.request("DELETE", f"/api/ssh-credentials/{fo_cred['id']}")
            master.request("DELETE", f"/api/ssh-targets/{tgt['id']}")
            master.request("DELETE", f"/api/ssh-credentials/{cred['id']}")
            for k_id in (
                daughter["id"],
                former_owner["id"],
                other_ssh["id"],
                ip_ssh["id"],
                deleted_ssh["id"],
            ):
                master.request("DELETE", f"/api/keys/{k_id}")

    @req("REQ-009", "REQ-012")
    def test_hook_ssh_target_usage_precedence_and_permission_grant_oracles(self) -> None:
        daemon = CTX["daemon"]
        master: CanonicalClient = daemon.client()
        missing_target_id = "00000000-0000-4000-8000-000000000097"
        missing_key_id = "00000000-0000-4000-8000-000000000096"

        keys = master.json("GET", "/api/keys", expected_status=200)
        master_row = next(k for k in keys if k["is_master"])

        cred = master.json(
            "POST",
            "/api/ssh-credentials",
            {
                "name": "bb-oracle-cred",
                "auth_type": "PASSWORD",
                "password": "bb-oracle-secret",
            },
            expected_status=(200, 201),
        )
        tgt = master.json(
            "POST",
            "/api/ssh-targets",
            {
                "name": "bb-oracle-target",
                "host": "198.51.100.20",
                "port": 22,
                "username": "ops",
                "credential_id": cred["id"],
            },
            expected_status=(200, 201),
        )
        hook_mgr = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-oracle-hook-mgr", "can_manage_hooks": True, "can_manage_keys": True},
            expected_status=(200, 201),
        )
        ssh_owner = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-oracle-ssh-owner", "can_manage_ssh": True},
            expected_status=(200, 201),
        )
        cross_tenant = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-oracle-cross-tenant"},
            expected_status=(200, 201),
        )
        ssh_parent = master.json(
            "POST",
            "/api/keys",
            {
                "name": "bb-oracle-ssh-parent",
                "can_manage_keys": True,
                "can_manage_ssh": True,
            },
            expected_status=(200, 201),
        )

        hook_mgr_client = CanonicalClient(
            master.base_url, hook_mgr["plaintext_key"], hook_mgr["signing_secret"]
        )
        ssh_owner_client = CanonicalClient(
            master.base_url, ssh_owner["plaintext_key"], ssh_owner["signing_secret"]
        )
        ssh_parent_client = CanonicalClient(
            master.base_url, ssh_parent["plaintext_key"], ssh_parent["signing_secret"]
        )

        local_hook = None
        owner_cred = None
        owner_tgt = None
        sub_daughter = None
        p_cred = None
        p_tgt = None
        try:
            # 1. guard_ssh_target_usage MUST execute before DB existence 400 in POST /api/hooks and PATCH /api/hooks/{id}
            local_hook = hook_mgr_client.json(
                "POST",
                "/api/hooks",
                {"name": "bb-oracle-local-hook", "script_path": str(daemon.echo_script)},
                expected_status=(200, 201),
            )
            st_c_ex, _, b_c_ex = hook_mgr_client.request(
                "POST",
                "/api/hooks",
                json_body={
                    "name": "bb-oracle-ssh-create-ex",
                    "script_path": str(daemon.echo_script),
                    "execution_type": "SSH",
                    "ssh_target_id": tgt["id"],
                },
            )
            st_c_ms, _, b_c_ms = hook_mgr_client.request(
                "POST",
                "/api/hooks",
                json_body={
                    "name": "bb-oracle-ssh-create-ms",
                    "script_path": str(daemon.echo_script),
                    "execution_type": "SSH",
                    "ssh_target_id": missing_target_id,
                },
            )
            self.assertEqual(st_c_ex, 403)
            self.assertEqual(st_c_ms, 403)
            self.assertEqual(b_c_ex, b_c_ms)

            st_u_ex, _, b_u_ex = hook_mgr_client.request(
                "PATCH",
                f"/api/hooks/{local_hook['id']}",
                json_body={"execution_type": "SSH", "ssh_target_id": tgt["id"]},
            )
            st_u_ms, _, b_u_ms = hook_mgr_client.request(
                "PATCH",
                f"/api/hooks/{local_hook['id']}",
                json_body={"execution_type": "SSH", "ssh_target_id": missing_target_id},
            )
            self.assertEqual(st_u_ex, 403)
            self.assertEqual(st_u_ms, 403)
            self.assertEqual(b_u_ex, b_u_ms)

            # Master passes usage guard and hits DB existence validation (400)
            st_m_bad, _, _ = master.request(
                "POST",
                "/api/hooks",
                json_body={
                    "name": "bb-oracle-ssh-master-bad",
                    "script_path": str(daemon.echo_script),
                    "execution_type": "SSH",
                    "ssh_target_id": missing_target_id,
                },
            )
            self.assertEqual(st_m_bad, 400)

            # 2. Cross-tenant key enumeration oracle & Master rejection on POST /api/ssh-targets/{id}/permissions
            owner_cred = ssh_owner_client.json(
                "POST",
                "/api/ssh-credentials",
                {
                    "name": "bb-oracle-owner-cred",
                    "auth_type": "PASSWORD",
                    "password": "bb-owner-secret",
                },
                expected_status=(200, 201),
            )
            owner_tgt = ssh_owner_client.json(
                "POST",
                "/api/ssh-targets",
                {
                    "name": "bb-oracle-owner-tgt",
                    "host": "198.51.100.21",
                    "port": 22,
                    "username": "ops",
                    "credential_id": owner_cred["id"],
                },
                expected_status=(200, 201),
            )

            st_cross, _, b_cross = ssh_owner_client.request(
                "POST",
                f"/api/ssh-targets/{owner_tgt['id']}/permissions",
                json_body={"api_key_id": cross_tenant["id"], "can_use_in_hook": False},
            )
            st_miss, _, b_miss = ssh_owner_client.request(
                "POST",
                f"/api/ssh-targets/{owner_tgt['id']}/permissions",
                json_body={"api_key_id": missing_key_id, "can_use_in_hook": False},
            )
            self.assertIn(st_cross, (400, 404))
            self.assertEqual((st_cross, b_cross), (st_miss, b_miss))

            st_m_probe, _, b_m_probe = ssh_owner_client.request(
                "POST",
                f"/api/ssh-targets/{owner_tgt['id']}/permissions",
                json_body={"api_key_id": master_row["id"], "can_use_in_hook": True},
            )
            self.assertEqual((st_m_probe, b_m_probe), (st_miss, b_miss))
            self.assertEqual(
                ssh_owner_client.json(
                    "GET", f"/api/ssh-targets/{owner_tgt['id']}/permissions", expected_status=200
                ),
                [],
            )

            # Master attempting to grant M:N permission to Master key itself -> 400
            st_m_grant, _, _ = master.request(
                "POST",
                f"/api/ssh-targets/{tgt['id']}/permissions",
                json_body={"api_key_id": master_row["id"], "can_use_in_hook": True},
            )
            self.assertEqual(st_m_grant, 400)

            # Positive grant to visible daughter key inside ssh_parent's subtree succeeds
            sub_daughter = ssh_parent_client.json(
                "POST",
                "/api/keys",
                {"name": "bb-oracle-sub-daughter"},
                expected_status=(200, 201),
            )
            p_cred = ssh_parent_client.json(
                "POST",
                "/api/ssh-credentials",
                {
                    "name": "bb-oracle-p-cred",
                    "auth_type": "PASSWORD",
                    "password": "bb-p-secret",
                },
                expected_status=(200, 201),
            )
            p_tgt = ssh_parent_client.json(
                "POST",
                "/api/ssh-targets",
                {
                    "name": "bb-oracle-p-tgt",
                    "host": "198.51.100.22",
                    "port": 22,
                    "username": "ops",
                    "credential_id": p_cred["id"],
                },
                expected_status=(200, 201),
            )
            perm_ok = ssh_parent_client.json(
                "POST",
                f"/api/ssh-targets/{p_tgt['id']}/permissions",
                {"api_key_id": sub_daughter["id"], "can_use_in_hook": True},
                expected_status=200,
            )
            self.assertEqual(perm_ok["api_key_id"], sub_daughter["id"])
            self.assertTrue(perm_ok["can_use_in_hook"])
        finally:
            if local_hook:
                master.request("DELETE", f"/api/hooks/{local_hook['id']}")
                master.request("POST", "/api/system/purge-hooks", json_body={})
            if p_tgt:
                master.request("DELETE", f"/api/ssh-targets/{p_tgt['id']}")
            if p_cred:
                master.request("DELETE", f"/api/ssh-credentials/{p_cred['id']}")
            if owner_tgt:
                master.request("DELETE", f"/api/ssh-targets/{owner_tgt['id']}")
            if owner_cred:
                master.request("DELETE", f"/api/ssh-credentials/{owner_cred['id']}")
            master.request("DELETE", f"/api/ssh-targets/{tgt['id']}")
            master.request("DELETE", f"/api/ssh-credentials/{cred['id']}")
            for k_id in (
                sub_daughter["id"] if sub_daughter else None,
                ssh_parent["id"],
                cross_tenant["id"],
                ssh_owner["id"],
                hook_mgr["id"],
            ):
                if k_id:
                    master.request("DELETE", f"/api/keys/{k_id}")

    @req("REQ-004", "REQ-012")
    def test_ssh_ownership_reassignment_and_key_deletion_inventory_cascade(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()

        ssh_a = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-inv-ssh-a", "can_manage_ssh": True},
            expected_status=(200, 201),
        )
        ssh_b = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-inv-ssh-b", "can_manage_ssh": True},
            expected_status=(200, 201),
        )
        ssh_parent = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-inv-ssh-parent", "can_manage_keys": True, "can_manage_ssh": True},
            expected_status=(200, 201),
        )
        ssh_a_client = CanonicalClient(
            master.base_url, ssh_a["plaintext_key"], ssh_a["signing_secret"]
        )
        ssh_b_client = CanonicalClient(
            master.base_url, ssh_b["plaintext_key"], ssh_b["signing_secret"]
        )
        ssh_parent_client = CanonicalClient(
            master.base_url, ssh_parent["plaintext_key"], ssh_parent["signing_secret"]
        )

        ssh_sub = None
        cred_a = None
        tgt_a = None
        cred_sub = None
        tgt_sub = None
        try:
            # Build a 2-level subtree where daughter also holds can_manage_ssh via Master PATCH
            ssh_sub = ssh_parent_client.json(
                "POST",
                "/api/keys",
                {"name": "bb-inv-ssh-sub"},
                expected_status=(200, 201),
            )
            master.json(
                "PATCH",
                f"/api/keys/{ssh_sub['id']}",
                {"can_manage_ssh": True},
                expected_status=200,
            )
            ssh_sub_client = CanonicalClient(
                master.base_url, ssh_sub["plaintext_key"], ssh_sub["signing_secret"]
            )

            cred_a = ssh_a_client.json(
                "POST",
                "/api/ssh-credentials",
                {
                    "name": "bb-inv-cred-a",
                    "auth_type": "PASSWORD",
                    "password": "bb-inv-secret-a",
                },
                expected_status=(200, 201),
            )
            tgt_a = ssh_a_client.json(
                "POST",
                "/api/ssh-targets",
                {
                    "name": "bb-inv-tgt-a",
                    "host": "203.0.113.10",
                    "port": 22,
                    "username": "ops",
                    "credential_id": cred_a["id"],
                },
                expected_status=(200, 201),
            )

            cred_sub = ssh_sub_client.json(
                "POST",
                "/api/ssh-credentials",
                {
                    "name": "bb-inv-cred-sub",
                    "auth_type": "PASSWORD",
                    "password": "bb-inv-secret-sub",
                },
                expected_status=(200, 201),
            )
            tgt_sub = ssh_sub_client.json(
                "POST",
                "/api/ssh-targets",
                {
                    "name": "bb-inv-tgt-sub",
                    "host": "203.0.113.11",
                    "port": 22,
                    "username": "ops",
                    "credential_id": cred_sub["id"],
                },
                expected_status=(200, 201),
            )

            # §3: Only Master may reassign owner_key_id on SSH credentials and targets
            self.assertEqual(
                ssh_a_client.request(
                    "PUT",
                    f"/api/ssh-credentials/{cred_a['id']}",
                    json_body={"owner_key_id": ssh_b["id"]},
                )[0],
                403,
            )
            self.assertEqual(
                ssh_a_client.request(
                    "PUT",
                    f"/api/ssh-targets/{tgt_a['id']}",
                    json_body={"owner_key_id": ssh_b["id"]},
                )[0],
                403,
            )

            reassigned_cred = master.json(
                "PUT",
                f"/api/ssh-credentials/{cred_a['id']}",
                {"owner_key_id": ssh_b["id"]},
                expected_status=200,
            )
            self.assertEqual(reassigned_cred["owner_key_id"], ssh_b["id"])
            reassigned_tgt = master.json(
                "PUT",
                f"/api/ssh-targets/{tgt_a['id']}",
                {"owner_key_id": ssh_b["id"]},
                expected_status=200,
            )
            self.assertEqual(reassigned_tgt["owner_key_id"], ssh_b["id"])

            self.assertEqual(
                ssh_a_client.request("GET", f"/api/ssh-credentials/{cred_a['id']}")[0], 404
            )
            self.assertEqual(
                ssh_a_client.request("GET", f"/api/ssh-targets/{tgt_a['id']}")[0], 404
            )
            self.assertTrue(
                ssh_b_client.json(
                    "GET", f"/api/ssh-targets/{tgt_a['id']}", expected_status=200
                )["is_owner"]
            )

            # §6: Pre-flight inventory on DELETE /api/keys/{ssh_b} returns 409 with ssh_credential + ssh_target
            st_409, _, b_409 = master.request("DELETE", f"/api/keys/{ssh_b['id']}")
            self.assertEqual(st_409, 409)
            inv_map = {item["id"]: item for item in json.loads(b_409.decode("utf-8"))["inventory"]}
            self.assertEqual(inv_map[cred_a["id"]]["type"], "ssh_credential")
            self.assertEqual(inv_map[cred_a["id"]]["name"], cred_a["name"])
            self.assertEqual(inv_map[cred_a["id"]]["current_owner"], ssh_b["id"])
            self.assertEqual(inv_map[tgt_a["id"]]["type"], "ssh_target")
            self.assertEqual(inv_map[tgt_a["id"]]["name"], tgt_a["name"])
            self.assertEqual(inv_map[tgt_a["id"]]["current_owner"], ssh_b["id"])

            # Partial resolution map must be refused
            st_partial, _, _ = master.request(
                "DELETE",
                f"/api/keys/{ssh_b['id']}",
                json_body={"resolutions": {tgt_a["id"]: {"action": "delete"}}},
            )
            self.assertIn(st_partial, (400, 409))
            self.assertEqual(ssh_b_client.request("GET", "/api/auth/me")[0], 200)

            # Deleting credential while retained target references it must fail transactionally (no partial mutations)
            st_dangling, _, _ = master.request(
                "DELETE",
                f"/api/keys/{ssh_b['id']}",
                json_body={
                    "resolutions": {
                        cred_a["id"]: {"action": "delete"},
                        tgt_a["id"]: {"action": "reassign", "to": ssh_a["id"]},
                    }
                },
            )
            self.assertIn(st_dangling, (400, 409))
            self.assertEqual(ssh_b_client.request("GET", "/api/auth/me")[0], 200)
            self.assertEqual(
                master.json("GET", f"/api/ssh-targets/{tgt_a['id']}", expected_status=200)[
                    "owner_key_id"
                ],
                ssh_b["id"],
            )

            # Reassigning both entities transfers ownership atomically and deletes ssh_b
            master.json(
                "DELETE",
                f"/api/keys/{ssh_b['id']}",
                {
                    "resolutions": {
                        cred_a["id"]: {"action": "reassign", "to": ssh_a["id"]},
                        tgt_a["id"]: {"action": "reassign", "to": ssh_a["id"]},
                    }
                },
                expected_status=(200, 204),
            )
            self.assertEqual(ssh_b_client.request("GET", "/api/auth/me")[0], 401)
            self.assertTrue(
                ssh_a_client.json(
                    "GET", f"/api/ssh-credentials/{cred_a['id']}", expected_status=200
                )["is_owner"]
            )
            self.assertTrue(
                ssh_a_client.json(
                    "GET", f"/api/ssh-targets/{tgt_a['id']}", expected_status=200
                )["is_owner"]
            )

            # Recursive subtree deletion inventory on parent key collects daughter's SSH assets
            st_sub_409, _, b_sub_409 = master.request(
                "DELETE", f"/api/keys/{ssh_parent['id']}"
            )
            self.assertEqual(st_sub_409, 409)
            sub_payload = json.loads(b_sub_409.decode("utf-8"))
            subtree_ids = {k["id"] for k in sub_payload["subtree"]}
            self.assertTrue({ssh_parent["id"], ssh_sub["id"]}.issubset(subtree_ids))
            sub_inv = {item["id"]: item for item in sub_payload["inventory"]}
            self.assertEqual(sub_inv[cred_sub["id"]]["type"], "ssh_credential")
            self.assertEqual(sub_inv[cred_sub["id"]]["current_owner"], ssh_sub["id"])
            self.assertEqual(sub_inv[tgt_sub["id"]]["type"], "ssh_target")
            self.assertEqual(sub_inv[tgt_sub["id"]]["current_owner"], ssh_sub["id"])

            # Reassigning into the doomed subtree must be refused with 400
            st_doomed, _, _ = master.request(
                "DELETE",
                f"/api/keys/{ssh_parent['id']}",
                json_body={
                    "resolutions": {
                        cred_sub["id"]: {"action": "reassign", "to": ssh_sub["id"]},
                        tgt_sub["id"]: {"action": "reassign", "to": ssh_sub["id"]},
                    }
                },
            )
            self.assertEqual(st_doomed, 400)

            # Deleting cred_sub + tgt_sub together removes target before credential and deletes subtree
            master.json(
                "DELETE",
                f"/api/keys/{ssh_parent['id']}",
                {
                    "resolutions": {
                        cred_sub["id"]: {"action": "delete"},
                        tgt_sub["id"]: {"action": "delete"},
                    }
                },
                expected_status=(200, 204),
            )
            cred_sub = None
            tgt_sub = None
            self.assertEqual(ssh_parent_client.request("GET", "/api/auth/me")[0], 401)
            self.assertEqual(ssh_sub_client.request("GET", "/api/auth/me")[0], 401)

            # Finally delete ssh_a via explicit delete resolution of cred_a + tgt_a
            master.json(
                "DELETE",
                f"/api/keys/{ssh_a['id']}",
                {
                    "resolutions": {
                        cred_a["id"]: {"action": "delete"},
                        tgt_a["id"]: {"action": "delete"},
                    }
                },
                expected_status=(200, 204),
            )
            self.assertEqual(
                master.request("GET", f"/api/ssh-targets/{tgt_a['id']}")[0], 404
            )
            self.assertEqual(
                master.request("GET", f"/api/ssh-credentials/{cred_a['id']}")[0], 404
            )
            cred_a = None
            tgt_a = None
        finally:
            if tgt_a:
                master.request("DELETE", f"/api/ssh-targets/{tgt_a['id']}")
            if cred_a:
                master.request("DELETE", f"/api/ssh-credentials/{cred_a['id']}")
            if tgt_sub:
                master.request("DELETE", f"/api/ssh-targets/{tgt_sub['id']}")
            if cred_sub:
                master.request("DELETE", f"/api/ssh-credentials/{cred_sub['id']}")
            for k_id in (
                ssh_sub["id"] if ssh_sub else None,
                ssh_parent["id"],
                ssh_b["id"],
                ssh_a["id"],
            ):
                if k_id:
                    master.request("DELETE", f"/api/keys/{k_id}")

    @req("REQ-016")
    def test_req016_hook_stdout_log_mode_policy(self) -> None:
        """REQ-016: Hook-level stdout_log_mode redacts/disables history without caller override."""
        daemon = CTX["daemon"]
        master: CanonicalClient = daemon.client()
        secret_token = "BLACKBOX_SECRET_STDOUT_42a1"
        script_file = daemon.allowed_dir / "req016_stdout_secret.sh"
        script_file.write_text(
            f"#!/bin/sh\nprintf '%s' '{secret_token}'\n",
            encoding="utf-8",
        )
        os.chmod(script_file, 0o755)
        script_path = str(script_file)
        nonce = str(time.time_ns())
        created_ids: list[str] = []
        try:
            # Default is full
            full_hook = master.json(
                "POST",
                "/api/hooks",
                {"name": f"req016_full_{nonce}", "script_path": script_path},
                expected_status=(200, 201),
            )
            created_ids.append(full_hook["id"])
            self.assertEqual(full_hook.get("stdout_log_mode"), "full")

            # Redacted: caller receives stdout, history stores [REDACTED]
            redacted_hook = master.json(
                "POST",
                "/api/hooks",
                {
                    "name": f"req016_redacted_{nonce}",
                    "script_path": script_path,
                    "stdout_log_mode": "redacted",
                },
                expected_status=(200, 201),
            )
            created_ids.append(redacted_hook["id"])
            self.assertEqual(redacted_hook.get("stdout_log_mode"), "redacted")

            exec_redacted = master.json(
                "POST",
                f"/api/hooks/{redacted_hook['id']}/execute",
                {},
                expected_status=200,
            )
            self.assertEqual(exec_redacted.get("stdout"), secret_token)
            stored_redacted = master.json(
                "GET",
                f"/api/executions/{exec_redacted['id']}",
                expected_status=200,
            )
            self.assertEqual(stored_redacted.get("stdout"), "[REDACTED]")
            self.assertNotIn(secret_token, stored_redacted.get("stdout", ""))

            # Caller override attempt is rejected
            override_status, _, _ = master.request(
                "POST",
                f"/api/hooks/{redacted_hook['id']}/execute",
                json_body={"parameters": {"stdout_log_mode": "full"}},
            )
            self.assertEqual(override_status, 400)

            # Disabled: caller and history both get empty stdout
            disabled_hook = master.json(
                "POST",
                "/api/hooks",
                {
                    "name": f"req016_disabled_{nonce}",
                    "script_path": script_path,
                    "stdout_log_mode": "disabled",
                },
                expected_status=(200, 201),
            )
            created_ids.append(disabled_hook["id"])
            exec_disabled = master.json(
                "POST",
                f"/api/hooks/{disabled_hook['id']}/execute",
                {},
                expected_status=200,
            )
            self.assertEqual(exec_disabled.get("stdout"), "")
            stored_disabled = master.json(
                "GET",
                f"/api/executions/{exec_disabled['id']}",
                expected_status=200,
            )
            self.assertEqual(stored_disabled.get("stdout"), "")
        finally:
            for hid in created_ids:
                master.request("DELETE", f"/api/hooks/{hid}")
            if script_file.exists():
                script_file.unlink()

