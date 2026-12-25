"""Strictly black-box browser UI acceptance tests using headless Chromium CDP."""

from __future__ import annotations

import json
import time
import unittest

from cdp_helper import HeadlessChromium
from run_blackbox import CTX, CanonicalClient, req


_LAST_BROWSER_SEC: dict[str, int] = {}


def _await_browser_second(api_key: str) -> None:
    """Ensure consecutive browser sessions for the same key never share a Unix second."""
    prev = _LAST_BROWSER_SEC.get(api_key)
    if prev is not None:
        while int(time.time()) <= prev:
            time.sleep(0.05)
    _LAST_BROWSER_SEC[api_key] = int(time.time())


def _mark_browser_second(api_key: str) -> None:
    _LAST_BROWSER_SEC[api_key] = int(time.time())


class UiBlackboxTests(unittest.TestCase):
    """Black-box acceptance tests for REQ-014 and REQ-015."""

    @req("REQ-014")
    def test_webui_login_subpath_role_tabs_and_identity_pill(self) -> None:
        daemon = CTX["daemon"]
        master: CanonicalClient = daemon.client()
        daughter = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-ui-daughter"},
            expected_status=(200, 201),
        )
        try:
            with HeadlessChromium() as page:
                page.set_viewport(1440, 900)
                page.goto(daemon.base_url + "/")

                page.evaluate(
                    """(() => {
                        document.getElementById('login-key').value = '   ';
                        document.getElementById('login-signing-secret').value = '   ';
                        document.getElementById('login-form').requestSubmit();
                    })()"""
                )
                page.wait_for("!document.getElementById('login-error').classList.contains('hidden')")

                page.evaluate(
                    """(() => {
                        document.getElementById('login-key').value = 'bad';
                        document.getElementById('login-signing-secret').value = 'bad';
                        document.getElementById('login-form').requestSubmit();
                    })()"""
                )
                page.wait_for("!!document.querySelector('#toast-container .toast.toast-error')")
                page.console_errors.clear()

                page.evaluate(
                    f"""(() => {{
                        document.getElementById('login-key').value = {json.dumps(daughter['plaintext_key'])};
                        document.getElementById('login-signing-secret').value = {json.dumps(daughter['signing_secret'])};
                        document.getElementById('login-api-base').value = '/api';
                        document.getElementById('login-form').requestSubmit();
                    }})()"""
                )
                page.wait_for(
                    "!document.getElementById('dashboard-container').classList.contains('hidden')"
                )

                state = page.evaluate(
                    """(() => {
                        const badge = document.getElementById('current-key-tier');
                        const sshBtn = document.getElementById('ssh-tab-btn');
                        const settingsBtn = document.getElementById('settings-tab-btn');
                        const auditBtn = document.getElementById('audit-tab-btn');
                        const dot = badge ? badge.querySelector('.identity-pill-dot') : null;
                        const nameEl = badge ? badge.querySelector('.identity-pill-name') : null;
                        return {
                            hasPill: !!badge && badge.classList.contains('identity-pill'),
                            hasDaughterClass: !!badge && badge.classList.contains('identity-pill-daughter'),
                            hasDot: !!dot,
                            pillName: nameEl ? nameEl.textContent : '',
                            pillText: badge ? badge.textContent : '',
                            sshDisplay: sshBtn ? getComputedStyle(sshBtn).display : '',
                            settingsDisplay: settingsBtn ? getComputedStyle(settingsBtn).display : '',
                            auditDisplay: auditBtn ? getComputedStyle(auditBtn).display : '',
                        };
                    })()"""
                )
                self.assertTrue(state["hasPill"], state)
                self.assertTrue(state["hasDaughterClass"], state)
                self.assertTrue(state["hasDot"], state)
                self.assertIn("bb-ui-daughter", state["pillName"])
                self.assertIn("DAUGHTER", state["pillText"])
                self.assertEqual(state["sshDisplay"], "none")
                self.assertEqual(state["settingsDisplay"], "none")
                self.assertEqual(state["auditDisplay"], "none")
                self.assertEqual(page.page_errors, [])
                unexpected_console = [e for e in page.console_errors if "401" not in e]
                self.assertEqual(unexpected_console, [])
        finally:
            master.json("DELETE", f"/api/keys/{daughter['id']}", expected_status=(200, 204))

    @req("REQ-015")
    def test_webui_breeze_surfaces_fadein_and_responsive_viewports(self) -> None:
        daemon = CTX["daemon"]
        with HeadlessChromium() as page:
            page.set_viewport(1440, 900)
            page.goto(daemon.base_url + "/")

            css_check = page.evaluate(
                """(() => {
                    const card = document.querySelector('.login-card');
                    const cardStyle = card ? getComputedStyle(card) : null;
                    let fadeHasTransform = false;
                    for (const sheet of document.styleSheets) {
                        for (const rule of sheet.cssRules || []) {
                            if (rule.type === CSSRule.KEYFRAMES_RULE && rule.name === 'fadeIn') {
                                for (const kf of rule.cssRules) {
                                    if (kf.style.transform && kf.style.transform !== 'none') {
                                        fadeHasTransform = true;
                                    }
                                }
                            }
                        }
                    }
                    return {
                        loginBg: cardStyle ? cardStyle.backgroundColor : '',
                        loginBorder: cardStyle ? cardStyle.borderTopColor : '',
                        fadeHasTransform,
                    };
                })()"""
            )
            self.assertEqual(css_check["loginBg"], "rgb(56, 62, 69)")
            self.assertEqual(css_check["loginBorder"], "rgb(86, 91, 99)")
            self.assertFalse(css_check["fadeHasTransform"])

            _await_browser_second(daemon.master_key)
            page.evaluate(
                f"""(() => {{
                    document.getElementById('login-key').value = {json.dumps(daemon.master_key)};
                    document.getElementById('login-signing-secret').value = {json.dumps(daemon.master_signing_secret)};
                    document.getElementById('login-form').requestSubmit();
                }})()"""
            )
            page.wait_for(
                "!document.getElementById('dashboard-container').classList.contains('hidden')"
            )
            _mark_browser_second(daemon.master_key)

            desktop = page.evaluate(
                """(() => {
                    const badge = document.getElementById('current-key-tier');
                    const modal = document.querySelector('#create-key-modal .modal-card');
                    const container = document.getElementById('dashboard-container');
                    const hookMeta = document.querySelector('.hook-meta');
                    const hookMetaStyle = hookMeta ? getComputedStyle(hookMeta) : null;
                    return {
                        masterPill: !!badge && badge.classList.contains('identity-pill-master'),
                        modalBg: modal ? getComputedStyle(modal).backgroundColor : '',
                        modalBorder: modal ? getComputedStyle(modal).borderTopColor : '',
                        hookMetaOverflowWrap: hookMetaStyle ? hookMetaStyle.overflowWrap : '',
                        hookMetaWordBreak: hookMetaStyle ? hookMetaStyle.wordBreak : '',
                        containerWidth: container ? container.getBoundingClientRect().width : 0,
                        scrollW: document.documentElement.scrollWidth,
                        innerW: window.innerWidth,
                    };
                })()"""
            )
            self.assertTrue(desktop["masterPill"], desktop)
            self.assertEqual(desktop["modalBg"], "rgb(56, 62, 69)")
            self.assertEqual(desktop["modalBorder"], "rgb(86, 91, 99)")
            self.assertEqual(desktop["hookMetaOverflowWrap"], "anywhere")
            self.assertNotEqual(desktop["hookMetaWordBreak"], "break-all")
            self.assertGreater(desktop["containerWidth"], 1200)
            self.assertLessEqual(desktop["scrollW"], desktop["innerW"])

            page.set_viewport(390, 844)
            mobile = page.evaluate(
                """(() => ({
                    scrollW: document.documentElement.scrollWidth,
                    innerW: window.innerWidth,
                }))()"""
            )
            self.assertLessEqual(mobile["scrollW"], mobile["innerW"])
            self.assertEqual(page.page_errors, [])
            unexpected_console = [e for e in page.console_errors if "401" not in e]
            self.assertEqual(unexpected_console, [])

    @req("REQ-015")
    def test_webui_container_no_transform_modal_not_trapped_and_filter_aria_labels(
        self,
    ) -> None:
        daemon = CTX["daemon"]
        with HeadlessChromium() as page:
            page.set_viewport(1440, 900)
            page.goto(daemon.base_url + "/")

            hidden_check = page.evaluate(
                """(() => {
                    const container = document.getElementById('dashboard-container');
                    const cs = container ? getComputedStyle(container) : null;
                    const badRules = [];
                    for (const sheet of document.styleSheets) {
                        for (const rule of sheet.cssRules || []) {
                            if (rule.type === CSSRule.STYLE_RULE) {
                                const sel = rule.selectorText || '';
                                if (/(^|[\\s,])\\.container(\\.hidden)?([\\s,]|$)/.test(sel)) {
                                    const tf = rule.style.transform;
                                    const tr = rule.style.transition || rule.style.transitionProperty || '';
                                    if (tf && tf !== 'none') {
                                        badRules.push({ sel, prop: 'transform', val: tf });
                                    }
                                    if (tr && tr.includes('transform')) {
                                        badRules.push({ sel, prop: 'transition', val: tr });
                                    }
                                }
                            }
                        }
                    }
                    return {
                        exists: !!container,
                        isHidden: !!container && container.classList.contains('hidden'),
                        computedTransform: cs ? cs.transform : '',
                        transitionProperty: cs ? cs.transitionProperty : '',
                        badRules,
                    };
                })()"""
            )
            self.assertTrue(hidden_check["exists"])
            self.assertTrue(hidden_check["isHidden"])
            self.assertEqual(hidden_check["badRules"], [], hidden_check)
            self.assertEqual(
                hidden_check["computedTransform"],
                "none",
                f".container.hidden must have zero transform, got {hidden_check['computedTransform']}",
            )
            self.assertNotIn(
                "transform",
                hidden_check["transitionProperty"],
                f".container transition must be opacity-only, got {hidden_check['transitionProperty']}",
            )

            # Log in as Master
            _await_browser_second(daemon.master_key)
            page.evaluate(
                f"""(() => {{
                    document.getElementById('login-key').value = {json.dumps(daemon.master_key)};
                    document.getElementById('login-signing-secret').value = {json.dumps(daemon.master_signing_secret)};
                    document.getElementById('login-form').requestSubmit();
                }})()"""
            )
            page.wait_for(
                "!document.getElementById('dashboard-container').classList.contains('hidden')"
            )
            _mark_browser_second(daemon.master_key)

            # Verify visible container has no transform and modal overlay fills viewport cleanly
            modal_check = page.evaluate(
                """(() => {
                    const container = document.getElementById('dashboard-container');
                    const cs = getComputedStyle(container);
                    document.getElementById('keys-tab-btn').click();
                    document.getElementById('btn-open-create-key').click();
                    const modal = document.getElementById('create-key-modal');
                    const mcs = getComputedStyle(modal);
                    const rect = modal.getBoundingClientRect();
                    const result = {
                        containerTransform: cs.transform,
                        modalHidden: modal.classList.contains('hidden'),
                        modalPosition: mcs.position,
                        top: rect.top,
                        left: rect.left,
                        width: rect.width,
                        height: rect.height,
                        innerW: window.innerWidth,
                        innerH: window.innerHeight,
                    };
                    modal.classList.add('hidden');
                    return result;
                })()"""
            )
            self.assertEqual(modal_check["containerTransform"], "none")
            self.assertFalse(modal_check["modalHidden"])
            self.assertEqual(modal_check["modalPosition"], "fixed")
            self.assertLessEqual(abs(modal_check["top"]), 1)
            self.assertLessEqual(abs(modal_check["left"]), 1)
            self.assertGreaterEqual(modal_check["width"], modal_check["innerW"] - 2)
            self.assertGreaterEqual(modal_check["height"], modal_check["innerH"] - 2)

            # Verify all 7 dashboard filter controls exist and carry meaningful distinct aria-labels
            filter_selectors = [
                "#hooks-name-filter",
                "#exec-hook-filter",
                "#exec-key-filter",
                "#exec-status-filter",
                "#audit-action-filter",
                "#audit-ip-filter",
                "#audit-key-filter",
            ]
            filters_check = page.evaluate(
                f"""(() => {{
                    const sels = {json.dumps(filter_selectors)};
                    return sels.map((sel) => {{
                        const el = document.querySelector(sel);
                        return {{
                            sel,
                            exists: !!el,
                            tag: el ? el.tagName : null,
                            ariaLabel: el ? (el.getAttribute('aria-label') || '').trim() : '',
                        }};
                    }});
                }})()"""
            )
            seen_labels: set[str] = set()
            for item in filters_check:
                self.assertTrue(item["exists"], f"Missing filter control {item['sel']}")
                label = item["ariaLabel"]
                self.assertGreaterEqual(
                    len(label),
                    3,
                    f"Filter control {item['sel']} missing meaningful aria-label (got {label!r})",
                )
                seen_labels.add(label.lower())
            self.assertEqual(
                len(seen_labels),
                len(filter_selectors),
                f"Filter controls must have distinct aria-labels: {filters_check}",
            )

            # Interactive tab traversal across desktop (1440x900), laptop (1280x720), and mobile (390x844)
            tab_selectors = [
                ("#hooks-tab-btn", "#tab-hooks"),
                ('button[data-tab="executions"]', "#tab-executions"),
                ("#keys-tab-btn", "#tab-keys"),
                ("#ssh-tab-btn", "#tab-ssh"),
                ("#settings-tab-btn", "#tab-settings"),
                ("#audit-tab-btn", "#tab-audit"),
            ]
            for btn_sel, panel_sel in tab_selectors:
                tab_state = page.evaluate(
                    f"""(() => {{
                        const btn = document.querySelector({json.dumps(btn_sel)});
                        const panel = document.querySelector({json.dumps(panel_sel)});
                        if (!btn || !panel) return {{ ok: false }};
                        btn.click();
                        return {{
                            ok: !panel.classList.contains('hidden'),
                            active: btn.classList.contains('active'),
                        }};
                    }})()"""
                )
                self.assertTrue(tab_state.get("ok"), f"Tab failed for {btn_sel} -> {panel_sel}")

            for vw, vh in ((1440, 900), (1280, 720), (390, 844)):
                page.set_viewport(vw, vh)
                vp = page.evaluate(
                    "({ scrollW: document.documentElement.scrollWidth, innerW: window.innerWidth })"
                )
                self.assertLessEqual(
                    vp["scrollW"], vp["innerW"], f"Horizontal overflow at {vw}x{vh}: {vp}"
                )

            self.assertEqual(page.page_errors, [])
            unexpected_console = [e for e in page.console_errors if "401" not in e]
            self.assertEqual(unexpected_console, [])
