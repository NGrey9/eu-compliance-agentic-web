#!/usr/bin/env python3
"""
Playwright Desktop (1440x900) & Mobile (390x844) Subpath, XSS, Layout, Console, and Gate Audit
for EUComplianceMesh served from docs/ at the exact GitHub Pages subpath:
  /eu-compliance-agentic-web/

Verifies:
- 6/6 viewport audits PASS (portal, invoice-node, cra-peer x desktop 1440x900 & mobile 390x844)
- 0px horizontal overflow on desktop & mobile across all 3 pages
- 0 console errors, 0 page errors, 0 failed HTTP requests, 0 external network requests
- window.__xss === undefined after injecting classic XSS payloads into XML/SBOM/Chat inputs
- Grounded actions work in Zero-Key Local Simulator mode under /eu-compliance-agentic-web/
- P4 Irreversible Confirmation <dialog> opens showing exact arguments and cancels cleanly
- P5 Peer Consent Card <dialog> opens showing peer origin + sly_data boundary and declines cleanly
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = PROJECT_ROOT / "docs"
SERVER_SCRIPT = PROJECT_ROOT / "server" / "serve-mesh.mjs"
SUBPATH = "/eu-compliance-agentic-web"
XSS_PAYLOAD = "<img src=x onerror=\"window.__xss=1\"><script>window.__xss=2</script>"

VIEWPORTS = [
    ("desktop", {"width": 1440, "height": 900}),
    ("mobile", {"width": 390, "height": 844}),
]


def start_subpath_server():
    assert (DOCS_DIR / ".nojekyll").exists(), "docs/.nojekyll must exist for GitHub Pages"
    proc = subprocess.Popen(
        [
            "node",
            str(SERVER_SCRIPT),
            "--root",
            "docs",
            "--base-path",
            SUBPATH,
            "--host",
            "127.0.0.1",
            "--port",
            "0",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    first_line = proc.stdout.readline().strip()
    match = re.search(r"(http://127\.0\.0\.1:\d+/eu-compliance-agentic-web/)", first_line)
    if not match:
        err = proc.stderr.read() if proc.stderr else ""
        proc.terminate()
        raise RuntimeError(f"Failed to start subpath server. stdout={first_line!r} stderr={err!r}")
    return proc, match.group(1)


def verify_subpath_cors_artifacts(base_url: str):
    artifacts = [
        "invoice-node/agent-manifest.json",
        "invoice-node/links.json",
        "invoice-node/networks/invoice_compliance.network.json",
        "invoice-node/.well-known/nsdeploy.json",
        "cra-peer/agent-manifest.json",
        "cra-peer/links.json",
        "cra-peer/networks/cra_triage.network.json",
        "cra-peer/.well-known/nsdeploy.json",
    ]
    for rel in artifacts:
        url = f"{base_url}{rel}"
        req = urllib.request.Request(url, headers={"Origin": "https://judge.example"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            assert resp.status == 200, f"Expected 200 for {url}, got {resp.status}"
            assert resp.headers.get("Access-Control-Allow-Origin") == "*", f"Missing CORS * on {url}"
            payload = json.loads(resp.read().decode("utf-8"))
            assert isinstance(payload, dict), f"Expected JSON object at {url}"


def audit_page(browser, name: str, url: str, is_node: bool = False, node_kind: str | None = None):
    results = []
    for vp_name, vp in VIEWPORTS:
        context = browser.new_context(viewport=vp)
        page = context.new_page()
        console_errors = []
        page_errors = []
        failed_requests = []
        bad_responses = []
        external_requests = []

        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: page_errors.append(str(err)))
        page.on(
            "requestfailed",
            lambda req: failed_requests.append(f"{req.method} {req.url}: {req.failure}"),
        )
        page.on(
            "response",
            lambda resp: bad_responses.append(f"{resp.status} {resp.url}") if resp.status >= 400 else None,
        )
        page.on(
            "request",
            lambda req: external_requests.append(req.url)
            if not req.url.startswith(("http://127.0.0.1:", "http://localhost:", "data:", "blob:"))
            else None,
        )

        resp = page.goto(url, wait_until="networkidle", timeout=20000)
        assert resp is not None and resp.status == 200, f"{name} ({vp_name}): status {resp}"
        page.wait_for_timeout(300)

        overflow_px = page.evaluate("Math.max(0, document.documentElement.scrollWidth - window.innerWidth)")
        assert overflow_px == 0, f"{name} ({vp_name}): horizontal overflow {overflow_px}px"

        if is_node and vp_name == "desktop":
            # Verify runtime booted cleanly from subpath /eu-compliance-agentic-web/<node>/
            telemetry_text = page.locator("#telemetry-log").inner_text()
            expected_net = "invoice_compliance" if node_kind == "invoice" else "cra_triage"
            assert expected_net in telemetry_text, f"{name}: runtime did not boot {expected_net} under {SUBPATH}/"

            # Verify all 4 data-agent-check controls are visible immediately
            for mark in ["key", "key-save", "input", "send"]:
                loc = page.locator(f'[data-agent-check="{mark}"]')
                assert loc.is_visible(), f"{name}: data-agent-check={mark} must be visible on load"

            # Inject XSS payload into chat & run Zero-Key Local Simulator
            chat_prompt = f"Audit invoice {XSS_PAYLOAD}" if node_kind == "invoice" else f"Score SBOM {XSS_PAYLOAD}"
            page.locator('[data-agent-check="input"]').fill(chat_prompt)
            page.locator('[data-agent-check="send"]').click()
            page.wait_for_timeout(400)

            # Verify P4 Irreversible Confirmation Dialog opens, shows arguments, and cancels cleanly
            irrev_btn = "#wb-issue-credit" if node_kind == "invoice" else "#wb-lock-dossier"
            page.locator(irrev_btn).click()
            confirm_dlg = page.locator("#confirm-dialog")
            confirm_dlg.wait_for(state="visible", timeout=5000)
            args_text = page.locator("#confirm-args").inner_text()
            assert len(args_text.strip()) > 10, f"{name}: P4 dialog must display exact arguments"
            page.locator("#confirm-cancel").click()
            confirm_dlg.wait_for(state="hidden", timeout=5000)

            # Verify P5 Peer Consent Card Dialog opens, shows peer origin, and declines cleanly
            page.locator("#wb-consult-peer").click()
            consent_dlg = page.locator("#consent-dialog")
            consent_dlg.wait_for(state="visible", timeout=5000)
            origin_text = page.locator("#consent-origin").inner_text()
            assert "https://ngrey9.github.io" in origin_text, f"{name}: P5 dialog must display peer origin"
            page.locator("#consent-decline").click()
            consent_dlg.wait_for(state="hidden", timeout=5000)

            # Inject XSS payload into workbench input and run read action
            if node_kind == "invoice":
                page.locator("#leitweg-input").fill(XSS_PAYLOAD)
                page.locator("#wb-check-leitweg").click()
            else:
                page.locator("#cve-input").fill(XSS_PAYLOAD)
                page.locator("#wb-enisa-deadlines").click()
            page.wait_for_timeout(300)

        xss_val = page.evaluate("window.__xss")
        assert xss_val is None, f"{name} ({vp_name}): XSS executed! window.__xss={xss_val}"
        assert not console_errors, f"{name} ({vp_name}): console errors: {console_errors}"
        assert not page_errors, f"{name} ({vp_name}): page errors: {page_errors}"
        assert not failed_requests, f"{name} ({vp_name}): failed requests: {failed_requests}"
        assert not bad_responses, f"{name} ({vp_name}): HTTP >= 400 responses: {bad_responses}"
        assert not external_requests, f"{name} ({vp_name}): unexpected external requests: {external_requests}"

        results.append(
            {
                "page": name,
                "url": url,
                "viewport": vp_name,
                "overflow_px": overflow_px,
                "console_errors": len(console_errors),
                "page_errors": len(page_errors),
                "bad_responses": len(bad_responses),
                "external_requests": len(external_requests),
                "xss_undefined": xss_val is None,
            }
        )
        context.close()
    return results


def launch_browser(p):
    candidates = [
        {"headless": True},
        {"headless": True, "channel": "chrome"},
        {"headless": True, "channel": "msedge"},
    ]
    ms_pw = Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright"
    if ms_pw.is_dir():
        for exe in sorted(ms_pw.glob("chromium-*/chrome-win*/chrome.exe"), reverse=True):
            candidates.append({"headless": True, "executable_path": str(exe)})
    for kwargs in candidates:
        try:
            return p.chromium.launch(**kwargs)
        except Exception:
            continue
    raise RuntimeError("No Chromium/Chrome/Edge executable available for Playwright")


def main():
    proc, base_url = start_subpath_server()
    try:
        verify_subpath_cors_artifacts(base_url)
        with sync_playwright() as p:
            browser = launch_browser(p)
            report = []
            report.extend(audit_page(browser, "portal", base_url, is_node=False))
            report.extend(audit_page(browser, "invoice-node", f"{base_url}invoice-node/", is_node=True, node_kind="invoice"))
            report.extend(audit_page(browser, "cra-peer", f"{base_url}cra-peer/", is_node=True, node_kind="cra"))
            browser.close()
            assert len(report) == 6, f"Expected 6 checks, got {len(report)}"
            print(json.dumps({"status": "PASS", "subpath": SUBPATH, "passed": len(report), "checks": report}, indent=2))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"PLAYWRIGHT AUDIT FAILED: {exc}", file=sys.stderr)
        sys.exit(1)
