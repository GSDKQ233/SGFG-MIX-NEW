"""Regression-test the built managed GUI with a synthetic Wails backend; no network or nodes.

From frontend/: npm run build; python tests/desktop_manager_clicks.py dist
Requires Python Playwright with Chromium; set CHROMIUM_BIN to use a local Chrome.
This exercises actual rendered controls, not Windows UAC, a tunnel, or WebView2.
"""
import argparse
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


def clicks(dist):
    registry = {"default": "A", "revision": "fixture", "items": [
        {"id": n, "server": "node-" + n + ".example", "port": 65535, "sni": "test.example"}
        for n in ("A", "B", "C")
    ]}
    summary = {"policy": {"rules": [], "final": "omhy"}, "revision": "fixture", "nodes": registry,
               "geo": {"auto": False, "hours": 24, "source": "auto"}}
    state = {"active": False, "guard": "IDLE", "node": "C", "mode": "tun"}
    cancelled, calls, held, faults = set(), [], [], []
    hold_status = False
    real_error = False
    reason = "当前会话的快照不可用（测试）。"
    cancel_text = "已取消 Windows 授权，本次操作未执行。"

    def reply(route, value):
        # Wails serialises the Go Dispatch method's JSON-string return value.
        route.fulfill(json=json.dumps(value, ensure_ascii=False))

    def serve(route):
        nonlocal hold_status
        url = urlsplit(route.request.url)
        if url.netloc != "sgfg.test":
            return route.abort()
        if url.path != "/wails/runtime":
            path = (dist / url.path.lstrip("/")).resolve()
            if path == dist:
                path = dist / "index.html"
            if path.is_relative_to(dist) and path.is_file():
                return route.fulfill(path=path)
            return route.fulfill(status=404, body="")
        req = route.request.post_data_json["args"]
        assert req["methodID"] == 2574230763, req["methodID"]
        action, data = req["args"][0], json.loads(req["args"][1])
        calls.append((action, data))
        if action == "status" and hold_status:
            # The cancel prompt should not wait for a slow status refresh.
            hold_status = False
            held.append(route)
            return
        if real_error and action == "start-tun":
            return route.fulfill(status=500, json={"kind": "RuntimeError", "message": "虚拟网卡启动失败"})
        if action in cancelled:
            return reply(route, {"outcome": "elevation-cancelled"})
        if action in ("start-tun", "stop", "recover"):
            state.update(active=action == "start-tun", guard="ACTIVE" if action == "start-tun" else "IDLE")
            if action == "start-tun":
                state["node"] = data["id"]
        return reply(route, {"status": state, "summary": summary, "flows": {"rows": [], "reason": reason},
                             "test-route": {"result": "TLS 1.3 · HTTP 200", "outbound": "尚无内核证据",
                                            "reason": reason, "id": ""}}.get(action, {}))

    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.environ.get("CHROMIUM_BIN"))
        try:
            page = browser.new_page(viewport={"width": 920, "height": 720}, reduced_motion="reduce")
            page.set_default_timeout(8000)
            page.on("pageerror", lambda e: faults.append(str(e)))
            page.route("**/*", serve)
            page.goto("http://sgfg.test/?edition=desktop#/manage")
            footer = page.locator("footer[role=status]")
            def button(s):
                return page.get_by_role("button", name=s, exact=True)
            # Use the nav role: the managed view also has a "节点" placeholder button without nodes.
            def tab(s):
                return page.get_by_role("navigation").get_by_role("button", name=s, exact=True)
            def neutral():
                expect(footer).to_have_text(cancel_text)
                assert "error" not in (footer.get_attribute("class") or "")
                expect(footer.locator("svg, .spin")).to_have_count(0)
                expect(page.locator("fieldset")).to_be_enabled()
                expect(page.get_by_role("dialog")).to_have_count(0)
            expect(footer).to_contain_text("完成")
            page.get_by_role("combobox", name="连接节点").select_option("C")
            cancelled.add("start-tun")
            # Freeze page timers so that only the action's immediate status request is held.
            page.clock.install()
            hold_status = True
            button("启动受保护 TUN…").click()
            neutral()
            assert ("start-tun", {"id": "C"}) in calls
            assert len(held) == 1
            reply(held.pop(), state)
            expect(button("启动受保护 TUN…")).to_be_enabled()
            cancelled.clear()
            real_error = True
            button("启动受保护 TUN…").click()
            expect(footer).to_have_text("虚拟网卡启动失败")
            assert "error" in footer.get_attribute("class")
            real_error = False
            button("启动受保护 TUN…").click()
            expect(button("断开")).to_be_enabled()
            expect(page.locator(".pill.state")).to_have_text("受保护 TUN · C")
            cancelled.add("stop")
            button("断开").click()
            neutral()
            expect(button("断开")).to_be_enabled()
            tab("分流诊断").click()
            expect(page.get_by_text(reason, exact=True)).to_be_visible()
            expect(page.get_by_text("即使已启用 TUN", exact=False)).to_be_visible()
            page.get_by_placeholder("例如 223.5.5.5").fill("test.example")
            button("经本地 SOCKS 测试 HTTPS").click()
            expect(page.locator(".result strong")).to_contain_text("本地 SOCKS：TLS 1.3 · HTTP 200  →  尚无内核证据")
            cancelled.clear()
            tab("连接").click()
            button("断开").click()
            expect(page.locator(".pill.state")).to_have_text("已断开")
            state["guard"] = "LOCKED"
            # Force a refresh via normal navigation rather than sleeping for polling.
            tab("分流诊断").click()
            tab("连接").click()
            cancelled.add("recover")
            button("恢复网络…").click()
            neutral()
            expect(button("恢复网络…")).to_be_visible()
            cancelled.add("sync-protected")
            tab("规则").click()
            button("同步到受保护 TUN…").click()
            page.get_by_role("dialog").get_by_role("button", name="确认", exact=True).click()
            neutral()
            page.set_viewport_size({"width": 460, "height": 640})
            tab("节点").click()
            expect(page.locator(".nodes-table tbody tr")).to_have_count(3)
            for el in [page.locator(".nodes-table td.num").first, page.locator(".nodes-table .tag").first]:
                # Single text line in actual layout, not just the presence of a CSS class.
                assert el.evaluate("""el => {const r=new Range();r.selectNodeContents(el);
                                       return r.getClientRects().length === 1}""")
            assert not faults, faults
            print("OK: cancel/start/retry/stop/recover/sync, Unicode error, SOCKS/empty evidence, narrow three-node table")
        finally:
            browser.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path, help="Vite production build directory")
    clicks(parser.parse_args().dist.resolve())
