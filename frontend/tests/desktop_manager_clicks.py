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
    state = {"active": False, "guard": "IDLE", "node": "C", "mode": "tun", "phase": "stopped",
             "authenticated": False, "session": "1" * 32, "generation": "2" * 32}
    cancelled, calls, held, faults = set(), [], [], []
    held_stop, held_probe = [], []
    probe_mode = "success"
    reject_summary = False
    hold_status = False
    hold_stop = False
    serial = 0
    real_error = False
    replayed_proxy_error = None
    reason = "当前会话的快照不可用（测试）。"
    cancel_text = "已取消 Windows 授权，本次操作未执行。"

    def reply(route, value):
        # Wails serialises the Go Dispatch method's JSON-string return value.
        route.fulfill(json=json.dumps(value, ensure_ascii=False))

    def serve(route):
        nonlocal hold_status, serial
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
        if action == "summary" and reject_summary:
            return route.fulfill(status=500, json={"kind": "RuntimeError", "message": "summary unavailable"})
        if action == "node-test":
            assert data["id"] in {n["id"] for n in registry["items"]}
            if probe_mode == "hold":
                held_probe.append(route)
                return
            return reply(route, {"handshake": "8 ms", "https": "HTTP 200",
                                 "udp": "收到匹配的 DNS 应答", "ipv6": "目标不可达"})
        if action in ("node-save", "node-delete"):
            assert data["revision"] == registry["revision"]
            registry["items"] = [n for n in registry["items"] if n["id"] != data["id"]]
            if action == "node-save":
                registry["items"].append({k: data[k] for k in ("id", "server", "port", "sni")})
            registry["revision"] += "+"
            return reply(route, registry)
        if action == "status" and hold_status:
            # The cancel prompt should not wait for a slow status refresh.
            hold_status = False
            held.append(route)
            return
        if action == "start" and replayed_proxy_error:
            state.clear()
            state.update(replayed_proxy_error)
            return route.fulfill(status=500, json={"kind": "RuntimeError", "message": state["error"]})
        if real_error and action == "start-tun":
            return route.fulfill(status=500, json={"kind": "RuntimeError", "message": "虚拟网卡启动失败"})
        if action == "stop-tun":
            assert data == {k: state[k] for k in ("session", "generation")}, data
        if action == "stop":
            assert data == {"session": state["session"]} and state["mode"] == "proxy", data
            state.update(active=False, authenticated=False, localProxyActive=False, phase="stopped")
            return reply(route, {})
        if action in cancelled:
            return reply(route, {"outcome": "elevation-cancelled"})
        if action == "stop-tun" and hold_stop:
            held_stop.append(route)
            return
        if action in ("start-tun", "stop-tun", "recover"):
            active = action == "start-tun"
            if action == "stop-tun" and state["mode"] == "tun":
                receipt = {k: state[k] for k in ("session", "generation")}
                if replayed_proxy_error:
                    state.clear()
                    state.update(replayed_proxy_error, lastProtectedStop=receipt)
                    return reply(route, {})
                state["lastProtectedStop"] = receipt
            state.update(active=active, authenticated=active, localProxyActive=False, mode="tun",
                         phase="running" if active else "stopped", guard="ACTIVE" if active else "IDLE")
            if action == "start-tun":
                serial += 1
                state.pop("lastProtectedStop", None)
                state.update(node=data["id"], session=f"{serial:032x}", generation=f"{100 + serial:032x}")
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
            cancelled.add("stop-tun")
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

            # The secure machine file confirms Stop; the unrelated user mirror
            # may still be the earlier failed B proxy. A new B fault is distinct.
            replayed_proxy_error = dict(active=False, authenticated=False, localProxyActive=False,
                                        mode="proxy", phase="error", guard="IDLE", node="B",
                                        session="e" * 32, generation="f" * 32, error="OMHY: timeout")
            page.get_by_role("combobox", name="连接节点").select_option("B")
            button("连接本机代理").click()
            expect(page.get_by_role("alert")).to_have_text("OMHY: timeout")
            button("启动受保护 TUN…").click()
            expect(page.locator(".pill.state")).to_have_text("受保护 TUN · B")
            button("断开").click()
            expect(page.locator(".pill.state")).to_have_text("已断开")
            expect(page.get_by_role("alert")).to_have_count(0)
            replayed_proxy_error = None
            state.update(session="c" * 32, generation="d" * 32)
            tab("分流诊断").click()
            expect(page.locator(".pill.state")).to_have_text("连接异常")
            tab("连接").click()
            expect(page.get_by_role("alert")).to_have_text("OMHY: timeout")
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
            cancelled.clear()
            # Feed the exact bad combination observed during a protected Stop:
            # a generic live event, old local B, and a lost Guard observation.
            tab("连接").click()
            button("恢复网络…").click()
            expect(button("启动受保护 TUN…")).to_be_enabled()
            page.get_by_role("combobox", name="连接节点").select_option("B")
            button("启动受保护 TUN…").click()
            pill = page.locator(".pill.state")
            expect(pill).to_have_text("受保护 TUN · B")
            expect(pill.locator(".status-dot.on")).to_have_count(1)
            attempted_id = {k: state[k] for k in ("session", "generation")}
            hold_stop = True
            recover_count = sum(action == "recover" for action, _ in calls)
            button("断开").click()
            expect(pill).to_have_text("正在断开受保护 TUN")
            assert len(held_stop) == 1
            state.update(active=True, authenticated=True, localProxyActive=False, mode="proxy", guard="UNAVAILABLE",
                         phase="running", node="B", session="7" * 32, generation="8" * 32)
            held_stop.pop().fulfill(status=500, json={"kind": "RuntimeError", "message": "保护停止确认超时"})
            hold_stop = False
            expect(footer).to_have_text("保护停止确认超时")
            expect(pill).to_have_text("TUN 停止未确认，守护服务不可用")
            expect(pill.locator(".status-dot.on")).to_have_count(0)
            expect(button("启动受保护 TUN…")).to_be_disabled()
            expect(button("连接本机代理")).to_be_disabled()
            expect(button("恢复网络…")).to_be_visible()
            assert sum(action == "recover" for action, _ in calls) == recover_count
            state.update(active=False, authenticated=True, mode="tun", phase="error",
                         error="保护停止确认超时（当前会话）", **attempted_id)
            tab("分流诊断").click()
            expect(button("经本地 SOCKS 测试 HTTPS")).to_be_disabled()
            tab("连接").click()
            expect(page.get_by_role("alert")).to_have_text(state["error"])
            expect(pill.locator(".status-dot.on")).to_have_count(0)
            state.update(active=False, authenticated=False, phase="stopped", guard="IDLE",
                         lastProtectedStop=attempted_id)
            tab("分流诊断").click()
            tab("连接").click()
            expect(pill).to_have_text("当前未连接")
            expect(page.get_by_text("上次 TUN 断开请求失败，未确认正常停止。", exact=True)).to_be_visible()
            expect(button("连接本机代理")).to_be_enabled()
            local_session = "a" * 32
            state.update(active=True, authenticated=False, localProxyActive=True, mode="proxy",
                         phase="starting", session=local_session)
            tab("分流诊断").click()
            tab("连接").click()
            expect(button("断开")).to_be_enabled()
            expect(pill.locator(".status-dot.on")).to_have_count(0)
            button("断开").click()
            expect(footer).to_contain_text("完成")
            assert ("stop", {"session": local_session}) in calls
            assert ("stop-tun", attempted_id) in calls
            page.set_viewport_size({"width": 460, "height": 640})
            tab("节点").click()
            expect(page.locator(".nodes-table tbody tr")).to_have_count(3)
            expect(page.locator(".nodes-table .tag.ok")).to_have_count(0)
            for el in [page.locator(".nodes-table td.num").first, page.locator(".nodes-table .tag").first]:
                # Single text line in actual layout, not just the presence of a CSS class.
                assert el.evaluate("""el => {const r=new Range();r.selectNodeContents(el);
                                       return r.getClientRects().length === 1}""")
            # Test the production Vue controls with a fake management transport; no real node.
            def pick(node):
                page.locator(".nodes-table tbody tr").filter(has=page.get_by_text(node, exact=True)).click()

            pick("B")
            button("测试节点").click()
            card = page.locator(".facts.probe")
            expect(card).to_contain_text("HTTP 200")
            pick("A")
            probe_mode = "hold"
            button("测试节点").click()
            expect(button("测试节点")).to_be_disabled()
            # A busy click cannot erase B's existing record or produce a second probe.
            pick("B")
            expect(card).to_contain_text("HTTP 200")
            count = sum(a == "node-test" for a, _ in calls)
            button("测试节点").evaluate("e => e.click()")
            assert sum(a == "node-test" for a, _ in calls) == count
            held_probe.pop().fulfill(status=500, json={"kind":"RuntimeError","message":"guard busy"})
            expect(footer).to_have_text("guard busy")
            expect(card).to_contain_text("HTTP 200")
            button("测试节点").click()
            expect(card).to_have_count(0)
            held_probe.pop().fulfill(status=500, json={"kind":"RuntimeError","message":"guard busy"})
            expect(footer).to_have_text("guard busy")
            expect(card).to_have_count(0)
            probe_mode = "success"
            button("测试节点").click()
            expect(card).to_contain_text("HTTP 200")

            # The backend confirms writes with a new public node list even if a
            # subsequent global refresh would fail. Never show the old result.
            reject_summary = True
            button("编辑").click()
            dialog = page.get_by_role("dialog")
            dialog.get_by_label("认证密码",exact=True).fill("fixture-edit")
            dialog.get_by_role("button",name="保存节点").click()
            expect(dialog).to_have_count(0)
            expect(card).to_have_count(0)
            button("测试节点").click()
            expect(card).to_contain_text("HTTP 200")
            button("删除").click()
            dialog.get_by_role("button",name="确认",exact=True).click()
            expect(page.locator(".nodes-table tbody tr")).to_have_count(2)
            button("新增").click()
            for name, value in [("节点名称","B"),("服务器","new-b.example"),("认证密码","fixture"),
                                ("Mariner 密码","fixture")]:
                dialog.get_by_label(name,exact=True).fill(value)
            dialog.get_by_role("button",name="保存节点").click()
            expect(page.locator(".nodes-table tbody tr")).to_have_count(3)
            expect(page.locator(".nodes-table tr.picked")).to_contain_text("new-b.example")
            expect(card).to_have_count(0)
            assert not faults, faults
            print("OK: cancel/start/retry/stop/recover/sync, protected Stop with stale and new local B errors, Unicode error, SOCKS/empty evidence, narrow three-node table; node retest failure, busy click, edit and same-ID recreation")
        finally:
            browser.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path, help="Vite production build directory")
    clicks(parser.parse_args().dist.resolve())
