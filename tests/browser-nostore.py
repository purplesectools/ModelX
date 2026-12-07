"""Browser regression: v2 data must not survive "Don't keep answers on this device".
Run: python3 tests/browser-nostore.py  (needs Playwright + Chrome; not part of npm test)."""
import asyncio, json, pathlib, sys
from playwright.async_api import async_playwright
URL = (pathlib.Path(__file__).resolve().parent.parent / "site" / "index.html").as_uri()
V2 = json.dumps({"answers": {"caps": ["llm"], "data": ["health"]}, "project": "Old v2 project", "persona": "ai", "mode": "quick"})

async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        page = await b.new_page(); errs = []; page.on("pageerror", lambda e: errs.append(str(e)))
        keys = "Object.keys(localStorage).filter(k => /^atm\\.(state|snapshots)/.test(k)).sort()"
        fails = []
        # 1. upgrade path: v2 present, migrated into v3
        await page.goto(URL); await page.evaluate(f"localStorage.clear(); localStorage.setItem('atm.state.v2', {json.dumps(V2)})"); await page.reload()
        if await page.input_value("#projName") != "Old v2 project": fails.append("v2 not migrated")
        # 2. turn on no-storage: nothing may remain, including v2
        await page.get_by_role("button", name="Save, open or share…").click()
        await page.locator('input[data-act="keep-local"]').uncheck(); await page.wait_for_timeout(200)
        await page.get_by_role("button", name="Done").click()
        left = await page.evaluate(keys)
        if left: fails.append(f"after enabling no-storage, left: {left}")
        # 3. keep using the app: still nothing written
        await page.select_option("#exPick", "support_chatbot")
        await page.get_by_role("button", name="Replace with example").click(); await page.wait_for_timeout(200)
        left = await page.evaluate(keys)
        if left: fails.append(f"after editing in no-storage mode, left: {left}")
        # 4. v2 data written again (e.g. an old cached tab), then reload: purged at startup and not migrated
        await page.evaluate(f"localStorage.setItem('atm.state.v2', {json.dumps(V2)})"); await page.reload(); await page.wait_for_timeout(300)
        left = await page.evaluate(keys)
        if left: fails.append(f"after reload in no-storage mode, left: {left}")
        if await page.input_value("#projName") == "Old v2 project": fails.append("v2 migrated despite no-storage mode")
        if errs: fails.append(f"page errors: {errs}")
        await b.close()
        print("PASS" if not fails else "FAIL\n  " + "\n  ".join(fails)); sys.exit(1 if fails else 0)
asyncio.run(main())
