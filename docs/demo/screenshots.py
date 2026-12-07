"""Regenerate docs/images/*.png from the demo harness: python docs/demo/screenshots.py (needs playwright + Chrome)."""
import asyncio
import pathlib
import sys

from playwright.async_api import async_playwright

HERE = pathlib.Path(__file__).parent
OUT = HERE.parent / "images"
URL = (HERE / "index.html").as_uri()
CHROME = sys.argv[1] if len(sys.argv) > 1 else None


async def main() -> None:
    OUT.mkdir(exist_ok=True)
    async with async_playwright() as p:
        browser = await p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])

        async def shot(name, query, prep=None, w=1180, h=840, wait=1500):
            page = await browser.new_page(viewport={"width": w, "height": h}, device_scale_factor=2)
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            await page.goto(URL + query)
            await page.wait_for_timeout(wait)
            if prep:
                await prep(page)
            await page.screenshot(path=OUT / f"{name}.png")
            await page.close()
            assert not errors, errors

        card = "document.querySelector('homenet-guard-card')"

        async def expand_fix(page):
            await page.click("homenet-guard-card >> .issue >> nth=0 >> button[data-a=how]")
            await page.wait_for_timeout(200)

        async def open_panel(page):
            await page.evaluate(f"{card}._select(DEMO_DATA.devices.find(d => d.name === 'Unknown Amazon device').mac)")
            await page.wait_for_timeout(800)

        await shot("overview", "?view=overview", expand_fix)
        await shot("map-by-link", "?view=map&group=link", wait=4000)
        await shot("map-by-risk", "?view=map&group=risk", wait=4000)
        await shot("map-by-room", "?view=map&group=area", open_panel, wait=4000)
        await shot("map-by-type-dark", "?view=map&group=type&dark=1", wait=4000)
        await shot("list", "?view=list")
        await shot("device-panel", "?view=list", open_panel)
        await shot("internet", "?view=internet&h=700", h=1000, wait=2000)
        await shot("wallboard", "?wallboard=1&h=640", h=720)
        await browser.close()


asyncio.run(main())
