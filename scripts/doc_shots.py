"""给使用文档截图：对一个已经启动、装好演示数据的控制台，按语言逐页截图，存到 docs/images/<语言>/。

用法（在项目根目录）：
  python scripts/seed_demo.py /tmp/demo-data                      # 演示数据
  HAWFLAG_ADMIN_USER=demo-admin HAWFLAG_ADMIN_PASSWORD=... hawflag serve --data /tmp/demo-data --port 28899
  hawflag serve --data /tmp/empty --port 28919                     # 另起一个空的，用来截"首次使用"页
  python scripts/doc_shots.py http://127.0.0.1:28899 http://127.0.0.1:28919 demo-admin <密码文件> [zh,en,ja,ko]
需要 playwright（pip install playwright && playwright install chromium）。
"""
import asyncio
import os
import sys

from playwright.async_api import async_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
W, H = 1440, 900


async def shoot(pg, path, full=False, clip=None):
    await pg.wait_for_timeout(500)
    await pg.screenshot(path=path, full_page=full, clip=clip)


async def section(pg, path, sec_id):
    """配置页里的一个分组：滚到它、只截这个面板。"""
    el = pg.locator(f"#{sec_id}")
    await el.scroll_into_view_if_needed()
    await pg.wait_for_timeout(400)
    await el.screenshot(path=path)


async def one_lang(b, base, setup_base, user, pw, lang, out):
    os.makedirs(out, exist_ok=True)
    ctx = await b.new_context(viewport={"width": W, "height": H}, color_scheme="light", device_scale_factor=1)
    await ctx.add_init_script(f"localStorage.setItem('ctfswarm-lang', '{lang}'); localStorage.setItem('ctfswarm-theme', 'light');")
    pg = await ctx.new_page()
    # 首次使用 / 登录
    await pg.goto(setup_base + "/"); await pg.wait_for_timeout(900)
    await shoot(pg, f"{out}/setup.png")
    await pg.goto(base + "/"); await pg.wait_for_timeout(900)
    await shoot(pg, f"{out}/login.png")
    await pg.fill("#u", user); await pg.fill("#p", pw); await pg.click("#go")
    await pg.wait_for_selector("#nav"); await pg.wait_for_timeout(1500)
    # 各页面
    for v in ("dash", "chal", "act", "facts", "flags", "models", "skills", "team", "tools"):
        await pg.goto(f"{base}/#/{v}"); await pg.wait_for_timeout(1400)
        await shoot(pg, f"{out}/{v}.png")
    await pg.goto(f"{base}/#/chal"); await pg.wait_for_timeout(1200)
    await pg.evaluate("togglePanel('addPanel', true)"); await pg.wait_for_timeout(500)
    await shoot(pg, f"{out}/chal-add.png")
    # 题目详情
    await pg.goto(f"{base}/#/dash"); await pg.wait_for_timeout(1200)
    cid = await pg.evaluate("(ALL_CHALLENGES.find(c => c.name === 'baby_rsa') || ALL_CHALLENGES[0]).id")
    run = await pg.evaluate("(ALL_CHALLENGES.find(c => c.name === 'heap_notes') || ALL_CHALLENGES[0]).id")
    await pg.evaluate(f"openChallenge({run})"); await pg.wait_for_timeout(1000)
    await shoot(pg, f"{out}/drawer.png")
    await pg.evaluate("setDrawerTab('log')"); await pg.wait_for_timeout(1000)
    await shoot(pg, f"{out}/drawer-log.png")
    await pg.evaluate("setDrawerTab('findings')"); await pg.wait_for_timeout(1000)
    await shoot(pg, f"{out}/drawer-findings.png")
    await pg.evaluate("setDrawerTab('attempts')"); await pg.wait_for_timeout(800)
    await shoot(pg, f"{out}/drawer-attempts-run.png")
    await pg.evaluate(f"openChallenge({cid})"); await pg.wait_for_timeout(800)
    await pg.evaluate("setDrawerTab('attempts')"); await pg.wait_for_timeout(800)
    await shoot(pg, f"{out}/drawer-attempts.png")
    await pg.evaluate("setDrawerTab('writeup')"); await pg.wait_for_timeout(1200)
    await shoot(pg, f"{out}/writeup.png")
    await pg.evaluate("closeDrawer()")
    # 快速跳转 / 快捷键
    await pg.evaluate("openPalette()"); await pg.wait_for_timeout(500)
    await shoot(pg, f"{out}/palette.png")
    await pg.keyboard.press("Escape")
    # 配置页各分组
    await pg.goto(f"{base}/#/config"); await pg.wait_for_timeout(1800)
    for sec in ("cfg-models", "cfg-routing", "cfg-platforms", "cfg-strategy", "cfg-time", "cfg-sync", "cfg-writeup",
                "cfg-notify", "cfg-sandbox", "cfg-vps", "cfg-security", "cfg-data", "cfg-ws"):
        await section(pg, f"{out}/{sec.replace('cfg-', 'config-')}.png", sec)
    # 深色主题 + 手机
    await ctx.close()
    ctx = await b.new_context(viewport={"width": W, "height": H}, color_scheme="dark")
    await ctx.add_init_script(f"localStorage.setItem('ctfswarm-lang', '{lang}'); localStorage.setItem('ctfswarm-theme', 'dark');")
    pg = await ctx.new_page()
    await pg.goto(base + "/"); await pg.wait_for_timeout(700)
    await pg.fill("#u", user); await pg.fill("#p", pw); await pg.click("#go")
    await pg.wait_for_selector("#nav"); await pg.wait_for_timeout(1500)
    await shoot(pg, f"{out}/dash-dark.png")
    await ctx.close()
    ctx = await b.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True)
    await ctx.add_init_script(f"localStorage.setItem('ctfswarm-lang', '{lang}'); localStorage.setItem('ctfswarm-theme', 'light');")
    pg = await ctx.new_page()
    await pg.goto(base + "/"); await pg.wait_for_timeout(700)
    await pg.fill("#u", user); await pg.fill("#p", pw); await pg.click("#go")
    await pg.wait_for_selector("#nav"); await pg.wait_for_timeout(1500)
    await shoot(pg, f"{out}/mobile.png")
    await ctx.close()


async def main(base, setup_base, user, pw_file, langs):
    pw = open(pw_file, encoding="utf-8").read().strip()
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path=os.environ.get('PW_CHROME') or None)
        for lang in langs:
            await one_lang(b, base, setup_base, user, pw, lang, os.path.join(ROOT, "docs", "images", lang))
            print("done", lang)
        await b.close()


if __name__ == "__main__":
    a = sys.argv
    asyncio.run(main(a[1], a[2], a[3], a[4], (a[5] if len(a) > 5 else "zh,en,ja,ko").split(",")))
