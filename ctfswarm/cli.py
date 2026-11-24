"""命令行入口：serve / add / import-dir / import-platform / import-ctfd / run / status / flags / workspaces。

两种配置来源（命令行和网页可以共用同一套）：
  - 数据目录模式（推荐）：和 Web 控制台用同一个数据目录（--data，默认 ./hawflag-data），
    模型库、路由、平台连接、推送、沙箱、安全设置、比赛工作区都和网页一致；--workspace 选比赛。
  - config.yaml 模式（兼容旧用法）：-c config.yaml 存在且没有指定 --data 时使用。
用法示例见项目 README。
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from dataclasses import dataclass
from typing import Optional

from .blackboard import Blackboard
from .config import Config, env_var
from .engine import Swarm
from .models import Status
from .platforms.ctfd import CTFdPlatform
from .platforms.sync import map_category as _map_category
from . import sysenv
from .sysenv import setup_console_utf8

DEFAULT_DATA = "./hawflag-data"
LEGACY_DATA = "./ctfswarm-data"           # 改名前的默认数据目录：还在、新的又没有时接着用它


def default_data() -> str:
    if not os.path.exists(DEFAULT_DATA) and os.path.isdir(LEGACY_DATA):
        return LEGACY_DATA
    return DEFAULT_DATA


def _setup_logging(verbose: bool):
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s | %(message)s",
        datefmt="%H:%M:%S",
    )


@dataclass
class Ctx:
    mode: str                         # "data" / "yaml"
    bb: Blackboard
    workdir: str
    db_path: str
    cfg: Optional[Config] = None      # yaml 模式的配置
    data_dir: str = ""
    workspace: str = ""


def _open_ctx(args) -> Ctx:
    if not args.data and os.path.isfile(args.config):
        cfg = Config.load(args.config)
        return Ctx("yaml", Blackboard(cfg.runtime.db_path), cfg.runtime.workdir, cfg.runtime.db_path, cfg=cfg)
    from .workspaces import Workspaces
    data_dir = os.path.abspath(args.data or default_data())
    os.makedirs(data_dir, exist_ok=True)
    ws = Workspaces(data_dir)
    wid = args.workspace or ws.active
    if not ws.exists(wid):
        print(f"没有这个比赛工作区：{wid}（用 `hawflag workspaces` 查看）", file=sys.stderr)
        sys.exit(2)
    os.makedirs(ws.workdir(wid), exist_ok=True)
    print(f"[数据目录 {data_dir} · 比赛 {wid}]", file=sys.stderr)
    return Ctx("data", Blackboard(ws.db_path(wid)), ws.workdir(wid), ws.db_path(wid), data_dir=data_dir, workspace=wid)


async def _use_secret_backend(ctx: Ctx) -> None:
    """数据目录模式：和网页一样，从全局设置里读密钥存储方式（数据库 / 系统钥匙串）。"""
    from . import secrets_store
    from .auth import ControlStore
    control = ControlStore(os.path.join(ctx.data_dir, "control.db"))
    secrets_store.set_backend(await control.get_kv("secret_backend") or "db")


async def _cmd_add(ctx: Ctx, args):
    files_dir = os.path.abspath(args.files) if args.files else ""
    desc = args.description or ""
    if args.desc_file and os.path.isfile(args.desc_file):
        with open(args.desc_file, "r", encoding="utf-8") as f:
            desc = f.read()
    cid = await ctx.bb.add_challenge(name=args.name, description=desc, files_dir=files_dir,
                                     remote=args.remote or "", category=args.category or "unknown")
    print(f"已添加题目 #{cid} 《{args.name}》")


async def _cmd_import_dir(ctx: Ctx, args):
    """把一个目录下的每个子目录当作一道题导入：子目录名=题名，内含附件，
    可选 desc.txt / prompt.txt 作为描述，remote.txt 作为远程地址。"""
    root = os.path.abspath(args.dir)
    count = 0
    for name in sorted(os.listdir(root)):
        sub = os.path.join(root, name)
        if not os.path.isdir(sub):
            continue
        desc = ""
        for cand in ("desc.txt", "prompt.txt", "README.md", "readme.txt"):
            p = os.path.join(sub, cand)
            if os.path.isfile(p):
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    desc = f.read()
                break
        remote = ""
        rp = os.path.join(sub, "remote.txt")
        if os.path.isfile(rp):
            with open(rp, "r", encoding="utf-8") as f:
                remote = f.read().strip()
        cid = await ctx.bb.add_challenge(name=name, description=desc, files_dir=sub, remote=remote)
        count += 1
        print(f"  + #{cid} 《{name}》")
    print(f"共导入 {count} 道题。")


async def _cmd_import_platform(ctx: Ctx, args):
    """数据目录模式：用网页里配置的平台连接拉题（CTFd / GZCTF / 自定义都行）。"""
    if ctx.mode != "data":
        print("import-platform 用的是网页里配置的平台连接，请用数据目录模式（--data）。", file=sys.stderr)
        sys.exit(2)
    from . import webconfig
    from .platforms.sync import import_challenges
    await _use_secret_backend(ctx)
    conns = await webconfig.build_platforms(ctx.bb)
    conn = conns.get(args.conn)
    if conn is None:
        print(f"没有平台连接「{args.conn}」。已有：{', '.join(conns) or '无（先在网页「配置」里添加）'}", file=sys.stderr)
        sys.exit(2)
    rep = await import_challenges(ctx.bb, conn, os.path.join(ctx.workdir, "attachments"), args.skip_solved)
    for cid, name in rep.added:
        print(f"  + #{cid} 《{name}》")
    print(f"导入完成：新增 {len(rep.added)}，跳过 {rep.skipped}。")


async def _cmd_import_ctfd(ctx: Ctx, args):
    if ctx.mode != "yaml" or not ctx.cfg.ctfd:
        print("import-ctfd 读 config.yaml 的 ctfd 段；数据目录模式请用 `import-platform <连接名>`。", file=sys.stderr)
        sys.exit(2)
    cfg = ctx.cfg
    if not cfg.ctfd.token:
        print("未读到 CTFd token（检查 token_env 指向的环境变量是否已 export）。", file=sys.stderr)
        sys.exit(2)
    client = CTFdPlatform(base_url=cfg.ctfd.base_url, token=cfg.ctfd.token)
    att_root = os.path.join(cfg.runtime.workdir, "attachments")
    added = skipped = 0
    for c in client.list_challenges():
        if (args.skip_solved and c.solved) or await ctx.bb.find_by_ext("ctfd", str(c.ext_id)):
            skipped += 1
            continue
        detail = client.get_challenge(c.ext_id)
        files_dir = os.path.join(att_root, sysenv.safe_filename(f"ctfd_{c.ext_id}"))   # id 来自平台，不能带 ../
        saved = client.download_files(detail, files_dir) if detail.files else []
        desc = detail.description
        if detail.connection_info:
            desc += f"\n\n[连接信息] {detail.connection_info}"
        cid = await ctx.bb.add_challenge(
            name=detail.name, description=desc, files_dir=files_dir if saved else "",
            remote=detail.connection_info or "", category=_map_category(detail.category),
            platform="ctfd", ext_id=str(c.ext_id), points=int(c.value or 0), solves=c.solves)
        added += 1
        print(f"  + #{cid} 《{detail.name}》[{detail.category}→{_map_category(detail.category)}] 附件{len(saved)}个")
    print(f"CTFd 导入完成：新增 {added}，跳过 {skipped}。")


async def _cmd_run(ctx: Ctx, args):
    if ctx.mode == "yaml":
        swarm = Swarm(ctx.cfg, ctx.bb)
    else:
        from . import webconfig
        await _use_secret_backend(ctx)
        cfg = await webconfig.build_config(ctx.bb, ctx.workdir, ctx.db_path, os.path.join(ctx.data_dir, "skills"))
        models = await webconfig.build_models(ctx.bb)
        eps = models.resolve()
        # 默认解题用外部 agent（Claude Code / Codex）时不需要 LLM 的 API Key（CLI 用自己的登录）
        if models.resolve_agent() is None and (not eps or not eps[0].api_key):
            print("默认解题模型没有 API Key：先在网页「配置 → 模型库」里填写（或设置 OPENAI_API_KEY）。", file=sys.stderr)
            sys.exit(2)
        swarm = Swarm(cfg, ctx.bb, models, await webconfig.build_platforms(ctx.bb))
    await swarm.run()


async def _cmd_status(ctx: Ctx, args):
    challenges = await ctx.bb.list_challenges()
    if not challenges:
        print("(无题目)")
    for c in challenges:
        mark = {"solved": "✅", "running": "🔄", "stuck": "⚠️", "giveup": "❌", "paused": "⏸"}.get(c.status, "·")
        flag = f"  {c.flag}" if c.flag else ""
        cost = f"  ${c.cost_usd:.3f}" if c.cost_usd else ""
        print(f"{mark} #{c.id:>3} [{c.category:<7}|{c.difficulty:<6}] pri={c.priority:<3} "
              f"{c.status:<8} 《{c.name}》{flag}{cost}")


async def _cmd_flags(ctx: Ctx, args):
    for c in await ctx.bb.list_challenges(status=Status.SOLVED):
        print(f"#{c.id} 《{c.name}》  {c.flag}")


async def _cmd_workspaces(ctx: Ctx, args):
    if ctx.mode != "data":
        print("config.yaml 模式没有比赛工作区。", file=sys.stderr)
        return
    from .workspaces import Workspaces
    for w in Workspaces(ctx.data_dir).list():
        print(f"{'*' if w['active'] else ' '} {w['id']:<20} {w['name']}")


def _cmd_serve(args):
    """起 Web 控制台：配置全在页面上填、落 SQLite，无需 config.yaml。"""
    try:
        import uvicorn
    except ImportError:
        print("缺少 uvicorn/fastapi，请先 pip install -r requirements.txt", file=sys.stderr)
        sys.exit(2)
    from .server import create_app
    data_dir = os.path.abspath(args.data or default_data())
    skill_dir = os.path.abspath(args.skill_dir) if args.skill_dir else ""
    allow = list(args.allow_host or [])
    loopback = args.host in ("127.0.0.1", "localhost", "::1")
    if not loopback and args.host not in ("0.0.0.0", "::"):
        allow.append(args.host)            # 绑定到具体网卡 IP 时，用该 IP 访问自然要放行
    if not loopback:
        if args.no_login:
            print("⚠️  控制台监听在非回环地址，而且用了 --no-login：在创建管理员账号之前，能访问到它的人不用登录"
                  "就可以让 agent 在本机执行任意命令。请去掉 --no-login，或只在完全可信的网络里使用。", file=sys.stderr)
        else:
            print("提示：控制台监听在非回环地址。登录账号的人可以让 agent 在本机执行命令，请使用强密码，只把账号给可信的人。",
                  file=sys.stderr)
        if not allow:
            print("   提示：远程访问还需用 --allow-host <你访问时用的 IP/域名> 放行，否则会被 Host 校验拒绝。",
                  file=sys.stderr)
    app = create_app(data_dir=data_dir, skill_dir=skill_dir, allowed_hosts=allow, require_login=not args.no_login)
    shown = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    print(f"HawFlag 控制台 → http://{shown}:{args.port}  (数据目录: {data_dir})")
    app.state.listen_port = args.port          # 首次使用时打印"自动填好初始化码"的链接用
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


def _cmd_reset_password(args):
    """忘记密码时在服务器上重置：重设密码、重新启用账号，该账号的所有登录会话失效。"""
    import getpass
    from .auth import ControlStore
    data_dir = os.path.abspath(args.data or default_data())
    path = os.path.join(data_dir, "control.db")
    if not os.path.exists(path):
        print(f"{data_dir} 里还没有账号数据（control.db）：打开控制台按提示设置管理员即可", file=sys.stderr)
        sys.exit(2)

    async def go():
        store = ControlStore(path)
        users = {u["username"].lower(): u for u in await store.list_users()}
        u = users.get((args.username or "").strip().lower())
        if u is None:
            print("没有这个用户。现有用户：" + ", ".join(f"{x['username']}({x['role']})" for x in users.values()),
                  file=sys.stderr)
            sys.exit(2)
        pw = env_var("NEW_PASSWORD")
        if not pw:
            pw = getpass.getpass("新密码（至少 8 位）：")
            if pw != getpass.getpass("再输入一次："):
                print("两次输入的密码不一样", file=sys.stderr)
                sys.exit(2)
        try:
            await store.update_user(u["id"], disabled=False, password=pw)
        except ValueError as e:
            print(str(e), file=sys.stderr)
            sys.exit(2)
        print(f"已重置 {u['username']} 的密码（账号已启用，旧的登录全部失效）")

    asyncio.run(go())


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hawflag", description="HawFlag：多 agent 协同 CTF 自动解题")
    p.add_argument("-c", "--config", default="config.yaml",
                   help="config.yaml 路径（兼容旧用法：存在且没给 --data 时使用）")
    p.add_argument("-v", "--verbose", action="store_true")
    common = argparse.ArgumentParser(add_help=False)
    # -v / -c 写在子命令后面也认（hawflag run -v）；SUPPRESS：没写时不覆盖子命令前面给的值
    common.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    common.add_argument("-c", "--config", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    common.add_argument("--data", default=None, help=f"数据目录（和网页共用；默认 {DEFAULT_DATA}）")
    common.add_argument("--workspace", default=None, help="比赛工作区 id（默认用网页上当前选中的）")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("serve", parents=[common], help="启动 Web 控制台（推荐，配置在页面上填）")
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--port", type=int, default=8899)
    sp.add_argument("--skill-dir", default="", help="额外的题型指南目录（同名题型优先于内置指南）")
    sp.add_argument("--no-login", action="store_true",
                    help="单人模式：不要求登录（默认必须登录，首次打开时设置管理员账号和密码）。仅建议本机临时使用")
    sp.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                    help="额外放行的 Host（远程访问时用的 IP/域名；可重复）。默认只放行 localhost/127.0.0.1/::1")

    sp = sub.add_parser("add", parents=[common], help="添加一道题")
    sp.add_argument("name")
    sp.add_argument("--description", "-d", default="")
    sp.add_argument("--desc-file", default="")
    sp.add_argument("--files", default="", help="附件目录")
    sp.add_argument("--remote", default="", help="host:port")
    sp.add_argument("--category", default="", help="题型（不填由分类模型判断）")

    sp = sub.add_parser("import-dir", parents=[common], help="把一个目录批量导入为多道题")
    sp.add_argument("dir")

    sp = sub.add_parser("import-platform", parents=[common], help="用网页里配置的平台连接拉题")
    sp.add_argument("conn", help="平台连接名称")
    sp.add_argument("--skip-solved", action="store_true", help="跳过已解出的题")

    sp = sub.add_parser("import-ctfd", parents=[common], help="从 CTFd 拉题（config.yaml 模式）")
    sp.add_argument("--skip-solved", action="store_true", help="跳过已解出的题")

    sub.add_parser("run", parents=[common], help="开始解题（数据目录模式下多模型、平台提交、推送等全部可用）")
    sub.add_parser("status", parents=[common], help="查看题目状态")
    sub.add_parser("flags", parents=[common], help="列出已解出的 flag")
    sub.add_parser("workspaces", parents=[common], help="列出比赛工作区")
    sp = sub.add_parser("reset-password", parents=[common],
                        help="重置控制台账号的密码（忘记管理员密码时在服务器上执行；不交互时用环境变量 HAWFLAG_NEW_PASSWORD）")
    sp.add_argument("username")
    return p


def main(argv=None):
    setup_console_utf8()   # Windows 控制台默认 GBK，打印 emoji/中文会报错
    args = build_parser().parse_args(argv)
    _setup_logging(args.verbose)

    # serve 自管事件循环
    if args.cmd == "serve":
        _cmd_serve(args)
        return
    if args.cmd == "reset-password":
        _cmd_reset_password(args)
        return

    handlers = {
        "add": _cmd_add, "import-dir": _cmd_import_dir, "import-platform": _cmd_import_platform,
        "import-ctfd": _cmd_import_ctfd, "run": _cmd_run, "status": _cmd_status, "flags": _cmd_flags,
        "workspaces": _cmd_workspaces,
    }

    async def go():
        ctx = _open_ctx(args)
        try:
            await handlers[args.cmd](ctx, args)
        finally:
            await ctx.bb.close()

    asyncio.run(go())


if __name__ == "__main__":
    main()
