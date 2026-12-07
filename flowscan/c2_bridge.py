"""C2 桥接 — 内嵌 pyexec-c2 server,向 FlowScan web 面板与 Agent 暴露操作接口。

参照 FlowScan/c2_server 目录下的 PyExec2 C2 server 代码(原 server/ 内容拍平副本)设计。
C2 server 以 headless 方式跑在后台线程(listener + cleanup + udp 心跳),web/agent 通过
Dispatcher.execute() 统一命令入口操作:列 beacon、看详情、下发 exec、收结果。

懒加载:首次调用 init_c2() 时才 import + 启动,失败不崩溃调用方。
"""

import importlib
import json
import re
import os
import sys
import threading
import time
from datetime import timezone

# C2 server 内部用 datetime.now()(服务器本地 naive 时间)记录时间戳,
# 直接 isoformat() 输出无时区信息,前端 new Date() 会按访问者浏览器本地时区解析,
# 服务器与访问页面电脑时区不同时,beacon 心跳/上线时间显示偏差(如服务器 UTC、
# 浏览器 +8 会差 8 小时)。统一转 UTC 并显式标注 Z,前端自动换算本地时间。
def _iso_utc(dt) -> str:
    """datetime → UTC ISO 字符串(YYYY-MM-DDTHH:MM:SSZ)。naive 按服务器本地时区解释后转 UTC。"""
    if dt is None:
        return ""
    try:
        if dt.tzinfo is None:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return str(dt)

_C2 = None          # PyExec2Server 单例
_C2_LOCK = threading.Lock()
_C2_INIT_ERROR = ""  # 初始化失败信息
_C2_PROJECT_ROOT = ""   # 最近一次 init_c2 的参数(restart 用)
_C2_CONFIG_FILE = "config.json"
_C2_MANUAL_STOP = False  # 用户手动停止标志:停止后各接口不再自动拉起(显式 start 才恢复)
_C2_FAIL_TS = 0.0        # 上次启动失败时刻(0=无);冷却期内不再重试
_C2_FAIL_COOLDOWN = 30.0  # 启动失败后的重试冷却(秒)


def c2_running() -> bool:
    """纯查询:C2 是否已初始化且运行中(不触发启动)。"""
    srv = _C2
    if srv is None:
        return False
    try:
        return bool(srv.running)
    except Exception:
        return False


def was_manual_stopped() -> bool:
    """用户是否手动停止过 C2(停止后各接口不自动拉起,需显式 start)。"""
    return _C2_MANUAL_STOP


def start_c2(project_root: str, config_file: str = "config.json") -> tuple:
    """显式启动 C2(清除手动停止标志后 init)。返回 (ok, message)。

    2026-09-28 修复:面板终端里执行 `exit` 会走引擎 on_exit=server.stop() 把 server
    停掉,但 `_C2` 仍指向那个**已停止的实例** —— 此时点「启动」,原先的 init_c2 会
    "已初始化直接返回",把这个死实例原样返回,于是面板报"已启动"却根本没在跑。
    现在:发现实例已非运行态就先丢弃它,让 init_c2 新建(顺带重新加载加密状态)。
    """
    global _C2, _C2_MANUAL_STOP, _C2_FAIL_TS
    _C2_MANUAL_STOP = False
    # 显式启动:清除失败冷却 —— 用户点「启动」就是要立刻再试一次,不能被 30s 冷却
    # 吞掉(此前 start_c2 → init_c2 撞冷却直接返回 None,面板显示的是上次的旧错误)
    _C2_FAIL_TS = 0.0
    stale = _C2 is not None and not c2_running()
    if stale:
        old, _C2 = _C2, None
        try:
            old.stop()              # 幂等收尾(已停则内部直接返回)
        except Exception:           # noqa: BLE001 - 旧实例收尾失败不阻塞重起
            pass
    srv = init_c2(project_root, config_file)
    if not srv:
        return False, _C2_INIT_ERROR or "C2 启动失败"
    return True, "C2 已启动(上次运行已结束,已重新拉起)" if stale else "C2 已启动"


def stop_c2() -> tuple:
    """显式停止 C2 server(headless 线程 stop,实例置 None)。返回 (ok, message)。"""
    global _C2, _C2_MANUAL_STOP
    with _C2_LOCK:
        old = _C2
        if old is not None:
            try:
                old.stop()
            except Exception as exc:
                return False, f"stop 失败: {exc}"
            _C2 = None
        _C2_MANUAL_STOP = True
    return True, "C2 已停止"


def init_c2(project_root: str, config_file: str = "config.json"):
    """懒加载初始化 C2 server。已初始化直接返回;失败记录错误并返回 None。

    手动停止后(_C2_MANUAL_STOP=True)不自动拉起——任何懒加载入口
    (面板 API / agent 工具)都会拿到 None,须显式 start_c2() 恢复。
    """
    global _C2, _C2_INIT_ERROR, _C2_PROJECT_ROOT, _C2_CONFIG_FILE, _C2_FAIL_TS
    if _C2 is not None and c2_running():
        return _C2
    if _C2 is not None:
        # 实例存在但已停止(如面板终端执行过 exit)→ 不能当可用实例返回,
        # 否则各懒加载接口会把"死实例"当活的用(2026-09-28)
        _C2_INIT_ERROR = "C2 已停止(上次运行已结束),请点「启动」重新拉起"
        return None
    if _C2_MANUAL_STOP:
        _C2_INIT_ERROR = "C2 已手动停止,请先在面板点「启动」"
        return None
    # 启动失败冷却:失败后 _C2_FAIL_COOLDOWN 秒内直接返回错误(不再重复 import/
    # 启动 + 等满 3s);冷却过后允许再试一次(2026-09-28)
    if _C2_FAIL_TS and time.time() - _C2_FAIL_TS < _C2_FAIL_COOLDOWN:
        return None
    with _C2_LOCK:
        if _C2 is not None and c2_running():
            return _C2
        if _C2 is not None:
            _C2_INIT_ERROR = "C2 已停止(上次运行已结束),请点「启动」重新拉起"
            return None
        if _C2_MANUAL_STOP:
            _C2_INIT_ERROR = "C2 已手动停止,请先在面板点「启动」"
            return None
        if _C2_FAIL_TS and time.time() - _C2_FAIL_TS < _C2_FAIL_COOLDOWN:
            return None
        _C2_PROJECT_ROOT = os.path.abspath(project_root)
        _C2_CONFIG_FILE = config_file
        project_root = _C2_PROJECT_ROOT
        if not os.path.isdir(project_root):
            _C2_INIT_ERROR = f"C2 项目根不存在: {project_root}"
            return None
        # c2_server 是拍平的 server 包(无 server/ 子目录层,server.py 内部用
        # `from server.xxx` 前缀导入)。把 project_root 目录注册为 `server` 包别名,
        # 使 server.py 内部导入与下方 from server.server import 都能解析。
        parent = os.path.dirname(project_root)
        if parent not in sys.path:
            sys.path.insert(0, parent)
        try:
            pkg_name = os.path.basename(project_root)
            sys.modules.setdefault("server", importlib.import_module(pkg_name))
            from server.server import PyExec2Server
            from server.core.config import load_config
        except Exception as exc:
            _C2_INIT_ERROR = f"C2 import 失败: {exc}"
            return None
        config_path = os.path.join(project_root, config_file)
        if not os.path.isfile(config_path):
            # 首次部署: 仓库不含运行时配置(.gitignore 排除), 用出厂默认值生成一份。
            # implant_key/client_key 保持空, 由 PyExec2Server 首次启动自动生成并写回,
            # 因此仓库里永远不需要携带任何真实密钥。
            try:
                from dataclasses import asdict as _asdict
                from server.core.config import ServerConfig as _SC
                with open(config_path, "w", encoding="utf-8") as _f:
                    json.dump(_asdict(_SC()), _f, ensure_ascii=False, indent=2)
            except Exception as exc:
                _C2_INIT_ERROR = f"C2 配置不存在且自动生成失败: {exc}"
                return None
        try:
            config = load_config(config_path)
            # 端口合并:config.yaml 的 c2.server_port / c2.client_port 优先覆盖(改外层配置免重建镜像)
            port_override = _server_port_from_flowscan_config()
            if port_override:
                config.server_port = port_override
            client_override = _client_port_from_flowscan_config()
            if client_override:
                config.client_port = client_override
            server = PyExec2Server(config, headless=True)
        except Exception as exc:
            _C2_INIT_ERROR = f"C2 server 初始化失败: {exc}"
            return None
        # 后台线程跑 start()(headless 循环阻塞在后台,listener/cleanup/udp 一并启动)
        t = threading.Thread(target=server.start, daemon=True, name="c2-server")
        t.start()
        # 等它真的进入运行态再登记为 _C2:否则"构造完成但线程还没跑到 start()"的
        # 窗口里,running 仍是 False —— 上面的"死实例"判定会误判为已停止(2026-09-28)
        for _ in range(60):
            if getattr(server, "running", False):
                break
            time.sleep(0.05)
        if not getattr(server, "running", False):
            _C2_INIT_ERROR = "C2 启动失败:未进入运行态(检查端口占用与 server.log)"
            _C2_FAIL_TS = time.time()
            try:
                server.stop()
            except Exception:           # noqa: BLE001 - 收尾
                pass
            return None
        _C2 = server
        _C2_FAIL_TS = 0.0
        return server


def get_c2():
    return _C2


def init_error() -> str:
    return _C2_INIT_ERROR


_FLOWSCAN_CONFIG_PATH = ""


def set_flowscan_config(config_path: str) -> None:
    """记录 FlowScan config.yaml 路径,供 agent 工具从 config 读 c2 段。"""
    global _FLOWSCAN_CONFIG_PATH
    _FLOWSCAN_CONFIG_PATH = config_path


def init_from_flowscan_config():
    """用 FlowScan config.yaml 的 c2 段懒加载 C2。未启用返回 None。"""
    if not _FLOWSCAN_CONFIG_PATH:
        return None
    import yaml
    try:
        with open(_FLOWSCAN_CONFIG_PATH, encoding="utf-8") as f:
            cfg = yaml.safe_load(f).get("c2", {}) or {}
    except Exception:
        return None
    if not cfg.get("enabled", False):
        return None
    return init_c2(str(cfg.get("project_root", "")), str(cfg.get("config_file", "config.json")))


def _server_port_from_flowscan_config():
    """从 FlowScan config.yaml 的 c2.server_port 读 implant 监听端口(可选,优先覆盖 config.json)。"""
    if not _FLOWSCAN_CONFIG_PATH:
        return None
    import yaml
    try:
        with open(_FLOWSCAN_CONFIG_PATH, encoding="utf-8") as f:
            v = (yaml.safe_load(f).get("c2", {}) or {}).get("server_port")
        return int(v) if v else None
    except Exception:
        return None


def _client_port_from_flowscan_config():
    """从 FlowScan config.yaml 的 c2.client_port 读 client 监听端口(可选,优先覆盖 config.json)。"""
    if not _FLOWSCAN_CONFIG_PATH:
        return None
    import yaml
    try:
        with open(_FLOWSCAN_CONFIG_PATH, encoding="utf-8") as f:
            v = (yaml.safe_load(f).get("c2", {}) or {}).get("client_port")
        return int(v) if v else None
    except Exception:
        return None


def _beacon_dict(rec) -> dict:
    return {
        "client_id": rec.client_id,
        "sys_user": rec.sys_user or "",
        "sys_os": rec.sys_os or "",
        "sys_platform": rec.sys_platform or "",
        # 最近一次下载失败原因(面板详情直接显示,不用翻日志)
        "dl_error": getattr(rec, "dl_error", "") or "",
        "ul_error": getattr(rec, "ul_error", "") or "",
        "tags": list(getattr(rec, "tags", []) or []),
        "via": getattr(rec, "via", "") or "直连",
        "is_fork": bool(getattr(rec, "is_fork", False)),
        "is_shell": bool(getattr(rec, "is_shell", False)),
        "is_client": bool(rec.is_client),
        "first_seen": _iso_utc(rec.first_seen),
        "last_seen": _iso_utc(rec.last_seen),
        "result_count": len(rec.results),
        "running_tasks": list(getattr(rec, "running_tasks", []) or []),
    }


def list_beacons() -> list:
    """列出所有 beacon(排除 client 通道连接)。"""
    server = get_c2()
    if not server:
        return []
    with _C2_LOCK:
        return [_beacon_dict(r) for r in server._mgr.list_clients() if not r.is_client]


def get_beacon(client_id: str):
    """返回 beacon 详情 + 最近结果。"""
    server = get_c2()
    if not server:
        return None
    with _C2_LOCK:
        rec = server._mgr.get_client(client_id)
        if not rec:
            return None
        d = _beacon_dict(rec)
        d["results"] = [
            {
                "task_id": r.task_id,
                "output": r.output or "",
                "error": r.error or "",
                "received_at": _iso_utc(r.received_at),
            }
            for r in list(rec.results)[-20:]
        ]
        d["pending_count"] = server._tq.pending_count(client_id)
        return d


def execute(line: str) -> str:
    """执行一行 C2 命令文本(show/use/exec/result/...),返回输出。"""
    server = get_c2()
    if not server:
        return f"[!] C2 未启动: {_C2_INIT_ERROR or '未初始化'}"
    with _C2_LOCK:
        return server._dispatcher.execute(line)


def select_beacon(client_id: str):
    """把前端选中的 beacon 同步到后端 Dispatcher(等价于终端 use <bid>)。

    走命令 handler,自动校验 beacon 存在(current_beacon 生效),
    之后终端里 exec/result 等不带 <bid> 的命令直接作用于该 beacon。
    """
    server = get_c2()
    if not server:
        return False, "C2 未启动"
    client_id = str(client_id or "").strip()
    if not client_id:
        return False, "client_id 为空"
    with _C2_LOCK:
        out = server._dispatcher.execute(f"use {client_id}")
    ok = out.startswith("[*]")
    return ok, out


def get_current_beacon() -> str:
    """当前选中 beacon ID(Dispatcher.current_beacon)。"""
    server = get_c2()
    if not server:
        return ""
    try:
        with _C2_LOCK:
            return str(getattr(server._dispatcher, "current_beacon", "") or "")
    except Exception:
        return ""  # server 对象不完整(中间态/stop 后)时审计等调用方不崩


# ── 模块管理(植入模块 modules/ + server 模块 s_modules/) ──

def list_modules() -> list:
    """列出植入模块摘要 [{name, desc, type, params/steps}]。"""
    server = get_c2()
    if not server:
        return []
    with _C2_LOCK:
        return server._dispatcher.modules.list_modules()


def list_smodules() -> list:
    """列出 server 端模块摘要。"""
    server = get_c2()
    if not server:
        return []
    with _C2_LOCK:
        return server._dispatcher.smods.list_modules()


def get_module(name: str):
    """获取模块完整元数据(desc/params/result_processor/code/funcs/steps)。"""
    server = get_c2()
    if not server:
        return None
    with _C2_LOCK:
        return server._dispatcher.modules.get_module(name)


def build_module_task(name: str, args: list, platform: str = ""):
    """dry-run 构建模块下发代码(不实际执行)。返回 (ok, code_or_error)。"""
    server = get_c2()
    if not server:
        return False, "C2 未启动"
    with _C2_LOCK:
        try:
            task = server._dispatcher.build_task(name, list(args or []), platform=platform)
            if task is None:
                # 区分 server 模块(存在于 s_modules,但不支持 dry-run 构建)与真正不存在
                try:
                    smod_names = {m.get("name") for m in server._dispatcher.smods.list_modules()
                                  if isinstance(m, dict)}
                except Exception:
                    smod_names = set()
                if name in smod_names:
                    return False, (f"模块 {name} 是 server 模块, 不支持 dry-run 构建"
                                   f"(dry-run 仅用于植入物模块)")
                return False, f"模块 {name} 不存在"
            return True, task.code
        except Exception as exc:
            return False, str(exc)


def exec_module_to_beacon(client_id: str, name: str, args: list):
    """按 beacon 平台构建模块任务并下发。返回 (ok, message)。"""
    ok, task, msg = exec_module_task(client_id, name, args)
    return ok, msg


def exec_module_task(client_id: str, name: str, args: list):
    """按 beacon 平台构建模块任务并下发,同时返回 Task 对象(结果追踪用)。

    返回 (ok, task, message):task 为 Task 或 None(供调用方按 task_id
    精确匹配回传结果——结果计数基准在多任务并发/结果窗口滑动时会错认)。
    """
    server = get_c2()
    if not server:
        return False, None, "C2 未启动"
    client_id = str(client_id or "").strip()
    with _C2_LOCK:
        rec = server._mgr.get_client(client_id)
        if not rec:
            return False, None, f"beacon 不存在: {client_id or '(空)'}"
        try:
            task = server._dispatcher.build_task_for(client_id, name, list(args or []))
            if task is None:
                return False, None, f"模块 {name} 不存在"
            msg = server._dispatcher.push_task(client_id, task)
            return True, task, msg
        except ValueError as exc:
            return False, None, str(exc)
        except Exception as exc:
            return False, None, str(exc)


def _modules_dir() -> str:
    """植入模块目录绝对路径。"""
    server = get_c2()
    cfg = server._dispatcher.config
    base = getattr(cfg, "base_dir", "") or os.path.dirname(getattr(cfg, "config_path", "") or ".")
    return os.path.join(base, getattr(cfg, "modules_dir", "modules"))


def add_module(filename: str, content: str):
    """写入模块文件到 modules/ 目录并热加载。返回 (ok, message)。"""
    server = get_c2()
    if not server:
        return False, "C2 未启动"
    filename = os.path.basename(str(filename or "").strip())
    if not (filename.endswith(".py") or filename.endswith(".json")):
        return False, "只允许 .py 或 .json 模块文件"
    if not content or not content.strip():
        return False, "模块内容为空"
    try:
        compile(content, filename, "exec") if filename.endswith(".py") else json.loads(content)
    except Exception as exc:
        return False, f"模块内容校验失败: {exc}"
    with _C2_LOCK:
        path = os.path.join(_modules_dir(), filename)
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
        except OSError as exc:
            return False, f"写入失败: {exc}"
        server._dispatcher.modules.reload()
        return True, f"模块 {filename} 已写入并热加载"


def delete_module(filename: str):
    """删除模块文件并热加载。返回 (ok, message)。"""
    server = get_c2()
    if not server:
        return False, "C2 未启动"
    filename = os.path.basename(str(filename or "").strip())
    if not (filename.endswith(".py") or filename.endswith(".json")):
        return False, "只允许删除 .py 或 .json 模块文件"
    if filename == "__init__.py":
        return False, "不允许删除 __init__.py"
    with _C2_LOCK:
        path = os.path.join(_modules_dir(), filename)
        if not os.path.isfile(path):
            return False, f"模块 {filename} 不存在"
        try:
            os.remove(path)
        except OSError as exc:
            return False, f"删除失败: {exc}"
        server._dispatcher.modules.reload()
        return True, f"模块 {filename} 已删除并热生效"


def get_smodule(name: str):
    """获取 server 端模块完整元数据(含 code 源码全文)。不存在返回 None。"""
    server = get_c2()
    if not server:
        return None
    with _C2_LOCK:
        return server._dispatcher.smods.get_module(name)


def save_smodule(name: str, content: str):
    """保存 server 端模块源码到 s_modules/<name>.py 并热生效(每次运行
    重新加载,改文件立即生效)。返回 (ok, message)。"""
    server = get_c2()
    if not server:
        return False, "C2 未启动"
    name = os.path.basename(str(name or "").strip())
    if name.endswith(".py"):
        name = name[:-3]
    if not name or name in ("__init__", "server_module_loader"):
        return False, "非法模块名"
    if not content or not content.strip():
        return False, "源码为空"
    try:
        compile(content, name + ".py", "exec")
    except Exception as exc:
        return False, f"源码编译失败: {exc}"
    with _C2_LOCK:
        smods = server._dispatcher.smods
        d = str(getattr(smods, "_dir", ""))
        if not d or not os.path.isdir(d):
            return False, f"s_modules 目录不存在: {d}"
        path = os.path.join(d, name + ".py")
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
        except OSError as exc:
            return False, f"写入失败: {exc}"
        return True, f"server 模块 {name}.py 已保存(运行即热生效)"


def list_module_files() -> list:
    """列出模块目录下的全部模块文件（删除管理用，返回文件名）。"""
    server = get_c2()
    if not server:
        return []
    d = _modules_dir()
    if not os.path.isdir(d):
        return []
    out = []
    for fn in sorted(os.listdir(d)):
        if fn.endswith((".py", ".json")):
            out.append({"filename": fn, "name": os.path.splitext(fn)[0]})
    return out


def list_commands() -> list:
    """内置命令名列表（终端 Tab 补全用）。"""
    server = get_c2()
    if not server:
        return []
    with _C2_LOCK:
        try:
            return list(server._dispatcher.command_names())
        except Exception:
            return []


def push_raw(client_id: str, code: str):
    """把原始 Python 代码作为任务下发到 beacon。返回 (ok, message)。

    下发前剥离全部 # 注释(tokenize 安全,字符串内容与 docstring 不受影响),
    与模块下发(module_loader.build_task)行为一致——载荷端只收到可执行代码。
    """
    server = get_c2()
    if not server:
        return False, "C2 未启动"
    client_id = str(client_id or "").strip()
    code = (code or "").strip()
    if not client_id:
        return False, "client_id 为空"
    if not code:
        return False, "代码为空"
    from server.core.pycode import strip_py_comments
    if not strip_py_comments(code).strip():
        return False, "剥离注释后代码为空"
    with _C2_LOCK:
        rec = server._mgr.get_client(client_id)
        if not rec:
            return False, f"beacon 不存在: {client_id}"
        from server.task_queue import Task
        task = Task(code=code)
        msg = server._dispatcher.push_task(client_id, task)
    return msg.startswith("[+]"), msg


def get_auto_commands() -> list:
    """读取 C2 首次上线自动下发命令列表。"""
    server = get_c2()
    if not server:
        return []
    with _C2_LOCK:
        return list(getattr(server._config, "auto_commands", []) or [])


def set_auto_commands(commands: list):
    """更新 C2 auto_commands（内存 + 写回 config.json）。返回 (ok, message)。"""
    server = get_c2()
    if not server:
        return False, "C2 未启动"
    if not isinstance(commands, list):
        return False, "commands 必须是列表"
    norm = [str(c).strip() for c in commands if str(c).strip()]
    with _C2_LOCK:
        server._config.auto_commands = norm
        cfg_path = getattr(server._config, "config_path", "") or os.path.join(
            getattr(server._config, "base_dir", "") or "", "config.json")
        if cfg_path and os.path.isfile(cfg_path):
            try:
                with open(cfg_path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                raw["auto_commands"] = norm
                _atomic_save_json(cfg_path, raw)  # 原子写(防与 console 并发写撞半截)
            except Exception as exc:
                return False, f"写回 config.json 失败: {exc}"
        else:
            return False, f"config.json 不存在: {cfg_path}"
    return True, f"auto_commands 已更新（{len(norm)} 条），新 beacon 首次上线生效"


# ══════════ 2026-08 C2 工作台增强：状态 / 任务 / 部署 / 通道 / 重启 ══════════

def _config_path_of(server) -> str:
    """server 的 config.json 绝对路径。"""
    path = getattr(getattr(server, "_config", None), "config_path", "") or ""
    if not path:
        base = getattr(getattr(server, "_config", None), "base_dir", "") or _C2_PROJECT_ROOT
        path = os.path.join(base or "", "config.json")
    return os.path.abspath(path)


def _atomic_save_json(path: str, raw: dict) -> None:
    """原子写 json(2026-09-04 B15): 临时文件 + os.replace——防与 server
    console(stage/reload/keygen)并发写 config.json 撞出半截 JSON。"""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(raw, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def get_stage2() -> str:
    """当前二阶段载荷源码(明文); 未设置返回空串。"""
    server = get_c2()
    if not server:
        # C2 停止时读 config.json 落盘值(此前恒返空, 界面看不到已设的
        # stage_code——2026-09-04 B15)
        path = ""
        if _C2_PROJECT_ROOT:
            cand = os.path.join(_C2_PROJECT_ROOT,
                                str(_C2_CONFIG_FILE or "config.json"))
            if os.path.isfile(cand):
                path = cand
        if not path:
            return ""
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            return str(raw.get("stage_code", "") or "")
        except (OSError, ValueError):
            return ""
    with _C2_LOCK:
        return getattr(server._config, "stage_code", "") or ""


def set_stage2(code: str) -> dict:
    """保存二阶段载荷: 更新运行中 config + 持久化 config.json(stage_code)。

    保存后新 beacon 首次回连即收到该载荷(init 任务 exec), 立即生效无需 reload。
    """
    server = get_c2()
    if not server:
        return {"ok": False, "error": _C2_INIT_ERROR or "C2 未启动"}
    code = str(code or "")
    if len(code) > 400000:
        return {"ok": False, "error": "二阶段载荷过大(超过 400KB)"}
    with _C2_LOCK:
        server._config.stage_code = code
        path = _config_path_of(server)
        if path:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                raw["stage_code"] = code
                _atomic_save_json(path, raw)
            except (OSError, ValueError) as e:
                return {"ok": False,
                        "error": f"config.json 持久化失败: {e}(运行中已生效, 重启后丢失)"}
        return {"ok": True,
                "message": f"二阶段载荷已保存({len(code)} 字节); "
                           f"新 beacon 首次回连下发"}


def status_detail() -> dict:
    """服务器状态详情:监听端口/密钥指纹/通道/队列水位。"""
    server = get_c2()
    if not server:
        return {"ok": False, "error": _C2_INIT_ERROR or "C2 未启动"}
    with _C2_LOCK:
        cfg = server._config
        key_implant = bytes.fromhex(cfg.implant_key) if len(cfg.implant_key) == 64 else b""
        beacons = [r for r in server._mgr.list_clients() if not r.is_client]
        # 监听器绑定失败明细(role → 错误文本)
        listener_errs = dict(getattr(getattr(server, "_listener", None), "errors", {}) or {})
        total_pending = 0
        for r in beacons:
            total_pending += server._tq.pending_count(r.client_id)
        return {
            "ok": True,
            "running": server.running,
            "config": {
                "server_host": cfg.server_host,
                "server_port": cfg.server_port,
                "client_port": cfg.client_port,
                "client_tls": bool(getattr(cfg, "client_tls", False)),
                "beacon_expire_seconds": cfg.beacon_expire_seconds,
                "max_tasks_per_client": cfg.max_tasks_per_client,
                "max_results_per_beacon": cfg.max_results_per_beacon,
                "auto_commands": list(getattr(cfg, "auto_commands", []) or []),
            },
            "implant_key_fp": key_implant.hex()[:8] + "…" + key_implant.hex()[-8:] if key_implant else "",
            "client_key_ready": bool(getattr(server, "_key_client", b"")),
            # 端口绑定失败信息（2026-09-15）:bind 失败时面板能看到具体原因,
            # 不再出现「显示已启动但根本没在听」
            "listener_error": getattr(server, "listener_error", "") or "",
            "listeners": {
                # enabled = 端口 > 0(端口 0 = 关闭该通道,2026-09-04)
                "beacon": {"enabled": cfg.server_port > 0, "port": cfg.server_port,
                           "error": listener_errs.get("beacon", "")},
                "client": {"enabled": cfg.client_port > 0, "port": cfg.client_port,
                           "ready": bool(getattr(server, "_key_client", b"")),
                           "error": listener_errs.get("client", "")},
            },
            "counts": {
                "beacons": len(beacons),
                "total_pending": total_pending,
                "max_connections": cfg.max_connections,
            },
        }


def generate_client_key():
    """一键生成 client_key(s_exec keygen)。返回 (ok, message)。

    keygen 模块只写 config.json;运行中 server 的 _key_client 在 __init__
    时注入、不重启不更新——不重启则 client 通道仍用旧(空)密钥,状态栏
    一直显示"未生成",远程模式用新 key 连 client 端口必然握手失败。
    故生成成功后自动 restart C2 立即生效(beacon 短暂掉线自动重连)。
    """
    server = get_c2()
    if not server:
        return False, _C2_INIT_ERROR or "C2 未启动"
    with _C2_LOCK:
        try:
            out = server._dispatcher.execute("s_exec keygen")
        except Exception as exc:
            return False, str(exc)
    try:
        parsed = json.loads(out) if str(out).strip().startswith("{") else {}
    except Exception:
        parsed = {}
    if parsed.get("status") != "ok":
        msg = parsed.get("message") if parsed else str(out)
        return False, msg or "keygen 失败"
    ok, rmsg = restart_c2()
    if not ok:
        return False, f"keygen 成功但 C2 重启失败: {rmsg}"
    return True, "client_key 已生成, C2 已重启生效(beacon 将自动重连)"


def beacon_detail(client_id: str) -> dict:
    """beacon 详情:注册信息 + 待办任务 + 最近结果(全量字段)。"""
    server = get_c2()
    if not server:
        return {"ok": False, "error": _C2_INIT_ERROR or "C2 未启动"}
    with _C2_LOCK:
        rec = server._mgr.get_client(client_id)
        if not rec:
            return {"ok": False, "error": "beacon not found"}
        d = _beacon_dict(rec)
        d["results"] = [
            {
                "task_id": r.task_id,
                "output": r.output or "",
                "error": r.error or "",
                "received_at": _iso_utc(r.received_at),
            }
            for r in list(rec.results)[-50:]
        ]
        d["pending_count"] = server._tq.pending_count(client_id)
        # 已在锁内,直接调无锁内部实现(避免 task_list 再次 acquire 死锁)
        d["tasks"] = _task_list_unlocked(server, client_id)
        # 3A(2026-09-28):"已下发但结果未回收"的任务 —— 含 server 重启前下发的。
        # 重启恢复后这些任务不在队列里(已下发),也没有结果;列出来避免静默消失。
        d["in_flight"] = _in_flight_unlocked(server, client_id)
        return {"ok": True, "beacon": d}


def _in_flight_unlocked(server, client_id: str) -> list:
    """该 beacon 的"已下发未回收"任务快照(须已持 _C2_LOCK)。"""
    reg = getattr(getattr(server, "_mgr", None), "_inflight", None) \
        or getattr(server, "_inflight", None)
    if reg is None:
        return []
    try:
        snap = reg.snapshot()
    except Exception:
        return []
    return [{"task_id": tid, "result_processor": v.get("result_processor", ""),
             "proc_arg": v.get("proc_arg", "")}
            for tid, v in sorted(snap.items()) if v.get("client_id") == client_id]


_B64_RUN = re.compile(r"[A-Za-z0-9+/]{512,}={0,2}")


def _task_code_view(code: str) -> dict:
    """任务代码的展示视图 —— 含 base64 大块时只给摘要。

    2026-09-28:D(用户要求)upload 等任务的代码里带整块 base64(可分块 240KB),
    原样发给浏览器会在待办任务列表/编辑框里刷屏。含二进制载荷时:
      返回 code=""(不外发原文) + binary=True + code_preview 里把 base64 段替换成
      "<N 字符 base64 已省略>", 前端据此提示"该任务含二进制载荷"。
    """
    text = str(code or "")
    m = _B64_RUN.search(text)
    if m:
        masked = text[:m.start()] + f"<{len(m.group(0))} 字符 base64 已省略>" + text[m.end():]
        return {"code": "", "code_preview": masked[:200], "binary": True}
    return {"code": text, "code_preview": text[:120], "binary": False}


def _task_list_unlocked(server, client_id: str, limit: int = 50) -> list:
    """task_list 的无锁内部实现(调用方须已持有 _C2_LOCK)。"""
    q = getattr(server._tq, "_queues", {}).get(client_id)
    if not q:
        return []
    items = []
    for task in list(q)[:limit]:
        view = _task_code_view(task.code)
        items.append({
            "task_id": task.task_id,
            "created_at": _iso_utc(task.created_at),
            "is_init": bool(getattr(task, "is_init", False)),
            "result_processor": task.result_processor or "",
            "code": view["code"],                    # 完整代码(编辑用;二进制任务不外发)
            "code_preview": view["code_preview"],
            "binary": view["binary"],                # 含 base64 大块 → 前端提示
        })
    return items


def task_update(client_id: str, task_id: str, code: str = "") -> dict:
    """修改 beacon 待办任务代码(队列中任务未下发时)。"""
    server = get_c2()
    if not server:
        return {"ok": False, "error": _C2_INIT_ERROR or "C2 未启动"}
    if not code or not str(code).strip():
        return {"ok": False, "error": "code 不能为空"}
    with _C2_LOCK:
        try:
            tq = server._tq
        except AttributeError:
            return {"ok": False, "error": "server 无任务队列"}
        ok = tq.update_task(client_id, task_id, code=str(code))
    return {"ok": ok, "error": "" if ok else "任务不存在或已下发"}


def task_delete(client_id: str, task_id: str) -> dict:
    """删除 beacon 待办任务(队列中任务未下发时)。"""
    server = get_c2()
    if not server:
        return {"ok": False, "error": _C2_INIT_ERROR or "C2 未启动"}
    with _C2_LOCK:
        try:
            tq = server._tq
        except AttributeError:
            return {"ok": False, "error": "server 无任务队列"}
        ok = tq.delete_task(client_id, task_id)
    return {"ok": ok, "error": "" if ok else "任务不存在或已下发"}


def task_list(client_id: str, limit: int = 50) -> list:
    """beacon 的待办任务快照(零侵入读 TaskQueue._queues)。"""
    server = get_c2()
    if not server:
        return []
    with _C2_LOCK:
        return _task_list_unlocked(server, client_id, limit)


def build_deploy(host: str, port: int, interval: int = 60, jitter: float = 0.2,
                 single: bool = False) -> dict:
    """一键部署生成:调 build server 模块,返回 {ok, deploy, key_fp, note}。

    single=True → 单段(一条命令内嵌完整植入物,不设二阶段);
    默认分段(第一段引导 + stage_code 第二段首连下发)。
    """
    server = get_c2()
    if not server:
        return {"ok": False, "error": _C2_INIT_ERROR or "C2 未启动"}
    with _C2_LOCK:
        try:
            # run_structured: 原样取 build 模块 dict 结果(SModuleLoader.run
            # 会把 dict JSON 序列化成文本,deploy 段还被移出,结构化消费方
            # 无法还原——2026-09-04 修复)
            res = server._smods.run_structured(
                "build", [str(host), str(port), "", str(interval), str(jitter),
                          "", "1" if single else ""])
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    if not isinstance(res, dict) or res.get("status") != "ok":
        msg = res.get("message") if isinstance(res, dict) else str(res)
        return {"ok": False, "error": msg or "build 失败"}
    key = str(res.get("key", "") or "")
    key_fp = f"{key[:8]}…{key[-8:]}" if len(key) == 64 else ""
    files = res.get("files") or {}
    cmd_file = files.get("command") or ""
    return {
        "ok": True,
        "deploy": res.get("deploy", ""),
        "mode": res.get("mode", ""),
        "key_fp": key_fp,
        "note": res.get("stage2", ""),
        "file": cmd_file,
    }


def export_events(client_id: str = "", limit: int = 2000) -> list:
    """从 events.jsonl 导出事件(可按 beacon 过滤)。"""
    server = get_c2()
    if not server:
        return []
    with _C2_LOCK:
        event_file = getattr(server._config, "event_file", "events.jsonl")
        if not os.path.isabs(event_file):
            event_file = os.path.join(getattr(server._config, "base_dir", "") or "", event_file)
    events = []
    try:
        with open(event_file, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                bid = ev.get("client_id") or ev.get("bid") or ""
                if client_id and bid != client_id:
                    continue
                events.append(ev)
                if len(events) >= limit:
                    break
    except OSError as exc:
        return [{"error": f"events.jsonl 读取失败: {exc}"}]
    return events


def update_listener_config(updates: dict) -> tuple:
    """更新 config.json 的监听/密钥配置(写回磁盘;server 侧生效需 restart)。

    端口 0 = 关闭该通道(server 已实现:validate 放行 0,启动时端口 0 不 bind
    ——2026-09-04 修复);端口越界/非数字直接报错,不再静默忽略。
    interval/jitter 非 ServerConfig 字段(写盘被 load_config 忽略的死配置),
    已从白名单移除——回连节奏请在部署生成时指定或对在线 beacon 用
    set_interval 模块(2026-09-04)。
    """
    server = get_c2()
    if not server:
        return False, _C2_INIT_ERROR or "C2 未启动"
    cfg_path = _config_path_of(server)
    allowed = {"server_host", "server_port", "client_port", "client_tls",
               "beacon_expire_seconds",
               "max_tasks_per_client", "max_results_per_beacon"}
    port_keys = {"server_port", "client_port"}
    with _C2_LOCK:
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except OSError as exc:
            return False, f"config.json 读取失败: {exc}"
        changed = []
        for k, v in (updates or {}).items():
            if k not in allowed:
                continue
            try:
                if isinstance(v, str) and v.strip() == "":
                    v = 0 if k in port_keys else v
                if k == "client_tls":
                    # 字符串布尔兜底(bool("false") == True 陷阱)
                    if isinstance(v, str):
                        v = v.strip().lower() in ("1", "true", "yes", "on")
                    else:
                        v = bool(v)
                elif k in port_keys:
                    v = int(v)
                    if not (0 <= v <= 65535):
                        return False, f"{k}: 端口须在 0-65535(0=关闭该通道),收到 {v!r}"
                elif k in ("beacon_expire_seconds",
                           "max_tasks_per_client", "max_results_per_beacon"):
                    v = int(v)
            except (TypeError, ValueError):
                if k in port_keys:
                    return False, f"{k}: 端口须为数字(0=关闭该通道),收到 {v!r}"
                continue
            if raw.get(k) != v:
                raw[k] = v
                changed.append(k)
        if not changed:
            return True, "无变更(配置已一致)"
        _atomic_save_json(cfg_path, raw)
        return True, f"已写入 config.json: {', '.join(changed)}（重启 C2 生效）"


def restart_c2() -> tuple:
    """重启 C2 server(headless 线程 stop → 重新 init)。返回 (ok, message)。"""
    global _C2, _C2_MANUAL_STOP
    with _C2_LOCK:
        old = _C2
        if old is not None:
            try:
                old.stop()
            except Exception as exc:
                return False, f"stop 失败: {exc}"
            _C2 = None
        _C2_MANUAL_STOP = False   # 重启=重新拉起,清除手动停止标志
    if not _C2_PROJECT_ROOT:
        return False, "未初始化过 C2,无法重启"
    srv = init_c2(_C2_PROJECT_ROOT, _C2_CONFIG_FILE)
    if not srv:
        return False, f"重启失败: {_C2_INIT_ERROR}"
    return True, "C2 已重启(beacon 将自动重连)"
