"""页面视图路由:资产截图/图标 + xray 报告。"""
import json
import os
import socket
import time
from datetime import datetime

from flask import Response, render_template, request

from flowscan.utils import project_root

from ._common import login_required
from ._helpers import xray_load_findings


def _xray_listen_addr() -> str:
    """从 config.yaml 读取 xray 监听地址(config 驱动端口,免硬编码)。"""
    import yaml
    try:
        with open(os.path.join(project_root(), "config.yaml"), "r", encoding="utf-8") as f:
            cfg = yaml.safe_load(f) or {}
        addr = str(cfg.get("xray_listen_http_proxy", "") or "").strip()
        if addr:
            return addr
    except Exception:
        pass
    return "0.0.0.0:65502"


def _xray_runtime_state(redis=None) -> dict:
    """xray 运行时可观测状态:监听是否在、报告文件是否已生成、日志尾部、代理地址可达性提示。

    为什么需要:被动模式下 xray **只在产生第一条发现后才创建报告文件** ——
    没有文件时页面看起来像"坏了",实际是"还没有发现"。把这些状态摊开给用户看,
    就不用再猜是 docker/挂载/路径的问题。
    """
    state = {
        "addr": _xray_listen_addr(),
        "listening": False,
        "files": [],
        "log_path": "/tmp/xray.log",
        "log_tail": [],
        "log_mtime": "",
        "proxy_cfg": "",
        "warn": "",
    }
    host, _, port = state["addr"].rpartition(":")
    probe_host = "127.0.0.1" if host in ("", "0.0.0.0", "::", "*") else host
    try:
        with socket.create_connection((probe_host, int(port)), timeout=0.5):
            state["listening"] = True
    except Exception:
        state["listening"] = False
    # 报告文件(JSON/HTML 两条都可能存在)
    root = project_root()
    for rel in ("reports/xray_out.json", "reports/xray_out.html",
                "bin/xray/reports/xray_out.json"):
        full = os.path.join(root, *rel.split("/"))
        item = {"rel": rel, "exists": False, "size": 0, "mtime": ""}
        if os.path.isfile(full):
            try:
                item["exists"] = True
                item["size"] = os.path.getsize(full)
                item["mtime"] = datetime.fromtimestamp(
                    os.path.getmtime(full)).strftime("%Y-%m-%d %H:%M:%S")
            except OSError:
                pass
        state["files"].append(item)
    # 日志尾部(容器里 entrypoint 把 xray 输出重定向到 /tmp/xray.log)
    try:
        if os.path.isfile(state["log_path"]):
            state["log_mtime"] = datetime.fromtimestamp(
                os.path.getmtime(state["log_path"])).strftime("%Y-%m-%d %H:%M:%S")
            with open(state["log_path"], "r", encoding="utf-8", errors="replace") as f:
                state["log_tail"] = f.read().splitlines()[-12:]
    except OSError:
        pass
    # 代理配置 + "回环地址 + 远端 worker" 的经典坑
    import yaml
    try:
        with open(os.path.join(project_root(), "config.yaml"), "r", encoding="utf-8") as f:
            cfg = yaml.safe_load(f) or {}
        state["proxy_cfg"] = str(cfg.get("xray_remote_http_proxy") or "")
    except Exception:
        pass
    if state["proxy_cfg"]:
        phost = state["proxy_cfg"].split("//")[-1].split("/")[0].rpartition(":")[0]
        if phost in ("127.0.0.1", "localhost") and redis is not None:
            try:
                remote = []
                for nid in (redis.conn.smembers("fs3:nodes") or []):
                    info = redis.conn.hgetall("fs3:node:%s" % nid) or {}
                    h = info.get("host", "")
                    if isinstance(h, str) and h.startswith('"'):
                        h = h.strip('"')
                    if h and h != socket.gethostname():
                        remote.append(h)
                if remote:
                    state["warn"] = ("xray_remote_http_proxy 指向回环地址(%s),"
                                     "但已有远端 worker(%s) —— katana 在 worker 上会把代理"
                                     "连到它自己,流量进不了 xray。请改成主节点可达地址:"
                                     "http://<主节点IP>:%s"
                                     % (state["proxy_cfg"], ",".join(sorted(set(remote))[:3]),
                                        port or "65502"))
            except Exception:
                pass
    return state


def register(app):
    @app.route("/xray-report")
    @login_required
    def xray_report():
        report_path = os.path.join(project_root(), "reports", "xray_out.html")
        # 空文件/残留占位视为无报告，避免渲染一个空白 iframe
        html_exists = os.path.isfile(report_path) and os.path.getsize(report_path) > 0
        size = 0
        mtime = ""
        if html_exists:
            size = os.path.getsize(report_path)
            mtime = datetime.fromtimestamp(os.path.getmtime(report_path)).strftime("%Y-%m-%d %H:%M:%S")
        findings, xray_parse_failed = xray_load_findings()
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = f.get("severity", "info")
            if sev in sev_counts:
                sev_counts[sev] += 1
        tab = request.args.get("tab", "json" if findings else "html")
        if tab not in ("json", "html"):
            tab = "json" if findings else "html"
        try:
            _redis = app.config["get_redis"]()
        except Exception:
            _redis = None
        return render_template(
            "xray_report.html",
            html_exists=html_exists, size=size, mtime=mtime,
            findings=findings, sev_counts=sev_counts, tab=tab,
            xray_parse_failed=xray_parse_failed,
            xray_port=_xray_listen_addr(),
            xray_state=_xray_runtime_state(_redis),
        )

    @app.route("/xray-report/raw")
    @login_required
    def xray_report_raw():
        report_path = os.path.join(project_root(), "reports", "xray_out.html")
        if not os.path.isfile(report_path) or os.path.getsize(report_path) == 0:
            return Response(
                "<html><head><meta charset='utf-8'></head><body style='font-family:sans-serif;padding:2rem;'>"
                "<h2>尚未生成 xray 报告</h2>"
                "<p>xray 被动代理运行时会在 reports/ 目录生成 xray_out.html。</p>"
                "</body></html>",
                mimetype="text/html; charset=utf-8",
                status=404,
            )
        with open(report_path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
        return Response(content, mimetype="text/html; charset=utf-8")

    @app.route("/xray-report/json")
    @login_required
    def xray_report_json():
        """原始 xray JSON 报告(供前端/外部程序/下载)。"""
        from ._helpers import xray_json_paths
        for path in xray_json_paths():
            if os.path.isfile(path) and os.path.getsize(path) > 0:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read()
                return Response(content, mimetype="application/json; charset=utf-8")
        return Response(
            json.dumps({"ok": False, "error": "reports/xray_out.json 不存在"}, ensure_ascii=False),
            mimetype="application/json; charset=utf-8",
            status=404,
        )

    @app.route("/xray-report/findings")
    @login_required
    def xray_report_findings():
        """标准化 findings 列表 JSON(前端自动刷新/过滤用)。"""
        findings, xray_parse_failed = xray_load_findings()
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = f.get("severity", "info")
            if sev in sev_counts:
                sev_counts[sev] += 1
        return Response(
            json.dumps({"ok": True, "findings": findings, "sev_counts": sev_counts,
                        "parse_failed": xray_parse_failed},
                       ensure_ascii=False),
            mimetype="application/json; charset=utf-8",
        )

    @app.route("/screenshots")
    @login_required
    def screenshots():
        redis = app.config["get_redis"]()
        def read_image_events(event_type):
            fps = redis.conn.smembers(f"fs3:events:type:{event_type}") or []
            items = []
            for fp in sorted(fps):
                event = redis.get_event(fp)
                if not event:
                    continue
                try:
                    data = json.loads(event.get("value", "{}"))
                except Exception:
                    continue
                items.append({
                    "url": data.get("url", ""),
                    "path": data.get("path", ""),
                    "b64": data.get("b64", ""),
                    "mime": data.get("mime", "image/png"),
                    "created_at": event.get("created_at", ""),
                })
            items.sort(key=lambda s: s.get("created_at", ""), reverse=True)
            return items
        shots = read_image_events("SCREENSHOT")
        icons = read_image_events("ICON")
        tab = request.args.get("tab", "screenshot")
        if tab not in ("screenshot", "icon"):
            tab = "screenshot"
        return render_template("screenshots.html", shots=shots, icons=icons, tab=tab)
