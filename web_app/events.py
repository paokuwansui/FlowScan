"""事件管理路由:事件列表 / 注入 / 删除 / 清空 / 快照,以及黑名单 / 白名单 API。"""
import json

from flask import flash, jsonify, redirect, render_template, request, url_for

from flowscan.filter import (
    add_redis_rule,
    add_redis_whitelist_rule,
    add_rules_bulk,
    delete_redis_rule,
    delete_redis_whitelist_rule,
    get_file_rules,
    get_redis_rules,
    get_redis_whitelist_rules,
    reload_file_rules,
    test_file_rules,
    test_redis_rules,
    test_redis_whitelist,
)
from flowscan.redis_store import FlowScanRedis

from ._common import login_required
from ._helpers import (
    _clear_all_events,
    _count_events,
    _event_types,
    _full_export,
    _full_import,
    _list_events,
    _match_event_fps,
    _parse_event_line,
    _remove_event,
    _remove_targets,
    _search_events,
)


def register(app):
    def _page(search_val: str = "", tab: str = "events", **extra):
        """渲染事件管理页(搜索/类型/统计);extra 透传模板(如正则批量移除的预览结果)。"""
        redis = app.config["get_redis"]()
        event_types = _event_types(redis)
        total_events = _count_events(redis)
        events_list = []
        search_window = 0      # 0 = 全量(不再按 1000 条窗口截断)
        search_scan = None
        if search_val:
            # 全量扫描(全部类型),命中数/扫描条数/耗时回显给用户;
            # 页内只展示前 200 条,更多请到「事件查询」页分页看(那边也是全量)。
            res = _search_events(redis, search_val, need_total=True)
            search_scan = res
            events_list = [
                {"fingerprint": it["fp"], "event_type": it["type"], "value": it["value"],
                 "source_tool": it["source"], "created_at": it["time"],
                 "priority": it.get("priority", 50)}
                for it in res["items"][:200]
            ]
        ctx = dict(events=events_list, event_types=event_types,
                   total_events=total_events, search_val=search_val,
                   search_window=search_window, search_scan=search_scan,
                   tab=tab, pattern_preview=None)
        ctx.update(extra)
        return render_template("events.html", **ctx)

    @app.route("/events")
    @login_required
    def events():
        return _page(request.args.get("search_val", "").strip(),
                     request.args.get("tab", "events"))

    @app.route("/events/inject", methods=["POST"])
    @login_required
    def events_inject():
        raw = request.form.get("events_batch", "").strip()
        if not raw:
            flash("事件内容不能为空", "error")
            return redirect(url_for("events"))
        redis = app.config["get_redis"]()
        # 网页手工注入的任务默认优先级 200(高于插件产出的 40~95): 人工指派的活先跑
        priority = request.form.get("priority", "").strip()
        try:
            priority = max(0, min(1000, int(priority))) if priority else 200
        except ValueError:
            flash("优先级必须是 0~1000 的整数,已按默认 200 处理", "warning")
            priority = 200
        added = skipped = 0
        for line in [item.strip() for item in raw.splitlines() if item.strip()]:
            parsed = _parse_event_line(line)
            if not parsed:
                skipped += 1
                continue
            event_type, value = parsed
            before = redis.conn.sismember("fs3:event:set", FlowScanRedis.fingerprint(event_type, value))
            fp = redis.push_event(event_type, value, source_tool="web_manual",
                                  priority=priority)
            if fp and not before:
                added += 1
            else:
                skipped += 1
        message = f"成功注入 {added} 个事件(优先级 {priority})"
        if skipped:
            message += f"，{skipped} 个已存在/无效"
        flash(message, "success" if added else "warning")
        return redirect(url_for("events"))

    @app.route("/events/remove", methods=["POST"])
    @login_required
    def events_remove():
        raw = request.form.get("fingerprints", "").strip()
        if not raw:
            flash("事件内容不能为空", "error")
            return redirect(url_for("events"))
        # 未勾选时浏览器不提交该字段 → 只有显式提交 "1" 才级联(此前兜底 "1" 导致
        # 取消勾选仍删子事件,2026-09-28 修复)
        cascade = request.form.get("cascade") == "1"
        redis = app.config["get_redis"]()
        total = 0
        for line in [item.strip() for item in raw.replace(",", "\n").splitlines() if item.strip()]:
            # 每行可解析出多个目标:显式 [类型]/大写前缀 → 单条指纹;
            # 纯值(无类型前缀)→ 匹配所有事件类型中值相等的全部事件
            for fp in _remove_targets(redis, line):
                total += _remove_event(redis, fp, remove_children=cascade)
        suffix = "（含子事件）" if cascade else ""
        flash(f"已移除 {total} 个事件{suffix}", "success")
        return redirect(url_for("events"))

    @app.route("/events/remove-by-pattern", methods=["POST"])
    @login_required
    def events_remove_by_pattern():
        """按「事件类型 + 值/正则」批量移除事件。

        表单字段: event_type(空/* = 全部类型)、pattern(可多行,一行一个)、
        use_regex=1 表示 pattern 按正则(re.search, 忽略大小写)解释,
        否则按整值精确匹配; preview=1 时只统计不删除; cascade=1 连带子事件。
        """
        redis = app.config["get_redis"]()
        tab = request.form.get("tab", "events")
        use_regex = request.form.get("use_regex") == "1"
        event_type = (request.form.get("event_type") or "").strip()
        raw = request.form.get("pattern", "")
        cascade = request.form.get("cascade") == "1"
        res = _match_event_fps(redis, event_type, raw.splitlines(), use_regex)
        if res["error"]:
            flash(res["error"], "error")
            return _page(tab=tab)
        if request.form.get("preview") == "1":
            samples = []
            pipe = redis.conn.pipeline()
            for fp in res["fps"][:8]:
                pipe.hgetall("fs3:event:%s" % fp)
            for event in pipe.execute():
                if event:
                    samples.append({"event_type": event.get("event_type", ""),
                                    "value": event.get("value", ""),
                                    "fp": event.get("fingerprint", "")})
            return _page(tab=tab, pattern_preview={
                "count": len(res["fps"]), "scanned": res["scanned"],
                "truncated": res["truncated"], "use_regex": use_regex,
                "event_type": event_type or "*", "pattern": raw.strip(),
                "samples": samples, "cascade": cascade})
        total = 0
        for fp in res["fps"]:
            total += _remove_event(redis, fp, remove_children=cascade)
        how = "正则" if use_regex else "精确值"
        note = ",已达扫描上限(建议收窄类型或正则)" if res["truncated"] else ""
        flash("按%s移除了 %d 个事件(扫描 %d 条%s)" % (how, total, res["scanned"], note),
              "success" if total else "warning")
        return redirect(url_for("events"))

    @app.route("/events/clear", methods=["POST"])
    @login_required
    def events_clear():
        redis = app.config["get_redis"]()
        removed = _clear_all_events(redis)
        flash(f"已清空 {removed} 个事件及相关队列/任务状态", "success")
        return redirect(url_for("events"))

    @app.route("/events/save-state", methods=["POST"])
    @login_required
    def events_save_state():
        redis = app.config["get_redis"]()
        path = _full_export(redis)
        flash(f"全量状态已导出到 {path}", "success")
        return redirect(url_for("events"))

    @app.route("/events/restore-state", methods=["POST"])
    @login_required
    def events_restore_state():
        uploaded = request.files.get("state_file")
        if not uploaded or not uploaded.filename:
            flash("请选择要恢复的 JSON 导出文件", "error")
            return redirect(url_for("events"))
        try:
            raw = uploaded.read().decode("utf-8", errors="replace")
            json_data = json.loads(raw)
        except Exception as exc:
            flash(f"JSON 解析失败: {exc}", "error")
            return redirect(url_for("events"))
        if not isinstance(json_data, dict) or "keys" not in json_data:
            flash("无效的导出文件: 缺少 'keys' 字段，请使用全量导出格式", "error")
            return redirect(url_for("events"))
        redis = app.config["get_redis"]()
        key_count = _full_import(redis, json_data)
        flash(f"状态恢复完成: 清空旧数据后恢复了 {key_count} 个 Redis 键", "success")
        return redirect(url_for("events"))

    # ================================================================
    # 黑名单管理 API
    # ================================================================

    @app.route("/api/events/get")
    @login_required
    def events_get_api():
        """取单个事件详情(编辑弹窗用):原始字段 + 子事件数量 + 优先级。"""
        redis = app.config["get_redis"]()
        fp = request.args.get("fp", "").strip()
        if not fp:
            return jsonify({"ok": False, "error": "fp 不能为空"})
        event = redis.get_event(fp)
        if not event:
            return jsonify({"ok": False, "error": "事件不存在(可能已被删除)"})
        return jsonify({
            "ok": True,
            "event": event,
            "priority": redis.event_priority(event),
            "children": len(redis.descendants(fp)),
        })

    @app.route("/api/events/update", methods=["POST"])
    @login_required
    def events_update_api():
        """编辑单个事件:改事件类型/值/优先级;优先级可级联到全部子事件。

        请求体: {"fp": str, "event_type": str?, "value": str?,
                 "priority": int?, "cascade_priority": bool?}
        改类型或值会重算指纹并迁移所有索引/队列/父子指针(见 redis_store.mutate_event)。
        返回: {"ok": true, "fp": 新指纹, "old_fp": ..., "priority": N, "priority_cascaded": N}
        """
        redis = app.config["get_redis"]()
        data = request.get_json(silent=True) or {}
        fp = str(data.get("fp", "")).strip()
        if not fp:
            return jsonify({"ok": False, "error": "fp 不能为空"})
        if not redis.get_event(fp):
            return jsonify({"ok": False, "error": "事件不存在(可能已被删除)"})
        event_type = data.get("event_type")
        value = data.get("value")
        event_type = None if event_type is None else str(event_type).strip()
        value = None if value is None else str(value).strip()
        priority = data.get("priority")
        if priority is not None and str(priority).strip() != "":
            try:
                priority = max(0, min(1000, int(priority)))
            except (TypeError, ValueError):
                return jsonify({"ok": False, "error": "优先级必须是 0~1000 的整数"})
        else:
            priority = None
        if event_type == "" or value == "":
            return jsonify({"ok": False, "error": "事件类型/值不能为空"})
        cascade = bool(data.get("cascade_priority"))
        result = redis.mutate_event(fp, event_type=event_type, value=value,
                                    priority=priority)
        if not result.get("ok"):
            return jsonify({"ok": False, "error": result.get("error") or "保存失败"})
        new_fp = result["fp"]
        cascaded = 0
        if cascade and priority is not None:
            kids = redis.descendants(new_fp)
            pairs = []
            for child in kids:
                child_event = redis.get_event(child)
                if child_event:
                    pairs.append((child, child_event.get("event_type", "")))
            cascaded = redis.set_event_priorities(pairs, priority)
        return jsonify({"ok": True, "fp": new_fp, "old_fp": result["old_fp"],
                        "priority": result["priority"], "priority_cascaded": cascaded})

    @app.route("/api/events/remove-children", methods=["POST"])
    @login_required
    def events_remove_children_api():
        """只删除某事件的全部子事件(保留该事件本身)。请求体 {"fp": str}。"""
        redis = app.config["get_redis"]()
        data = request.get_json(silent=True) or {}
        fp = str(data.get("fp", "")).strip()
        if not fp:
            return jsonify({"ok": False, "error": "fp 不能为空"})
        if not redis.get_event(fp):
            return jsonify({"ok": False, "error": "事件不存在(可能已被删除)"})
        kids = redis.descendants(fp)
        removed = 0
        for child in kids:
            removed += _remove_event(redis, child, remove_children=False)
        return jsonify({"ok": True, "removed": removed, "fp": fp})

    @app.route("/api/events/remove", methods=["POST"])
    @login_required
    def events_remove_api():
        """按指纹删除单个事件,默认**级联删除它的所有子事件**。

        供「事件查询」页的事件链路面板上的「删除该事件及其所有子事件」按钮调用。
        请求体: {"fp": "<64位指纹>", "cascade": true|false(默认 true)}
        返回:   {"ok": true, "removed": N, "fp": ..., "event_type": ..., "value": ...}
        """
        redis = app.config["get_redis"]()
        data = request.get_json(silent=True) or {}
        fp = str(data.get("fp", "")).strip()
        cascade = data.get("cascade", True) is not False
        if not fp:
            return jsonify({"ok": False, "error": "fp 不能为空"})
        event = redis.get_event(fp)
        if not event:
            return jsonify({"ok": False, "error": "事件不存在(可能已被删除)"})
        removed = _remove_event(redis, fp, remove_children=cascade)
        return jsonify({"ok": True, "removed": removed, "fp": fp,
                        "event_type": event.get("event_type", ""),
                        "value": event.get("value", "")})

    @app.route("/api/blacklist/redis-rules")
    @login_required
    def blacklist_redis_rules():
        redis = app.config["get_redis"]()
        return jsonify(get_redis_rules(redis))

    @app.route("/api/blacklist/file-rules")
    @login_required
    def blacklist_file_rules():
        rules = get_file_rules()
        return jsonify({"rules": rules, "count": len(rules)})

    @app.route("/api/blacklist/add", methods=["POST"])
    @login_required
    def blacklist_add():
        redis = app.config["get_redis"]()
        data = request.get_json(silent=True) or {}
        event_type = str(data.get("event_type", "")).strip()
        match_mode = str(data.get("match_mode", "")).strip()
        value = str(data.get("value", "")).strip()
        comment = str(data.get("comment", "")).strip()
        if not event_type or not value:
            return jsonify({"ok": False, "error": "event_type 和 value 不能为空"})
        if match_mode not in ("contains", "suffix", "prefix", "ip_range"):
            return jsonify({"ok": False, "error": "match_mode 必须是 contains/suffix/prefix/ip_range"})
        fp = add_redis_rule(redis, event_type, match_mode, value, comment)
        if fp:
            return jsonify({"ok": True, "fp": fp})
        return jsonify({"ok": False, "error": "规则已存在或添加失败"})

    @app.route("/api/blacklist/delete", methods=["POST"])
    @login_required
    def blacklist_delete():
        redis = app.config["get_redis"]()
        data = request.get_json(silent=True) or {}
        fp = str(data.get("fp", "")).strip()
        if not fp:
            return jsonify({"ok": False, "error": "fp 不能为空"})
        ok = delete_redis_rule(redis, fp)
        return jsonify({"ok": ok, "deleted": ok})

    @app.route("/api/blacklist/reload-file", methods=["POST"])
    @login_required
    def blacklist_reload_file():
        count = reload_file_rules()
        return jsonify({"ok": True, "count": count})

    @app.route("/api/blacklist/test", methods=["POST"])
    @login_required
    def blacklist_test():
        redis = app.config["get_redis"]()
        data = request.get_json(silent=True) or {}
        event_type = str(data.get("event_type", "DNS_NAME")).strip()
        value = str(data.get("value", "")).strip()
        if not value:
            return jsonify({"ok": False, "error": "value 不能为空"})
        file_matches = test_file_rules(event_type, value)
        redis_matches = test_redis_rules(redis, event_type, value)
        total = len(file_matches) + len(redis_matches)
        return jsonify({
            "ok": True,
            "total": total,
            "blocked": total > 0,
            "file_matches": file_matches,
            "redis_matches": redis_matches,
        })

    # ================================================================
    # 白名单管理 API
    # ================================================================

    @app.route("/api/whitelist/redis-rules")
    @login_required
    def whitelist_redis_rules():
        redis = app.config["get_redis"]()
        return jsonify(get_redis_whitelist_rules(redis))

    @app.route("/api/whitelist/add", methods=["POST"])
    @login_required
    def whitelist_add():
        redis = app.config["get_redis"]()
        data = request.get_json(silent=True) or {}
        event_type = str(data.get("event_type", "")).strip()
        match_mode = str(data.get("match_mode", "")).strip()
        value = str(data.get("value", "")).strip()
        comment = str(data.get("comment", "")).strip()
        if not event_type or not value:
            return jsonify({"ok": False, "error": "event_type 和 value 不能为空"})
        if match_mode not in ("contains", "suffix", "prefix", "ip_range"):
            return jsonify({"ok": False, "error": "match_mode 必须是 contains/suffix/prefix/ip_range"})
        fp = add_redis_whitelist_rule(redis, event_type, match_mode, value, comment)
        if fp:
            return jsonify({"ok": True, "fp": fp})
        return jsonify({"ok": False, "error": "规则已存在或添加失败"})

    # ── 批量导入(黑/白名单共用一套逻辑): 一行一个值 ──
    _BATCH_MODES = ("contains", "suffix", "prefix", "ip_range")

    def _batch_add(kind):
        """批量新增规则。请求体: {event_type, match_mode, comment, text|values}。

        text 为多行文本(前端 textarea 原样提交), values 为字符串列表;
        空行与 # 注释行忽略, 重复值去重, 已存在规则跳过。单条失败不影响整批。
        """
        redis = app.config["get_redis"]()
        data = request.get_json(silent=True) or {}
        event_type = str(data.get("event_type", "")).strip()
        match_mode = str(data.get("match_mode", "")).strip()
        comment = str(data.get("comment", "")).strip()
        raw = data.get("values") if data.get("values") is not None else data.get("text", "")
        if not event_type:
            return jsonify({"ok": False, "error": "event_type 不能为空"})
        if match_mode not in _BATCH_MODES:
            return jsonify({"ok": False,
                            "error": "match_mode 必须是 contains/suffix/prefix/ip_range"})
        res = add_rules_bulk(redis, kind, event_type, match_mode, raw, comment)
        if res["total"] == 0:
            return jsonify(dict(res, ok=False,
                                error="没有可导入的值(全是空行/注释行)"))
        return jsonify(dict(res, ok=True))

    @app.route("/api/blacklist/batch", methods=["POST"])
    @login_required
    def blacklist_batch():
        return _batch_add("blacklist")

    @app.route("/api/whitelist/batch", methods=["POST"])
    @login_required
    def whitelist_batch():
        return _batch_add("whitelist")

    @app.route("/api/whitelist/delete", methods=["POST"])
    @login_required
    def whitelist_delete():
        redis = app.config["get_redis"]()
        data = request.get_json(silent=True) or {}
        fp = str(data.get("fp", "")).strip()
        if not fp:
            return jsonify({"ok": False, "error": "fp 不能为空"})
        ok = delete_redis_whitelist_rule(redis, fp)
        return jsonify({"ok": ok, "deleted": ok})

    @app.route("/api/whitelist/test", methods=["POST"])
    @login_required
    def whitelist_test():
        redis = app.config["get_redis"]()
        data = request.get_json(silent=True) or {}
        event_type = str(data.get("event_type", "DNS_NAME")).strip()
        value = str(data.get("value", "")).strip()
        if not value:
            return jsonify({"ok": False, "error": "value 不能为空"})
        matches = test_redis_whitelist(redis, event_type, value)
        has_rules = bool(get_redis_whitelist_rules(redis))
        allowed = (not has_rules) or bool(matches)
        return jsonify({
            "ok": True,
            "total": len(matches),
            "matches": matches,
            "has_rules": has_rules,
            "allowed": allowed,
            "blocked": not allowed,
        })
