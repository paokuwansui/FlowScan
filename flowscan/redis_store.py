import hashlib
import json
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Set

import redis as redis_py

from .filter import check_file_rules, check_redis_rules_cached, check_redis_whitelist_cached


# ── 事件优先级(2026-09-30) ──
# 语义: 数字越大越先被 worker 处理;默认 50。插件在 YAML 里用 `priority: N` 声明,
# 它产出的所有事件都带这个优先级;web 注入时可在界面上指定。
# 存储: 事件 hash 的 `priority` 字段;排序: pending zset 的 score 由
#   priority*BASE - created_at 计算(见 _queue_score),降序取 = 优先级高者先,
#   同优先级内 created_at 早者先(先入先出)。
PRIORITY_DEFAULT = 50
PRIORITY_MIN = 0
PRIORITY_MAX = 1000
_QUEUE_SCORE_BASE = 1e10     # 每级优先级占 1e10;created_at ~1.8e9,double 精度足够

CLAIM_TASK_LUA = """
local done_key = KEYS[1]
local lock_key = KEYS[2]
local node_id = ARGV[1]
local now = tonumber(ARGV[2])
local stale_after = tonumber(ARGV[3])

if redis.call('EXISTS', done_key) == 1 then
  return 0
end
if redis.call('EXISTS', lock_key) == 1 then
  local hb = redis.call('HGET', lock_key, 'heartbeat_at')
  if hb and tonumber(hb) > 0 and (now - tonumber(hb)) > stale_after then
    redis.call('DEL', lock_key)
  else
    return 0
  end
end
redis.call('HSET', lock_key, 'node_id', node_id, 'started_at', now, 'heartbeat_at', now)
return 1
"""

RELEASE_TASK_LUA = """
local done_key = KEYS[1]
local lock_key = KEYS[2]
local mark_done = ARGV[1]
local node_id = ARGV[2]
local now = ARGV[3]
local status = ARGV[4]

if mark_done == '1' then
  redis.call('HSET', done_key, 'node_id', node_id, 'finished_at', now, 'status', status)
end
-- 只有仍是锁持有者才删锁:stale 抢占后老持有者收尾不得删掉新持有者的锁,
-- 否则第三方可再次抢锁 → 同一 (tool,事件) 被多节点并发重复执行(2026-09-28 修复)
local owner = redis.call('HGET', lock_key, 'node_id')
if (not owner) or owner == node_id then
  redis.call('DEL', lock_key)
end
return 1
"""

# push_event 原子入队：一次调用完成「父事件取消检查 → 去重 → 落库 →
# 时间索引 → 根事件索引 → 统计 → 子事件索引 → 各消费工具 pending 入队」。
# 返回: 1=新增 0=重复 -1=父事件已取消
PUSH_EVENT_LUA = """
local fp = ARGV[1]
local parent = ARGV[2]
if parent ~= '' and redis.call('EXISTS', KEYS[10]) == 1 then
  return -1
end
if redis.call('SISMEMBER', KEYS[1], fp) == 1 then
  return 0
end
redis.call('SADD', KEYS[1], fp)
redis.call('SADD', KEYS[2], fp)
redis.call('SADD', KEYS[3], fp)
redis.call('HSET', KEYS[5],
  'fingerprint', fp, 'event_type', ARGV[3], 'value', ARGV[4],
  'source_tool', ARGV[5], 'parent_fp', parent, 'root_fp', ARGV[6],
  'created_at', ARGV[7], 'priority', ARGV[8], 'enq_seq', ARGV[9])
redis.call('ZADD', KEYS[6], ARGV[7], fp)
redis.call('ZADD', KEYS[7], ARGV[7], fp)
if parent == '' then
  redis.call('ZADD', KEYS[8], ARGV[7], fp)
end
redis.call('HINCRBY', KEYS[4], ARGV[3], 1)
if parent ~= '' then
  redis.call('SADD', KEYS[9], fp)
end
-- ARGV[10]=入队 score(已按优先级+入队序号编码), ARGV[11..] = 消费工具名
for i = 11, #ARGV do
  redis.call('ZADD', KEYS[11 + (i - 11)], ARGV[10], fp)
end
return 1
"""

# 事件时间索引 / 根事件索引 / 游标 / 版本键前缀（见各方法注释）
_TIME_INDEX_KEY = "fs3:event:time"
_TYPE_TIME_INDEX_KEY = "fs3:events:time:{}"
_ROOTS_INDEX_KEY = "fs3:event:roots"
_ENQ_CURSOR_KEY = "fs3:enq:cursor:{}"
_TIME_INDEX_FLAG = "fs3:index:time:v1"
_ROOTS_INDEX_FLAG = "fs3:index:roots:v1"
_CONSUMERS_CLEANUP_FLAG = "fs3:upgrade:consumers:v1"


class FlowScanRedis:
    def __init__(self, host: str = "127.0.0.1", port: int = 6379, password: str = "", db: int = 0):
        self.conn = redis_py.Redis(
            host=host,
            port=port,
            password=password or None,
            db=db,
            decode_responses=True,
            socket_connect_timeout=5,
            socket_timeout=10,
            socket_keepalive=True,
        )
        self._claim_script = self.conn.register_script(CLAIM_TASK_LUA)
        self._release_script = self.conn.register_script(RELEASE_TASK_LUA)
        self._push_script = self.conn.register_script(PUSH_EVENT_LUA)
        self._tools_cache: Optional[tuple] = None   # (version, {name: info})
        self._rule_cache: Dict[str, tuple] = {}     # kind -> (version, rules)
        self._time_cache: Optional[tuple] = None    # (monotonic 取时点, redis 时间)
        self._time_lock = threading.Lock()

    @staticmethod
    def fingerprint(event_type: str, value: str) -> str:
        return hashlib.sha256(f"{event_type}\0{value}".encode("utf-8")).hexdigest()

    def ping(self) -> bool:
        return bool(self.conn.ping())

    def _redis_time(self) -> float:
        """Redis 服务器时间（统一各节点时钟，避免机器时间漂移影响失联判定）。"""
        try:
            t = self.conn.time()
            return float(t[0]) + float(t[1]) / 1e6
        except Exception:
            return time.time()

    def _now(self) -> float:
        """统一时钟:Redis 服务器时间,进程内缓存 1 秒(每 1s 多一次 TIME 往返)。

        2026-09-15:claim/heartbeat/release 此前各用 `time.time()`(节点本地
        时间),而工具存活判定用 `_redis_time()` —— 节点间时钟漂移超过
        lock_stale_seconds(默认 120s)就会把「别人正持有的锁」误判成死锁抢占
        → 同一任务被两个节点各跑一遍。现统一走 Redis 时间。
        取不到 Redis 时间时 `_redis_time()` 内部回退本地时间(单机部署等价)。
        """
        cached = self._time_cache
        if cached and (time.monotonic() - cached[0]) < 1.0:
            return cached[1]
        val = self._redis_time()
        with self._time_lock:
            self._time_cache = (time.monotonic(), val)
        return val

    def push_event(self, event_type: str, value: str, source_tool: str = "manual",
                   parent_fp: str = "", root_fp: str = "",
                   priority: "int | None" = None) -> Optional[str]:
        """写入一个事件。priority: 越大越先被处理(默认 PRIORITY_DEFAULT=50)。

        插件产出的优先级由 YAML 的 `priority` 决定;web/手工注入由调用方指定。
        子事件不自动继承父优先级 —— 谁产出谁是自己的优先级(与"每个插件一个优先级"一致)。
        """
        event_type = str(event_type).strip()
        value = str(value).strip()
        pri = self.clamp_priority(priority)
        if not event_type or not value:
            return None
        # 1. 文件黑名单检查
        if check_file_rules(event_type, value):
            self.log(f"[BLACKLIST-FILE] {event_type}={value[:120]} discarded")
            return None
        # 2. Redis 动态黑名单检查（版本号缓存，规则变更时自动刷新）
        if check_redis_rules_cached(self, event_type, value):
            self.log(f"[BLACKLIST-REDIS] {event_type}={value[:120]} discarded")
            return None
        # 3. Redis 白名单检查(白名单非空则只放行匹配事件；同样走版本缓存)
        if check_redis_whitelist_cached(self, event_type, value):
            self.log(f"[WHITELIST] {event_type}={value[:120]} discarded (not in whitelist)")
            return None

        fp = self.fingerprint(event_type, value)
        now = str(self._now())      # 统一 Redis 时钟(事件 created_at 与锁判定同源)
        root = root_fp or parent_fp or fp
        consumers = sorted(self.consumers_for_event_type(event_type))
        # 原子入队（Lua）：父取消检查 → 去重 → 落库 → 时间索引 → 统计 → 子索引 → pending
        keys = [
            "fs3:event:set",
            "fs3:event:all",
            f"fs3:events:type:{event_type}",
            "fs3:stats:event_type",
            f"fs3:event:{fp}",
            _TIME_INDEX_KEY,
            _TYPE_TIME_INDEX_KEY.format(event_type),
            _ROOTS_INDEX_KEY,
            f"fs3:children:{parent_fp}",
            f"fs3:cancelled:{parent_fp}",
        ]
        keys.extend(f"fs3:pending:{tool}" for tool in consumers)
        seq = self._next_enq_seq()
        score = self._queue_score(pri, seq)
        args = [fp, parent_fp, event_type, value, source_tool, root, now,
                str(pri), str(seq), repr(score)]
        args.extend(consumers)
        rc = self._push_script(keys=keys, args=args)
        if rc == -1:
            self.log(f"[CANCELLED] {event_type}={value[:120]} parent deleted, discarding")
            return None
        if rc == 0:
            return fp
        self.log(f"[EVENT] {event_type}={value[:120]} fp={fp[:10]} source={source_tool} p={pri}")
        return fp

    def get_event(self, fp: str) -> Optional[Dict[str, Any]]:
        data = self.conn.hgetall(f"fs3:event:{fp}")
        return data or None

    # ── 工具表缓存（消费者推导的唯一数据源；不再依赖 fs3:consumers:* 集合） ──

    def _tools(self) -> Dict[str, Dict[str, Any]]:
        """工具注册表缓存（fs3:tools hash），版本号变化时自动刷新。"""
        ver = self.conn.get("fs3:ver:tools") or "0"
        cached = self._tools_cache
        if cached and cached[0] == ver:
            return cached[1]
        info: Dict[str, Dict[str, Any]] = {}
        for name, raw in (self.conn.hgetall("fs3:tools") or {}).items():
            try:
                info[name] = json.loads(raw)
            except Exception:
                continue
        self._tools_cache = (ver, info)
        return info

    def consumers_for_event_type(self, event_type: str) -> Set[str]:
        """该事件类型的所有消费工具（来自工具注册表）。"""
        return {name for name, info in self._tools().items()
                if event_type in (info.get("input_events") or [])}

    # ── 优先级(默认 50,越大越先处理) ──

    @staticmethod
    def clamp_priority(priority: "int | None" = None) -> int:
        try:
            v = int(priority) if priority is not None else PRIORITY_DEFAULT
        except (TypeError, ValueError):
            v = PRIORITY_DEFAULT
        return max(PRIORITY_MIN, min(PRIORITY_MAX, v))

    @staticmethod
    def _queue_score(priority: int, seq: float) -> float:
        """pending 队列 score:优先级越高 score 越大;同优先级内**入队序号越小(越早)**score 越大。

        用单调递增的 enq_seq 而不是秒级 created_at 做同优先级排序 —— 同一秒内入队的
        多个事件 created_at 相同,只按 created_at 排会退化成按指纹字典序(实测踩过)。
        取用时用 ZREVRANGE(降序)= 先高优先级,再先入先出。
        """
        return float(priority) * _QUEUE_SCORE_BASE - float(seq or 0.0)

    def _next_enq_seq(self) -> int:
        """全局单调入队序号(redis INCR,原子)。"""
        return int(self.conn.incr("fs3:enq:seq"))

    def event_priority(self, event: Dict[str, Any]) -> int:
        """取事件优先级(老数据没有该字段时按默认值)。"""
        try:
            return self.clamp_priority(int(event.get("priority")))
        except (TypeError, ValueError):
            return PRIORITY_DEFAULT

    def set_event_priorities(self, items: "List[tuple]", priority: int) -> int:
        """批量改优先级并**重新打分**所有相关 pending 队列。items=[(fp, event_type)]。

        返回实际更新条数。pending 里不存在该事件时只改 hash 字段(不影响排序)。
        """
        pri = self.clamp_priority(priority)
        updated = 0
        pipe = self.conn.pipeline()
        plans = []
        for fp, etype in items or []:
            event = self.get_event(fp)
            if not event:
                continue
            seq = float(event.get("enq_seq") or 0.0)
            pipe.hset(f"fs3:event:{fp}", "priority", str(pri))
            plans.append((fp, etype, self._queue_score(pri, seq)))
            updated += 1
        for fp, etype, score in plans:
            for tool in self.consumers_for_event_type(etype):
                qk = f"fs3:pending:{tool}"
                if self.conn.zscore(qk, fp) is not None:
                    pipe.zadd(qk, {fp: score})
        pipe.execute()
        if updated:
            self.log(f"[PRIORITY] {updated} 个事件 → {pri}")
        return updated

    def rescore_pending(self, fp: str, event_type: str, priority: int,
                        seq: float) -> None:
        """单个事件重新打分(改优先级后调用;seq=该事件的 enq_seq)。"""
        score = self._queue_score(self.clamp_priority(priority), seq)
        pipe = self.conn.pipeline()
        for tool in self.consumers_for_event_type(event_type):
            qk = f"fs3:pending:{tool}"
            if self.conn.zscore(qk, fp) is not None:
                pipe.zadd(qk, {fp: score})
        pipe.execute()

    # ── 时间索引（#8/#9/#10：分页、游标增量、AI 增量查询共用） ──

    def event_time_index(self, event_type: str = "") -> str:
        return _TYPE_TIME_INDEX_KEY.format(event_type) if event_type else _TIME_INDEX_KEY

    def recent_event_fps(self, event_type: str = "", limit: int = 100, offset: int = 0) -> tuple:
        """按创建时间倒序取一页事件指纹。返回 (fps, total)。"""
        key = self.event_time_index(event_type)
        total = int(self.conn.zcard(key) or 0)
        fps = list(self.conn.zrevrange(key, offset, offset + max(0, limit - 1)) or [])
        return fps, total

    def events_since(self, ts: float, limit: int = 500) -> List[Dict[str, Any]]:
        """创建时间 > ts 的最近事件（增量查询，供 Agent 注入后拉取新增）。"""
        fps = list(self.conn.zrangebyscore(_TIME_INDEX_KEY, f"({ts}", "+inf",
                                           start=0, num=max(1, limit)) or [])
        if not fps:
            return []
        pipe = self.conn.pipeline()
        for fp in fps:
            pipe.hgetall(f"fs3:event:{fp}")
        events = [ev for ev in pipe.execute() if ev]
        events.sort(key=lambda e: float(e.get("created_at") or 0))
        return events

    def _index_batch(self, fps: List[str], *, roots_only: bool = False) -> int:
        """把一批事件指纹补进时间/根事件索引（2026-09-15）。

        单批只需 2 次往返:先 pipeline 批量 hgetall,再 pipeline 批量 zadd。
        此前是"每个事件一次 hgetall + 多次 zadd",上万事件时启动要等很久。
        score 取自事件的 created_at,缺失时用统一 Redis 时钟(B7,与 push_event 同源)。
        """
        pipe = self.conn.pipeline()
        for fp in fps:
            pipe.hgetall(f"fs3:event:{fp}")
        rows = pipe.execute()
        pipe = self.conn.pipeline()
        now = self._now()
        n = 0
        for fp, ev in zip(fps, rows):
            if not ev:
                continue
            if roots_only and ev.get("parent_fp"):
                continue
            score = float(ev.get("created_at") or now)
            if roots_only:
                pipe.zadd(_ROOTS_INDEX_KEY, {fp: score}, nx=True)
            else:
                pipe.zadd(_TIME_INDEX_KEY, {fp: score}, nx=True)
                pipe.zadd(_TYPE_TIME_INDEX_KEY.format(ev.get("event_type", "")),
                          {fp: score}, nx=True)
            n += 1
        pipe.execute()
        return n

    def _index_backfill(self, *, roots_only: bool = False) -> int:
        """全量回填(批量),并在"索引已覆盖全部事件"时直接跳过。"""
        key = _ROOTS_INDEX_KEY if roots_only else _TIME_INDEX_KEY
        total = int(self.conn.scard("fs3:event:all") or 0)
        if total and int(self.conn.zcard(key) or 0) >= total:
            return 0          # 索引不缺 → 跳过整轮扫描（快路径）
        n = 0
        batch: List[str] = []
        for fp in self.conn.sscan_iter("fs3:event:all", count=500):
            batch.append(fp)
            if len(batch) >= 500:
                n += self._index_batch(batch, roots_only=roots_only)
                batch = []
        if batch:
            n += self._index_batch(batch, roots_only=roots_only)
        return n

    def ensure_time_index(self) -> int:
        """把存量事件补进时间索引(幂等:zadd nx 只补缺失,可安全重复执行)。

        每次调用都会扫描 event:all 补齐缺失条目;不依赖 flag 早退,
        这样「有事件但时间索引缺失」的历史数据(旧版写入/迁移遗漏)在启动时自动自愈。
        flag 仅用于多节点并发时避免同一时刻重复全量扫描。
        2026-09-15:改为批量回填 + "索引已齐则跳过",不再逐条 hgetall。
        """
        self.conn.set(_TIME_INDEX_FLAG, "1", nx=True)  # 占位防并发,不用于早退
        n = self._index_backfill()
        if n:
            self.log(f"[INDEX] time index ensured: {n} events")
        return n

    def recent_root_fps(self, limit: int = 200, offset: int = 0) -> tuple:
        """按创建时间倒序取一页根事件指纹（parent 为空的事件，事件图谱用）。"""
        total = int(self.conn.zcard(_ROOTS_INDEX_KEY) or 0)
        fps = list(self.conn.zrevrange(_ROOTS_INDEX_KEY, offset,
                                       offset + max(0, limit - 1)) or [])
        return fps, total

    def ensure_root_index(self) -> int:
        """一次性把存量根事件补进根事件索引（多节点并发由 SET NX 保证只跑一次）。

        2026-09-15:批量回填 + 已齐跳过(同 ensure_time_index)。
        """
        if self.conn.exists(_ROOTS_INDEX_FLAG):
            return 0
        if not self.conn.set(_ROOTS_INDEX_FLAG, "1", nx=True):
            return 0
        try:
            n = self._index_backfill(roots_only=True)
            if n:
                self.log(f"[INDEX] root index backfilled: {n} events")
            return n
        except Exception:
            self.conn.delete(_ROOTS_INDEX_FLAG)  # 失败允许下次重试
            raise

    def cleanup_legacy_consumers(self) -> int:
        """一次性删除废弃的 fs3:consumers:* 集合（消费关系以 fs3:tools 为准）。"""
        if not self.conn.set(_CONSUMERS_CLEANUP_FLAG, "1", nx=True):
            return 0
        keys = list(self.conn.scan_iter("fs3:consumers:*", count=500))
        if keys:
            self.conn.delete(*keys)
        return len(keys)

    def get_recursive_children(self, fp: str, max_depth: int = 50, max_nodes: int = 10000) -> Dict[str, Any]:
        """递归查询某事件的所有后代子事件(子/孙/曾孙...)。

        沿 fs3:children:{fp} 反向索引做 DFS,返回结构化结果:
          - root: 根事件(不含 children 字段)
          - tree: 完整树形(children 逐层嵌套)
          - flat: 扁平列表(每个节点带 depth / parent_fp,便于表格展示)
          - total_descendants: 后代总数(不含根)
        """
        visited: Set[str] = set()

        def build(node_fp: str, depth: int) -> Optional[Dict[str, Any]]:
            if node_fp in visited or depth > max_depth or len(visited) >= max_nodes:
                return None
            visited.add(node_fp)
            event = self.get_event(node_fp)
            if not event:
                return None
            node: Dict[str, Any] = {
                "event_type": event.get("event_type", ""),
                "value": event.get("value", ""),
                "source_tool": event.get("source_tool", ""),
                "created_at": event.get("created_at", ""),
                "depth": depth,
                "children": [],
            }
            for child_fp in sorted(self.conn.smembers(f"fs3:children:{node_fp}") or []):
                child_node = build(child_fp, depth + 1)
                if child_node:
                    node["children"].append(child_node)
            return node

        tree = build(fp, 0)

        flat: List[Dict[str, Any]] = []

        def flatten(node: Dict[str, Any]) -> None:
            flat.append({k: v for k, v in node.items() if k != "children"})
            for child in node.get("children", []):
                flatten(child)

        if tree:
            flatten(tree)

        return {
            "root": {k: v for k, v in tree.items() if k != "children"} if tree else None,
            "tree": tree,
            "flat": flat,
            "total_descendants": max(0, len(flat) - 1),
        }

    def is_event_cancelled(self, fp: str) -> bool:
        """Return True if an event was explicitly deleted/cancelled.

        Deleted events are marked with fs3:cancelled:<fp> so workers that already
        claimed the event can still notice the deletion before publishing output.
        """
        return bool(fp and self.conn.exists(f"fs3:cancelled:{fp}"))

    def pending_for_tool(self, tool_name: str, event_types: Iterable[str], limit: int = 200) -> List[Dict[str, Any]]:
        events: List[Dict[str, Any]] = []
        queue_key = f"fs3:pending:{tool_name}"
        stale_fps: List[str] = []
        skip_fps: List[tuple] = []   # (fp, event_type) 类型不匹配:可能是异构同名工具消费,不轻易删除
        # 降序: score = priority*BASE - created_at → 高优先级先、同级先入先出
        for fp in self.conn.zrevrange(queue_key, 0, max(limit * 5, limit) - 1):
            if self.conn.exists(f"fs3:done:{tool_name}:{fp}"):
                stale_fps.append(fp)
                continue
            if self.is_event_cancelled(fp):
                stale_fps.append(fp)
                continue
            event = self.get_event(fp)
            if not event:
                stale_fps.append(fp)
                continue
            if event.get("event_type") not in event_types:
                skip_fps.append((fp, event.get("event_type", "")))
                continue
            events.append(event)
            if len(events) >= limit:
                break
        if stale_fps:
            self.conn.zrem(queue_key, *stale_fps)
        # 类型不匹配的条目仅在该类型已无任何注册工具消费时才清理
        # （保护同名工具异构 worker 的共享队列，不被对方误删）
        if skip_fps:
            removable = [fp for fp, et in skip_fps if not self.consumers_for_event_type(et)]
            if removable:
                self.conn.zrem(queue_key, *removable)
        return events

    def _children_of(self, fp: str) -> "List[str]":
        return list(self.conn.smembers(f"fs3:children:{fp}") or [])

    def descendants(self, fp: str, max_depth: int = 32) -> "List[str]":
        """BFS 取全部后代指纹(不含自己),按层序,防环。"""
        out, seen, frontier = [], {fp}, [fp]
        depth = 0
        while frontier and depth < max_depth:
            nxt = []
            for parent in frontier:
                for child in self._children_of(parent):
                    if child in seen:
                        continue
                    seen.add(child)
                    out.append(child)
                    nxt.append(child)
            frontier = nxt
            depth += 1
        return out

    def mutate_event(self, fp: str, event_type: "str | None" = None,
                     value: "str | None" = None,
                     priority: "int | None" = None) -> Dict[str, Any]:
        """改写事件的事件类型 / 值 / 优先级。

        类型或值变化 → **重算指纹**,并把哈希、所有索引、父子指针、pending 队列、
        done 标记整体迁移到新指纹(旧指纹删除);优先级变化 → 只改字段并重新打分。
        返回 {"ok": bool, "fp": 新指纹, "old_fp": 原指纹, "priority": int, "error": str}
        """
        event = self.get_event(fp)
        if not event:
            return {"ok": False, "fp": fp, "old_fp": fp, "error": "事件不存在"}
        old_type = event.get("event_type", "")
        old_value = event.get("value", "")
        new_type = (str(event_type).strip() if event_type is not None else old_type)
        new_value = (str(value).strip() if value is not None else old_value)
        if not new_type or not new_value:
            return {"ok": False, "fp": fp, "old_fp": fp, "error": "事件类型/值不能为空"}
        pri = self.clamp_priority(
            priority if priority is not None else self.event_priority(event))
        new_fp = self.fingerprint(new_type, new_value)
        created = float(event.get("created_at") or 0.0)
        seq = float(event.get("enq_seq") or 0.0)
        if new_fp == fp:                     # 只可能改了优先级(或值没变)
            self.conn.hset(f"fs3:event:{fp}", "priority", str(pri))
            self.rescore_pending(fp, old_type, pri, seq)
            self.log(f"[EVENT-UPDATE] fp={fp[:10]} priority={pri}")
            return {"ok": True, "fp": fp, "old_fp": fp, "priority": pri, "error": ""}
        if self.conn.exists(f"fs3:event:{new_fp}"):
            return {"ok": False, "fp": fp, "old_fp": fp,
                    "error": "目标(事件类型+值)已存在, 会与既有事件指纹冲突"}
        parent_fp = event.get("parent_fp", "") or ""
        root_fp = event.get("root_fp", "") or fp
        is_root = (root_fp == fp)
        data = dict(event)
        data.update({"event_type": new_type, "value": new_value,
                     "priority": str(pri), "fingerprint": new_fp})
        score = self._queue_score(pri, seq)
        pipe = self.conn.pipeline()
        # 1) 新哈希 + 删旧哈希
        pipe.hset(f"fs3:event:{new_fp}", mapping=data)
        pipe.delete(f"fs3:event:{fp}")
        # 2) 集合/类型索引
        pipe.srem("fs3:event:set", fp); pipe.sadd("fs3:event:set", new_fp)
        pipe.srem("fs3:event:all", fp); pipe.sadd("fs3:event:all", new_fp)
        pipe.srem(f"fs3:events:type:{old_type}", fp)
        pipe.sadd(f"fs3:events:type:{new_type}", new_fp)
        # 3) 时间索引
        pipe.zrem(_TIME_INDEX_KEY, fp); pipe.zadd(_TIME_INDEX_KEY, {new_fp: created})
        pipe.zrem(_TYPE_TIME_INDEX_KEY.format(old_type), fp)
        pipe.zadd(_TYPE_TIME_INDEX_KEY.format(new_type), {new_fp: created})
        # 4) 根索引 + 父集合成员
        if self.conn.zscore(_ROOTS_INDEX_KEY, fp) is not None:
            pipe.zrem(_ROOTS_INDEX_KEY, fp); pipe.zadd(_ROOTS_INDEX_KEY, {new_fp: created})
        if parent_fp:
            pipe.srem(f"fs3:children:{parent_fp}", fp)
            pipe.sadd(f"fs3:children:{parent_fp}", new_fp)
        # 5) 自己的子集合换 key
        pipe.rename(f"fs3:children:{fp}", f"fs3:children:{new_fp}") \
            if self.conn.exists(f"fs3:children:{fp}") else None
        # 6) 统计
        pipe.hincrby("fs3:stats:event_type", old_type, -1)
        pipe.hincrby("fs3:stats:event_type", new_type, 1)
        pipe.execute()
        # 7) pending 队列: 旧指纹从所有队列移除,新指纹进新消费者队列
        for key in (self.conn.keys("fs3:pending:*") or []):
            if self.conn.zscore(key, fp) is not None:
                self.conn.zrem(key, fp)
        for tool in self.consumers_for_event_type(new_type):
            self.conn.zadd(f"fs3:pending:{tool}", {new_fp: score})
        # 8) done/lock 标记跟着走
        for key in (self.conn.keys(f"fs3:done:*:{fp}") or []):
            self.conn.rename(key, key[:-len(fp)] + new_fp)
        for key in (self.conn.keys(f"fs3:lock:*:{fp}") or []):
            self.conn.rename(key, key[:-len(fp)] + new_fp)
        # 9) 后代指针修正: parent_fp(=本事件) 与 root_fp(本事件是根时)
        kids = self.descendants(new_fp)
        if kids:
            pipe2 = self.conn.pipeline()
            for child in kids:
                ce = self.get_event(child)
                if not ce:
                    continue
                if ce.get("parent_fp") == fp:
                    pipe2.hset(f"fs3:event:{child}", "parent_fp", new_fp)
                if is_root and ce.get("root_fp") == fp:
                    pipe2.hset(f"fs3:event:{child}", "root_fp", new_fp)
            pipe2.execute()
        self.log(f"[EVENT-MUTATE] {old_type}:{old_value[:60]} → "
                 f"{new_type}:{new_value[:60]} fp={fp[:10]}→{new_fp[:10]} p={pri}")
        return {"ok": True, "fp": new_fp, "old_fp": fp, "priority": pri, "error": ""}

    def claim_task(self, tool_name: str, fp: str, node_id: str, stale_after: int = 120) -> bool:
        # lock 不设 TTL,靠看门狗释放:持有者每 heartbeat_interval_seconds 刷新
        # heartbeat_at,若超过 stale_after 秒无心跳(持有者已死)则释放锁允许抢占。
        return bool(self._claim_script(
            keys=[f"fs3:done:{tool_name}:{fp}", f"fs3:lock:{tool_name}:{fp}"],
            args=[node_id, str(self._now()), str(stale_after)],
        ))

    def heartbeat_lock(self, tool_name: str, fp: str, now: float = None) -> None:
        """看门狗心跳:刷新 lock 的 heartbeat_at,证明持有者仍存活。

        now 缺省用统一 Redis 时钟;显式传值时调用方需自行保证同源。
        """
        if now is None:
            now = self._now()
        key = f"fs3:lock:{tool_name}:{fp}"
        if self.conn.exists(key):
            self.conn.hset(key, "heartbeat_at", str(now))

    def release_task(self, tool_name: str, fp: str, node_id: str, mark_done: bool = True, status: str = "done") -> None:
        self._release_script(
            keys=[f"fs3:done:{tool_name}:{fp}", f"fs3:lock:{tool_name}:{fp}"],
            args=["1" if mark_done else "0", node_id, str(self._now()), status],
        )
        if mark_done:
            self.conn.zrem(f"fs3:pending:{tool_name}", fp)

    def register_node(self, node_id: str, info: Dict[str, Any], ttl: int = 45) -> None:
        pipe = self.conn.pipeline()
        pipe.sadd("fs3:nodes", node_id)
        pipe.hset(f"fs3:node:{node_id}", mapping={k: json.dumps(v, ensure_ascii=False) for k, v in info.items()})
        pipe.expire(f"fs3:node:{node_id}", ttl)
        pipe.execute()

    def register_tool(self, tool_name: str, yaml_path: str, input_events: List[str],
                      priority: "int | None" = None) -> None:
        """注册工具（幂等 + 冲突检测 + 存活时间戳）。

        幂等: 配置内容与已注册值一致时不重复写、不 bump 版本号（避免各进程
        缓存反复失效与无谓重扫）。
        冲突: 同名工具被不同配置覆盖时记录 [TOOL-CONFLICT] 日志（多 worker
        异构或模块定义漂移的信号），最后写入者生效（hash 字段唯一，不产生重复条目）。
        存活: 同时写入 fs3:tools:seen 时间戳（Redis 服务器时间），供失联清理用。
        """
        value = json.dumps({"yaml_path": yaml_path, "input_events": input_events,
                            "priority": self.clamp_priority(priority)},
                           ensure_ascii=False)
        existing = self.conn.hget("fs3:tools", tool_name)
        if existing is not None and existing != value:
            self.log(f"[TOOL-CONFLICT] {tool_name} 配置被覆盖: {existing[:160]} → {value[:160]}")
        now = self._redis_time()
        pipe = self.conn.pipeline()
        if existing != value:
            pipe.hset("fs3:tools", tool_name, value)
            pipe.incr("fs3:ver:tools")
        pipe.hset("fs3:tools:seen", tool_name, str(now))
        pipe.execute()
        self.enqueue_existing_events_for_tool(tool_name, input_events)

    def touch_tools(self, tool_names: Iterable[str]) -> None:
        """心跳刷新本 worker 持有工具的存活时间戳（fs3:tools:seen）。"""
        if not tool_names:
            return
        now = self._redis_time()
        pipe = self.conn.pipeline()
        for name in tool_names:
            pipe.hset("fs3:tools:seen", name, str(now))
        pipe.execute()

    def sweep_stale_tools(self, stale_seconds: int = 90) -> int:
        """清理失联工具（持有 worker 已死/下线，seen 超过 stale_seconds）。

        任意节点均可触发，SET NX 锁保证同一时刻只有一个执行者；移除后
        工具表版本 +1，各进程消费者缓存自动刷新，不再为幽灵工具建 pending 队列。
        """
        lock_key = "fs3:lock:tools:sweep"
        if not self.conn.set(lock_key, "1", nx=True, ex=60):
            return 0
        try:
            now = self._redis_time()
            seen = self.conn.hgetall("fs3:tools:seen") or {}
            removed = []
            for name in (self.conn.hkeys("fs3:tools") or []):
                try:
                    ts = float(seen.get(name) or 0)
                except (TypeError, ValueError):
                    ts = 0
                if now - ts > stale_seconds:
                    removed.append(name)
            if removed:
                pipe = self.conn.pipeline()
                pipe.hdel("fs3:tools", *removed)
                pipe.hdel("fs3:tools:seen", *removed)
                pipe.incr("fs3:ver:tools")
                pipe.execute()
                for name in removed:
                    self.log(f"[TOOL-SWEEP] 移除失联工具 {name}")
            return len(removed)
        finally:
            pass  # 锁带 TTL 自动释放

    def enqueue_existing_events_for_tool(self, tool_name: str, event_types: Iterable[str],
                                         window_days: int = 7) -> int:
        """把该工具未处理过的近期事件重入队（#9：游标 + 时间窗口，不再全量重扫）。

        只处理创建时间 > max(上次游标, 现在-window_days) 的事件：
        - 首次注册最多扫最近 window_days 的增量（可配置）
        - 重启后从游标继续，只有重启期间产生的新事件会被重扫
        """
        now = self._now()
        cutoff = now - window_days * 86400
        cursor_key = _ENQ_CURSOR_KEY.format(tool_name)
        try:
            start = max(float(self.conn.get(cursor_key) or 0), cutoff)
        except (TypeError, ValueError):
            start = cutoff
        queued = 0
        pipe = self.conn.pipeline()
        queue_key = f"fs3:pending:{tool_name}"
        for event_type in event_types:
            key = _TYPE_TIME_INDEX_KEY.format(event_type)
            for fp in self.conn.zrangebyscore(key, f"({start}", "+inf"):
                if self.conn.exists(f"fs3:done:{tool_name}:{fp}"):
                    continue
                event = self.get_event(fp)
                if not event:
                    continue
                score = float(event.get("created_at") or now)
                pipe.zadd(queue_key, {fp: score}, nx=True)
                queued += 1
                if queued % 500 == 0:
                    pipe.execute()
                    pipe = self.conn.pipeline()
        pipe.execute()
        self.conn.set(cursor_key, str(now))
        return queued

    def log(self, message: str, max_items: int = 2000) -> None:
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {message}"
        pipe = self.conn.pipeline()
        pipe.lpush("fs3:logs", line)
        pipe.ltrim("fs3:logs", 0, max_items - 1)
        pipe.execute()
        print(line)
