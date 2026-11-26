"""按数据域授权的交付影响排查、交接工单与只读凭据领域服务。

该服务把三类审计对象串成一条链：

1. 数据域核对：按源系统登记中的当前数据域/责任人决定可领取关系；
2. 交接工单：只发放限本单、仅覆盖已确认路径的只读凭据，并记录凭据链；
3. 结案核验：源系统登记按确认范围更新来源关系，血缘服务再接收核验结果。

内存实现即可满足当前单体演示与端到端测试；所有对外视图都经过按域脱敏，
受限节点的真实域标识和资产名称只保存在内部审计字段中。
"""
from __future__ import annotations

import hashlib
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any

from app.store import store

READ_ACCESS_VALUES = {"read", "只读", "ro", "readonly"}
WRITE_ACCESS_VALUES = {"write", "读写", "rw"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _next_id(table: str) -> int:
    rows = store.rows(table)
    return max((int(row.get("id", 0) or 0) for row in rows), default=0) + 1


def _stable_path_id(edge_ids: list[Any]) -> str:
    raw = "|".join(str(edge_id) for edge_id in edge_ids)
    digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]
    return f"path-{digest}"


def _as_dict(payload: Any) -> dict[str, Any]:
    if payload is None:
        return {}
    if isinstance(payload, dict):
        return payload
    return dict(payload)


class DomainDeliveryService:
    """承载数据域核对、工单、凭据链、影响批次和授权变更追溯。"""

    def __init__(self) -> None:
        self.ensure_seed_scenario()

    # ------------------------------------------------------------------
    # 基础数据与示例场景
    # ------------------------------------------------------------------

    def ensure_seed_scenario(self) -> None:
        """写入北域/南域交接场景。

        幂等：按业务键判断，避免重复启动或多次实例化时重复造数。
        """
        marker = store.rows("domain_delivery_state")
        if marker and any(row.get("seed") == "north-south-v1" for row in marker):
            return

        source_rows = store.rows("source_system")
        source_specs = [
            ("SRC-B-ORDER", "北域订单采集源", "北域", "王北"),
            ("SRC-B-LEDGER", "北域结算台账源", "北域", "赵北"),
            ("SRC-S-PROFILE", "南域客户画像资产", "南域", "李南"),
        ]
        source_ids: dict[str, int] = {}
        for key, name, domain, owner in source_specs:
            existing = next((row for row in source_rows if row.get("系统标识") == key), None)
            if existing is None:
                source_id = max((int(row.get("id", 0) or 0) for row in source_rows), default=0) + 1
                existing = {
                    "id": source_id,
                    "系统标识": key,
                    "系统名称": name,
                    "数据域": domain,
                    "同步频率": "实时",
                    "责任人": owner,
                    "status": "已接入",
                    "pending": False,
                    "abnormal": False,
                }
                source_rows.append(existing)
            source_ids[key] = int(existing["id"])

        node_domains = store.rows("lineage_node_domains")
        if not any(row.get("node") == "DWS_B_TRADE" for row in node_domains):
            node_domains.extend([
                {"id": _next_id("lineage_node_domains"), "node": "SRC-S-PROFILE",
                 "domain": "南域", "asset_name": "南域客户画像资产"},
            ])

        edge_rows = store.rows("lineage_graph")

        def add_edge(key: str, upstream: str, downstream: str, rule: str = "加工同步") -> None:
            if any(row.get("血缘边标识") == key for row in edge_rows):
                return
            edge_id = max((int(row.get("id", 0) or 0) for row in edge_rows), default=0) + 1
            edge_rows.append({
                "id": edge_id,
                "血缘边标识": key,
                "上游节点": upstream,
                "下游节点": downstream,
                "变换规则": rule,
                "登记时间": "2026-11-26T08:00:00+00:00",
                "status": "已登记",
                "pending": False,
                "abnormal": False,
            })

        # 同一北域来源经两条北域内独立路径汇合，再到达同一个南域受限资产。
        edges = [
            ("BLE-SEED-01", "SRC-B-ORDER", "ODS_B_ORDER"),
            ("BLE-SEED-02", "ODS_B_ORDER", "DWD_B_ORDER_DETAIL"),
            ("BLE-SEED-03", "DWD_B_ORDER_DETAIL", "DWS_B_TRADE"),
            ("BLE-SEED-04", "SRC-B-ORDER", "ODS_B_ORDER_ITEM"),
            ("BLE-SEED-05", "ODS_B_ORDER_ITEM", "DWD_B_ORDER_ITEM"),
            ("BLE-SEED-06", "DWD_B_ORDER_ITEM", "DWS_B_TRADE"),
            ("BLE-SEED-07", "DWS_B_TRADE", "SRC-S-PROFILE", "写入画像"),
            ("BLE-SEED-08", "DWD_B_ORDER_DETAIL", "ADS_B_RECON", "对账汇总"),
            ("BLE-SEED-09", "SRC-B-LEDGER", "ODS_B_LEDGER"),
            ("BLE-SEED-10", "ODS_B_LEDGER", "ADS_B_BALANCE"),
        ]
        for edge in edges:
            add_edge(*edge)

        marker.append({"id": 1, "seed": "north-south-v1", "seeded_at": now_iso()})

    def reset(self) -> dict[str, Any]:
        """测试/演示辅助：清空本服务新增表并重新播种（通用样例数据保留）。"""
        for table in [
            "domain_delivery_state", "lineage_node_domains", "domain_checks",
            "handoff_orders", "path_credentials", "impact_batches",
            "authorization_changes", "source_relation_registrations",
            "source_relation_rows", "lineage_verifications",
        ]:
            store.rows(table).clear()
        self.ensure_seed_scenario()
        # 恢复内置北域/南域剧本的授权与边状态，使重复端到端运行结果稳定。
        source_defaults = {
            "SRC-B-ORDER": ("北域", "王北"),
            "SRC-B-LEDGER": ("北域", "赵北"),
            "SRC-S-PROFILE": ("南域", "李南"),
        }
        for key, (domain, owner) in source_defaults.items():
            source = self.find_source(key)
            if source:
                source["数据域"] = domain
                source["责任人"] = owner
                source["来源关系登记状态"] = ""
        for edge in store.rows("lineage_graph"):
            if str(edge.get("血缘边标识", "")).startswith("BLE-SEED-"):
                edge["status"] = "已登记"
                edge["pending"] = False
                edge["abnormal"] = False
                edge.pop("血缘核验", None)
        return {"ok": True, "message": "数据域交接状态已重置并重新播种"}

    # ------------------------------------------------------------------
    # 基础查询与授权依据
    # ------------------------------------------------------------------

    def domains(self) -> list[str]:
        values = {
            str(row.get("数据域", "")).strip()
            for row in store.rows("source_system")
            if str(row.get("数据域", "")).strip()
        }
        values.update(
            str(row.get("domain", "")).strip()
            for row in store.rows("lineage_node_domains")
            if str(row.get("domain", "")).strip()
        )
        return sorted(values)

    def find_source(self, ref: Any) -> dict[str, Any] | None:
        if ref is None or ref == "":
            return None
        text = str(ref).strip()
        for row in store.rows("source_system"):
            if str(row.get("id")) == text or row.get("系统标识") == text or row.get("系统名称") == text:
                return row
        return None

    def _known_domain_tokens(self) -> list[str]:
        return self.domains()

    def node_domain_info(self, node: str, edge: dict[str, Any] | None = None) -> dict[str, str]:
        """返回节点当前域信息。

        优先级：边上的显式域 > 节点域登记表 > 源系统登记 > 名称中的域标记。
        未显式登记的中间节点不强行判为外域，而由遍历入口按来源域继承。
        """
        node_text = str(node or "")
        if edge:
            if edge.get("上游节点") == node and edge.get("上游数据域"):
                return {"domain": str(edge["上游数据域"]), "asset_name": node_text}
            if edge.get("下游节点") == node and edge.get("下游数据域"):
                return {"domain": str(edge["下游数据域"]),
                        "asset_name": str(edge.get("资产名称") or node_text)}
            # 通用登记可在边上直接给「数据域/domain」，默认描述下游资产所属域。
            if edge.get("下游节点") == node and (edge.get("数据域") or edge.get("domain")):
                return {"domain": str(edge.get("数据域") or edge.get("domain")),
                        "asset_name": str(edge.get("资产名称") or node_text)}

        mapping = next((row for row in store.rows("lineage_node_domains")
                        if row.get("node") == node_text), None)
        if mapping:
            return {
                "domain": str(mapping.get("domain", "")),
                "asset_name": str(mapping.get("asset_name") or mapping.get("assetName") or node_text),
            }

        source = self.find_source(node_text)
        if source:
            return {"domain": str(source.get("数据域", "")),
                    "asset_name": str(source.get("系统名称") or node_text)}

        node_casefold = node_text.casefold()
        for domain in self._known_domain_tokens():
            if domain and (domain in node_text or domain.casefold() in node_casefold):
                return {"domain": domain, "asset_name": node_text}
        return {"domain": "", "asset_name": node_text}

    def authorization_basis(self, domain: str, source: dict[str, Any] | None = None) -> dict[str, Any]:
        if source is not None:
            sources = [deepcopy(source)]
        else:
            sources = [deepcopy(row) for row in store.rows("source_system")
                       if str(row.get("数据域", "")) == domain]
        return {
            "evaluated_at": now_iso(),
            "domain": domain,
            "rule": "仅以源系统登记当前数据域和责任人决定可领取关系；工单确认范围另存不可变快照",
            "credential_policy": "凭据限本单、只读、仅覆盖已确认路径；只读凭据不能直接写血缘边",
            "sources": sources,
        }

    # ------------------------------------------------------------------
    # 血缘路径枚举与脱敏
    # ------------------------------------------------------------------

    def _out_edges(self, node: str) -> list[dict[str, Any]]:
        return [
            edge for edge in store.rows("lineage_graph")
            if edge.get("上游节点") == node and edge.get("status") != "失效"
        ]

    def _source_start_nodes(self, source: dict[str, Any]) -> list[str]:
        candidates = [
            str(source.get("系统标识", "")),
            str(source.get("系统名称", "")),
            str(source.get("id", "")),
        ]
        source_refs = {value for value in candidates if value}
        # 兼容边通过「源系统/source_system」字段挂接来源、但首节点是表/资产的登记方式。
        for edge in store.rows("lineage_graph"):
            edge_source = str(edge.get("源系统") or edge.get("source_system")
                              or edge.get("来源系统") or "")
            if edge_source and edge_source in source_refs:
                upstream = str(edge.get("上游节点") or "")
                if upstream:
                    candidates.append(upstream)
        # 去重但保序；只保留确实有出边或能作为图节点的引用。
        result: list[str] = []
        for candidate in candidates:
            if candidate and candidate not in result:
                result.append(candidate)
        return result

    def enumerate_source_paths(self, source: dict[str, Any], domain: str) -> list[dict[str, Any]]:
        """枚举来源出发的简单路径，并在首个外域/受限节点处收口。"""
        raw_paths: list[dict[str, Any]] = []
        seen_path_keys: set[str] = set()

        for start in self._source_start_nodes(source):
            # 只有真正作为血缘上游出现的标识/名称才形成排查路径，
            # 避免把数字 id 或源系统名称本身误当成孤立图节点。
            if not self._out_edges(start):
                continue
            stack: list[tuple[str, list[str], list[dict[str, Any]]]] = [(start, [start], [])]
            while stack:
                current, nodes, edges = stack.pop()
                out_edges = self._out_edges(current)
                if not out_edges:
                    edge_pks = [int(edge["id"]) for edge in edges if edge.get("id") is not None]
                    path_id = _stable_path_id(edge_pks or [f"node-{nodes[-1]}"])
                    key = "|".join(nodes)
                    if key not in seen_path_keys:
                        seen_path_keys.add(key)
                        raw_paths.append({
                            "path_id": path_id,
                            "kind": "readable",
                            "node_path": nodes,
                            "edge_rows": edges,
                            "edge_ids": edge_pks,
                            "terminal": nodes[-1] if nodes else "",
                        })
                    continue

                for edge in out_edges:
                    nxt = str(edge.get("下游节点", ""))
                    if not nxt or nxt in nodes:
                        continue
                    next_nodes = [*nodes, nxt]
                    next_edges = [*edges, edge]
                    info = self.node_domain_info(nxt, edge)
                    next_domain = info.get("domain", "")
                    if next_domain and next_domain != domain:
                        edge_pks = [int(e["id"]) for e in next_edges if e.get("id") is not None]
                        path_id = _stable_path_id(edge_pks)
                        key = "|".join(next_nodes)
                        if key not in seen_path_keys:
                            seen_path_keys.add(key)
                            raw_paths.append({
                                "path_id": path_id,
                                "kind": "restricted",
                                # 对外可读节点不包含外域终端。
                                "node_path": nodes,
                                "edge_rows": edges,
                                "edge_ids": [int(e["id"]) for e in edges if e.get("id") is not None],
                                "boundary_edge_id": int(edge["id"]) if edge.get("id") is not None else None,
                                "terminal": nxt,
                                "restricted_domain": next_domain,
                                "restricted_asset_name": info.get("asset_name") or nxt,
                                "full_node_path": next_nodes,
                            })
                        continue

                    # 未登记域的中间节点按来源授权域继承；显式同域节点也可继续。
                    if len(next_nodes) <= 14:
                        stack.append((nxt, next_nodes, next_edges))

        # 稳定排序，便于页面和测试断言。
        raw_paths.sort(key=lambda item: (item["kind"], " → ".join(item.get("node_path", []))))
        return raw_paths

    def _public_path(self, path: dict[str, Any]) -> dict[str, Any]:
        edge_refs = []
        for edge in path.get("edge_rows", []):
            edge_refs.append({
                "edge_id": edge.get("id"),
                "edge_key": edge.get("血缘边标识"),
                "upstream": edge.get("上游节点"),
                "downstream": edge.get("下游节点"),
                "transform": edge.get("变换规则", ""),
                "status": edge.get("status", ""),
            })
        return {
            "path_id": path["path_id"],
            "kind": path["kind"],
            "readable": True,
            "nodes": path.get("node_path", []),
            "node_path": path.get("node_path", []),
            "edge_ids": path.get("edge_ids", []),
            "edges": edge_refs,
            "path_text": " → ".join(path.get("node_path", [])),
        }

    def create_check(self, payload: dict[str, Any]) -> dict[str, Any]:
        domain = str(payload.get("domain") or payload.get("数据域") or "").strip()
        if not domain:
            return {"ok": False, "status_code": 422, "message": "请选择数据域后再发起核对"}

        source_ref = (payload.get("source_system_id") or payload.get("source_system")
                      or payload.get("sourceSystem") or payload.get("系统标识"))
        sources = [self.find_source(source_ref)] if source_ref else [
            row for row in store.rows("source_system") if str(row.get("数据域", "")) == domain
        ]
        sources = [row for row in sources if row is not None]
        if source_ref and not sources:
            return {"ok": False, "status_code": 404, "message": f"源系统 {source_ref} 不存在"}

        check_id = _next_id("domain_checks")
        check_no = f"CHK-{check_id:04d}"
        restricted_refs: dict[str, dict[str, str]] = {}
        relations: list[dict[str, Any]] = []
        internal_relations: list[dict[str, Any]] = []
        global_restricted: set[str] = set()

        for source in sources:
            raw_paths = self.enumerate_source_paths(source, domain)
            groups: dict[str, dict[str, Any]] = {}
            for path in raw_paths:
                terminal = path["terminal"]
                group = groups.setdefault(terminal, {
                    "terminal": terminal,
                    "kind": path["kind"],
                    "paths": [],
                    "restricted_domain": path.get("restricted_domain", ""),
                    "restricted_asset_name": path.get("restricted_asset_name", terminal),
                })
                group["paths"].append(path)

            for group_index, (terminal, group) in enumerate(groups.items(), start=1):
                rel_pk = len(internal_relations) + 1
                relationship_id = f"REL-{check_id:04d}-{rel_pk:02d}"
                public_paths = [self._public_path(path) for path in group["paths"]]
                restricted_nodes: list[dict[str, str]] = []
                restricted_count = 0
                if group["kind"] == "restricted":
                    global_restricted.add(terminal)
                    if terminal not in restricted_refs:
                        opaque = f"RN-{len(restricted_refs) + 1}"
                        restricted_refs[terminal] = {
                            "opaque_id": opaque,
                            "domain": group.get("restricted_domain", ""),
                            "asset_name": group.get("restricted_asset_name", terminal),
                        }
                    ref = restricted_refs[terminal]
                    restricted_count = 1
                    restricted_nodes.append({
                        "opaque_id": ref["opaque_id"],
                        "label": "受限节点",
                        "display_name": "受限节点",
                    })
                    title = f"{source.get('系统标识')} → 受限交付资产"
                else:
                    title = f"{source.get('系统标识')} → {terminal}"

                relation = {
                    "relationship_id": relationship_id,
                    "check_id": check_no,
                    "source_system_id": source.get("id"),
                    "source_system": source.get("系统标识", ""),
                    "source_system_name": source.get("系统名称", ""),
                    "owner": source.get("责任人", ""),
                    "domain": domain,
                    "title": title,
                    "path_count": len(public_paths),
                    "paths": public_paths,
                    "readable_paths": public_paths,
                    "restricted_node_count": restricted_count,
                    "restricted_count": restricted_count,
                    "blocked_node_count": restricted_count,
                    "受限节点数": restricted_count,
                    "restricted_nodes": restricted_nodes,
                    "claimable": True,
                    "can_create_handoff": True,
                }
                relations.append(relation)
                internal_relations.append({
                    "relationship_id": relationship_id,
                    "source_system_id": source.get("id"),
                    "terminal": terminal,
                    "kind": group["kind"],
                    "paths": group["paths"],
                    "restricted_domain": group.get("restricted_domain", ""),
                    "restricted_asset_name": group.get("restricted_asset_name", terminal),
                })

        # 重新按全局唯一受限节点生成 opaque 编号，保证同一资产多路径只有一个摘要项。
        restricted_summary_nodes = []
        for index, actual_node in enumerate(sorted(global_restricted), start=1):
            ref = restricted_refs.get(actual_node, {})
            opaque_id = f"RN-{index}"
            ref["opaque_id"] = opaque_id
            restricted_refs[actual_node] = ref
            restricted_summary_nodes.append({
                "opaque_id": opaque_id,
                "label": "受限节点",
                "display_name": "受限节点",
            })
        # 同步关系内 opaque 编号。
        for relation, internal in zip(relations, internal_relations):
            if internal["kind"] == "restricted":
                actual = internal["terminal"]
                relation["restricted_nodes"] = [{
                    "opaque_id": restricted_refs[actual]["opaque_id"],
                    "label": "受限节点",
                    "display_name": "受限节点",
                }]

        all_paths = [path for relation in relations for path in relation["paths"]]
        basis = self.authorization_basis(domain)
        check = {
            "id": check_id,
            "check_id": check_no,
            "domain": domain,
            "source_ref": source_ref,
            "created_at": now_iso(),
            "authorization_basis": basis,
            "relations": relations,
            "claimable_relationships": relations,
            "paths": all_paths,
            "readable_paths": all_paths,
            "restricted_node_count": len(global_restricted),
            "restricted_count": len(global_restricted),
            "blocked_node_count": len(global_restricted),
            "masked_node_count": len(global_restricted),
            "受限节点数": len(global_restricted),
            "restricted_nodes": restricted_summary_nodes,
            "restricted_node_summary": {
                "count": len(global_restricted),
                "restricted_count": len(global_restricted),
                "restricted_node_count": len(global_restricted),
                "blocked_node_count": len(global_restricted),
                "label": "受限节点",
                "message": f"发现 {len(global_restricted)} 个受限节点；仅返回数量，不展示外域标识或资产名称",
                "nodes": restricted_summary_nodes,
            },
            "restricted_summary": {
                "count": len(global_restricted),
                "restricted_count": len(global_restricted),
                "restricted_node_count": len(global_restricted),
                "blocked_node_count": len(global_restricted),
                "label": "受限节点",
                "message": f"发现 {len(global_restricted)} 个受限节点；仅返回数量，不展示外域标识或资产名称",
                "nodes": restricted_summary_nodes,
            },
            "_restricted_refs": restricted_refs,
            "_internal_relations": internal_relations,
        }
        store.rows("domain_checks").append(check)
        return self.public_check(check_no, viewer_domain=domain)

    def _find_check_row(self, ref: Any) -> dict[str, Any] | None:
        if ref is None:
            return None
        text = str(ref)
        for row in store.rows("domain_checks"):
            if str(row.get("check_id")) == text or str(row.get("id")) == text:
                return row
        try:
            return store.find("domain_checks", int(ref))
        except (TypeError, ValueError):
            return None

    def reopen_check(self, ref: Any, viewer_domain: str | None = None,
                     credential_token: str | None = None) -> dict[str, Any]:
        row = self._find_check_row(ref)
        if row is None:
            return {"ok": False, "status_code": 404, "message": "排查结果不存在"}
        view = self.public_check(row["check_id"], viewer_domain=viewer_domain,
                                 credential_token=credential_token, current=True)
        return view

    def public_check(self, ref: Any, viewer_domain: str | None = None,
                     credential_token: str | None = None, current: bool = True) -> dict[str, Any]:
        row = self._find_check_row(ref)
        if row is None:
            return {"ok": False, "status_code": 404, "message": "排查结果不存在"}

        domain = row["domain"]
        credential = self.find_credential(credential_token) if credential_token else None
        credential_path_ids = set((credential or {}).get("path_ids", []))
        source_cache: dict[int, dict[str, Any] | None] = {}

        relations = deepcopy(row["relations"])
        for relation, internal in zip(relations, row.get("_internal_relations", [])):
            source_id = relation.get("source_system_id")
            if source_id not in source_cache:
                source_cache[source_id] = store.find("source_system", int(source_id)) if source_id is not None else None
            source = source_cache[source_id]
            source_still_authorized = bool(source and str(source.get("数据域", "")) == domain)

            current_paths = []
            for public_path, internal_path in zip(relation.get("paths", []), internal.get("paths", [])):
                path = deepcopy(public_path)
                foreign_nodes: list[str] = []
                for node in path.get("nodes", []):
                    info = self.node_domain_info(node)
                    if info.get("domain") and info["domain"] != domain:
                        foreign_nodes.append(node)
                still_claimable = source_still_authorized and not foreign_nodes
                path["initial_permission_state"] = "still_claimable"
                path["initial_permission_label"] = "仍可领取"
                if current:
                    path["permission_state"] = "still_claimable" if still_claimable else "permission_lost"
                    path["permission_label"] = "仍可领取" if still_claimable else "已失去权限"
                if credential and path.get("path_id") in credential_path_ids and credential.get("status") == "active":
                    path["credential_access"] = "active"
                    path["credential_label"] = "本单凭据仍可读取"
                current_paths.append(path)
            relation["paths"] = current_paths
            relation["readable_paths"] = current_paths
            relation["claimable"] = source_still_authorized
            relation["current_authorized"] = source_still_authorized
            if not source_still_authorized:
                relation["current_permission_label"] = "来源授权已变更，原域不可继续领取"

        result = {key: deepcopy(value) for key, value in row.items()
                  if not key.startswith("_")}
        result["relations"] = relations
        result["claimable_relationships"] = relations
        result["viewer_domain"] = viewer_domain or domain
        result["reopened_at"] = now_iso() if current else None
        result["permission_legend"] = {
            "still_claimable": "仍可领取",
            "permission_lost": "已失去权限",
        }
        # 非发起域且没有有效本单凭据时，不返回可读路径细节。
        if viewer_domain and viewer_domain != domain and not credential:
            for relation in result["relations"]:
                relation["paths"] = []
                relation["readable_paths"] = []
                relation["path_visibility"] = "hidden_without_ticket_credential"
            result["paths"] = []
            result["readable_paths"] = []
            result["viewer_authorized"] = False
        else:
            result["viewer_authorized"] = True
        return result

    # ------------------------------------------------------------------
    # 工单与凭据
    # ------------------------------------------------------------------

    def find_credential(self, token_or_id: str | None) -> dict[str, Any] | None:
        if not token_or_id:
            return None
        text = str(token_or_id)
        for cred in store.rows("path_credentials"):
            if cred.get("token") == text or cred.get("credential_id") == text:
                return cred
        return None

    def credential_from_request(self, payload: dict[str, Any] | None = None,
                                headers: Any = None, query: dict[str, Any] | None = None
                                ) -> dict[str, Any] | None:
        payload = payload or {}
        query = query or {}
        token = payload.get("credential_token") or payload.get("token") or payload.get("credential")
        token = token or query.get("credential_token") or query.get("token") or query.get("credential")
        token = token or payload.get("credential_id") or query.get("credential_id")
        if headers is not None:
            token = token or headers.get("x-credential-token") or headers.get("x-credential-id")
            auth = headers.get("authorization", "") if hasattr(headers, "get") else ""
            if auth.lower().startswith("bearer "):
                token = token or auth[7:].strip()
            elif auth:
                token = token or auth.strip()
        return self.find_credential(token)

    def _issue_credential(self, ticket: dict[str, Any], path_ids: list[str],
                         issued_step: str, issued_to_domain: str,
                         previous: dict[str, Any] | None = None,
                         previous_end_step: str | None = None,
                         credential_type: str = "ticket_read_only") -> dict[str, Any]:
        seq = sum(1 for cred in store.rows("path_credentials")
                  if cred.get("ticket_id") == ticket["ticket_id"]) + 1
        credential_id = f"CRED-{ticket['ticket_no']}-{seq}"
        credential = {
            "id": _next_id("path_credentials"),
            "credential_id": credential_id,
            "token": credential_id if credential_type == "ticket_read_only" else None,
            "credential_type": credential_type,
            "access": "read",
            "access_label": "只读",
            "permissions": ["read"],
            "read_only": True,
            "can_read": True,
            "can_write": False,
            "can_write_lineage_edge": False,
            "scope": "ticket-only-confirmed-paths",
            "ticket_id": ticket["ticket_id"],
            "ticket_no": ticket["ticket_no"],
            "path_ids": list(path_ids),
            "issued_to_domain": issued_to_domain,
            "issued_to_owner": ticket.get("responsible_owner", ""),
            "issued_step": issued_step,
            "issued_at": now_iso(),
            "activated_step": None,
            "status": "active" if credential_type == "domain_authorization" else "issued",
            "status_label": "有效" if credential_type == "domain_authorization" else "已发放",
            "ended_step": previous_end_step if credential_type == "domain_authorization" and previous_end_step else None,
            "ended_at": None,
            "previous_credential_id": previous.get("credential_id") if previous else None,
            "previous_credential_ended_step": previous_end_step,
        }
        store.rows("path_credentials").append(credential)
        ticket.setdefault("credential_ids", []).append(credential_id)
        ticket.setdefault("credentials", []).append(deepcopy(credential))
        return credential

    def _sync_ticket_credentials(self, ticket: dict[str, Any]) -> None:
        ticket["credentials"] = [
            deepcopy(cred) for cred in store.rows("path_credentials")
            if cred.get("ticket_id") == ticket["ticket_id"]
        ]

    def _add_event(self, ticket: dict[str, Any], step: str, event_type: str,
                   actor: str = "", domain: str = "", detail: str = "",
                   credential: dict[str, Any] | None = None,
                   previous: dict[str, Any] | None = None,
                   previous_end_step: str | None = None) -> dict[str, Any]:
        event = {
            "id": len(ticket.setdefault("events", [])) + 1,
            "at": now_iso(),
            "step": step,
            "event_type": event_type,
            "actor": actor,
            "domain": domain,
            "detail": detail,
            "credential_id": (credential or {}).get("credential_id"),
            "previous_credential_id": (previous or {}).get("credential_id"),
            "previous_credential_ended_step": previous_end_step,
        }
        ticket["events"].append(event)
        return event

    def create_handoff(self, payload: dict[str, Any]) -> dict[str, Any]:
        check_ref = payload.get("check_id") or payload.get("check")
        relationship_id = payload.get("relationship_id") or payload.get("relation_id")
        check = self._find_check_row(check_ref) if check_ref else None

        relation: dict[str, Any] | None = None
        internal: dict[str, Any] | None = None
        if check is not None and relationship_id:
            for rel, intl in zip(check.get("relations", []), check.get("_internal_relations", [])):
                if rel.get("relationship_id") == relationship_id:
                    relation, internal = rel, intl
                    break
            if relation is None:
                return {"ok": False, "status_code": 404, "message": "可领取关系不存在"}
        else:
            # 兼容直接按源系统发起：取该域下全部真实路径。
            domain = str(payload.get("domain") or payload.get("数据域") or "").strip()
            source = self.find_source(payload.get("source_system_id") or payload.get("source_system"))
            if not domain or source is None:
                return {"ok": False, "status_code": 422,
                        "message": "生成交接工单需要 check_id/relationship_id，或数据域与源系统"}
            temp_check = self.create_check({"domain": domain, "source_system_id": source.get("id")})
            if not temp_check.get("relations"):
                return {"ok": False, "status_code": 404, "message": "该源系统没有可交接的血缘关系"}
            chosen_index = int(payload.get("relation_index", 0) or 0)
            relation = temp_check["relations"][min(chosen_index, len(temp_check["relations"]) - 1)]
            check = self._find_check_row(temp_check["check_id"])
            internal = next(item for item in check["_internal_relations"]
                            if item["relationship_id"] == relation["relationship_id"])

        domain = str(payload.get("domain") or relation.get("domain") or "").strip()
        requested_path_ids = payload.get("confirmed_path_ids") or payload.get("path_ids") or []
        all_path_ids = [path["path_id"] for path in relation.get("paths", [])]
        if requested_path_ids:
            path_ids = [path_id for path_id in requested_path_ids if path_id in all_path_ids]
        else:
            path_ids = all_path_ids
        if not path_ids:
            return {"ok": False, "status_code": 422,
                    "message": "交接请求必须关联至少一条真实可读路径"}

        confirmed_paths = [deepcopy(path) for path in relation["paths"]
                           if path["path_id"] in path_ids]
        restricted_count = int(relation.get("restricted_node_count", 0) or 0)
        ticket_id = _next_id("handoff_orders")
        ticket_no = str(payload.get("ticket_no") or f"HD-{ticket_id:04d}")
        source = self.find_source(relation.get("source_system_id")) or {}
        basis = self.authorization_basis(domain, source)
        ticket = {
            "id": ticket_id,
            "ticket_id": ticket_no,
            "ticket_no": ticket_no,
            "title": payload.get("title") or f"{relation.get('source_system')} 交付影响交接",
            "check_id": check.get("check_id") if check else None,
            "relationship_id": relation.get("relationship_id"),
            "domain": domain,
            "requested_by": payload.get("actor") or payload.get("requested_by") or "",
            "source_system_id": relation.get("source_system_id"),
            "source_system": relation.get("source_system"),
            "source_system_name": relation.get("source_system_name"),
            "responsible_domain": domain,
            "responsible_owner": relation.get("owner") or source.get("责任人", ""),
            "current_owner": relation.get("owner") or source.get("责任人", ""),
            "status": "待领用",
            "status_code": "pending_claim",
            "restricted_node_count": restricted_count,
            "restricted_count": restricted_count,
            "受限节点数": restricted_count,
            "restricted_summary": {
                "count": restricted_count,
                "restricted_count": restricted_count,
                "restricted_node_count": restricted_count,
                "message": "工单仅保存受限节点数量，不保存外域标识和资产名称",
            },
            "confirmed_path_ids": path_ids,
            "confirmed_paths": confirmed_paths,
            "authorization_basis": basis,
            "authorization_basis_snapshot_at": now_iso(),
            "confirmed_authorization_basis": None,
            "disposition": None,
            "claimed_by": None,
            "claimed_domain": None,
            "created_at": now_iso(),
            "closed_at": None,
            "events": [],
            "credential_ids": [],
            "credentials": [],
            "takeover": {"automatic_eligible": False, "pending_to_domain": None},
            "source_registration_id": None,
            "lineage_verification_id": None,
        }
        store.rows("handoff_orders").append(ticket)

        credential = self._issue_credential(
            ticket, path_ids, issued_step="生成工单", issued_to_domain=domain)
        self._add_event(ticket, "生成工单", "handoff_created",
                        actor=ticket["requested_by"], domain=domain,
                        detail="交接请求已关联源系统和真实可读路径，并发放限本单只读凭据",
                        credential=credential)
        self._sync_ticket_credentials(ticket)
        return self.public_ticket(ticket_no, viewer_domain=domain, credential_token=credential["token"])

    def _find_ticket(self, ref: Any) -> dict[str, Any] | None:
        if ref is None:
            return None
        text = str(ref)
        for ticket in store.rows("handoff_orders"):
            if ticket.get("ticket_no") == text or ticket.get("ticket_id") == text or str(ticket.get("id")) == text:
                return ticket
        return None

    def _viewer_credential(self, ticket: dict[str, Any], viewer_domain: str | None,
                           credential_token: str | None) -> dict[str, Any] | None:
        cred = self.find_credential(credential_token)
        if cred and cred.get("ticket_id") == ticket.get("ticket_id") and cred.get("status") != "ended":
            return cred
        return None

    def public_ticket(self, ref: Any, viewer_domain: str | None = None,
                      credential_token: str | None = None) -> dict[str, Any]:
        ticket = self._find_ticket(ref)
        if ticket is None:
            return {"ok": False, "status_code": 404, "message": "交接工单不存在"}
        cred = self._viewer_credential(ticket, viewer_domain, credential_token)
        result = deepcopy(ticket)
        self._sync_ticket_credentials(ticket)
        result["credentials"] = deepcopy(ticket.get("credentials", []))

        is_responsible_view = viewer_domain and viewer_domain == ticket.get("responsible_domain")
        is_original_domain_view = viewer_domain and viewer_domain == ticket.get("domain")
        can_see_paths = bool(cred) or is_responsible_view or (
            ticket.get("status") in {"已结案", "已移交"} and is_responsible_view)
        # 原申领域在未显式移交前始终可查看自己的已确认路径和凭据链。
        if is_original_domain_view and not ticket.get("handed_over"):
            can_see_paths = True

        if not can_see_paths:
            result["confirmed_paths"] = []
            result["path_visibility"] = "hidden_without_authorized_credential"
            # 结案快照里也保存了路径，必须同步脱敏，避免嵌套字段绕过视角控制。
            snapshot = result.get("confirmed_scope_snapshot")
            if isinstance(snapshot, dict):
                snapshot["confirmed_paths"] = []
                snapshot["path_visibility"] = "hidden_without_authorized_credential"
            verification = result.get("lineage_verification")
            if isinstance(verification, dict):
                verification["verified_edges"] = []
                verification["missing_edges"] = []
                verification["edge_visibility"] = "hidden_without_authorized_credential"
            # 不向无关查看方泄露凭据标识。
            result["credentials"] = []
            result.pop("active_credential", None)
        else:
            # 只回传本单只读凭据；域授权虚拟记录可保留审计。
            result["credentials"] = [
                item for item in result["credentials"]
                if item.get("credential_type") == "ticket_read_only"
            ]
            if cred and cred.get("token"):
                result["active_credential"] = deepcopy(cred)

        # 列表/外部视角仍可看到受限数量和接管状态。
        result["can_view_confirmed_paths"] = can_see_paths
        eligibility = self.takeover_eligibility(ticket["ticket_no"], viewer_domain)
        if isinstance(eligibility, dict) and eligibility.get("ok") is not False:
            result["takeover_eligibility"] = eligibility
        return result

    def list_tickets(self, viewer_domain: str | None = None) -> dict[str, Any]:
        items = [self.public_ticket(ticket["ticket_no"], viewer_domain=viewer_domain)
                 for ticket in store.rows("handoff_orders")]
        return {"items": items, "total": len(items), "domain": viewer_domain}

    def claim_ticket(self, ref: Any, payload: dict[str, Any]) -> dict[str, Any]:
        ticket = self._find_ticket(ref)
        if ticket is None:
            return {"ok": False, "status_code": 404, "message": "交接工单不存在"}
        actor = str(payload.get("actor") or payload.get("owner") or "")
        domain = str(payload.get("domain") or payload.get("claimed_domain") or "").strip()
        if ticket.get("status") == "已结案":
            return {"ok": False, "status_code": 409, "message": "工单已结案，不能重复领用"}

        pending_to = (ticket.get("takeover") or {}).get("pending_to_domain")
        if ticket.get("status") == "处理中" and ticket.get("claimed_domain") and not pending_to:
            if domain == ticket.get("claimed_domain"):
                return self.public_ticket(ref, domain, payload.get("credential_token"))
            return {"ok": False, "status_code": 409,
                    "message": f"工单已由 {ticket.get('claimed_domain')} 领用并锁定，不能重复领用"}

        handoff_cred = None
        if pending_to:
            if domain != pending_to:
                return {"ok": False, "status_code": 403,
                        "message": f"工单已指定移交给 {pending_to}，其他域不能领用"}
            handoff_cred = next((cred for cred in store.rows("path_credentials")
                                 if cred.get("ticket_id") == ticket["ticket_id"]
                                 and cred.get("issued_step") == "移交"
                                 and cred.get("status") == "issued"), None)
        elif ticket.get("status") == "处理中" and ticket.get("claimed_domain"):
            # 幂等：原领用方重复点击领用。
            if domain == ticket.get("claimed_domain"):
                return self.public_ticket(ref, domain, payload.get("credential_token"))
            return {"ok": False, "status_code": 409,
                    "message": f"工单已由 {ticket.get('claimed_domain')} 领用并锁定，不能重复领用"}
        elif domain and domain != ticket.get("domain"):
            return {"ok": False, "status_code": 403,
                    "message": "来源归属变化不产生单方接管资格；需原处置方发起移交"}

        # 第一次实际领用时，此前的全域只读核对授权在“实际领用”步骤结束，
        # 后续只保留限本单、仅覆盖确认路径的凭据。
        domain_auth = next((cred for cred in store.rows("path_credentials")
                            if cred.get("ticket_id") == ticket["ticket_id"]
                            and cred.get("credential_type") == "domain_authorization"), None)
        if domain_auth is None:
            domain_auth = self._issue_credential(
                ticket, [f"domain:{ticket.get('domain')}"], "实际领用",
                ticket.get("domain", ""), credential_type="domain_authorization")
            domain_auth["status"] = "ended"
            domain_auth["status_label"] = "已结束"
            domain_auth["ended_step"] = "实际领用"
            domain_auth["ended_at"] = now_iso()

        active_cred = handoff_cred or next((cred for cred in store.rows("path_credentials")
                                           if cred.get("ticket_id") == ticket["ticket_id"]
                                           and cred.get("credential_type") == "ticket_read_only"
                                           and cred.get("status") in {"issued", "active"}), None)
        if active_cred:
            active_cred["status"] = "active"
            active_cred["status_label"] = "有效"
            active_cred["activated_step"] = "实际领用"
            active_cred["activated_at"] = now_iso()

        event_previous = domain_auth
        event_previous_end = "实际领用"
        event_detail = "已实际领用；上一份域读授权在本领用步骤结束，本单只读凭据继续有效"
        if handoff_cred and handoff_cred.get("previous_credential_id"):
            event_previous = {"credential_id": handoff_cred.get("previous_credential_id")}
            event_previous_end = handoff_cred.get("previous_credential_ended_step") or "移交"
            event_detail = "接管方已实际领用；上一份凭据在移交步骤结束，新凭据在本领用步骤激活"

        ticket["status"] = "处理中"
        ticket["status_code"] = "in_progress"
        ticket["claimed_by"] = actor or ticket.get("responsible_owner")
        ticket["claimed_domain"] = domain or ticket.get("domain")
        ticket["responsible_domain"] = ticket["claimed_domain"]
        ticket["takeover"] = {"automatic_eligible": False, "pending_to_domain": None,
                              "last_accepted_at": now_iso()}
        self._add_event(
            ticket, "实际领用", "ticket_claimed", actor=actor, domain=ticket["claimed_domain"],
            detail=event_detail,
            credential=active_cred, previous=event_previous,
            previous_end_step=event_previous_end)
        self._sync_ticket_credentials(ticket)
        return self.public_ticket(ref, ticket["claimed_domain"], active_cred.get("token") if active_cred else None)

    def takeover_eligibility(self, ref: Any, viewer_domain: str | None) -> dict[str, Any]:
        ticket = self._find_ticket(ref)
        if ticket is None:
            return {"ok": False, "status_code": 404, "message": "交接工单不存在"}
        current_source = self.find_source(ticket.get("source_system_id"))
        source_current_domain = current_source.get("数据域") if current_source else None
        source_changed = bool(source_current_domain and source_current_domain != ticket.get("domain"))
        pending_to = (ticket.get("takeover") or {}).get("pending_to_domain")
        is_pending_target = bool(viewer_domain and pending_to == viewer_domain)
        requested = any(
            item.get("domain") == viewer_domain and item.get("status") == "待原处置方移交"
            for item in ticket.get("takeover_requests", [])
        ) if viewer_domain else False
        eligible = is_pending_target and ticket.get("status") != "已结案"
        return {
            "ok": True,
            "ticket_id": ticket["ticket_no"],
            "viewer_domain": viewer_domain,
            "source_ownership_changed": source_changed,
            "source_current_domain_hidden": source_changed and viewer_domain != source_current_domain,
            "automatic_takeover_eligible": False,
            "pending_handoff_to_domain": pending_to,
            "takeover_requested": requested,
            "can_request_takeover": ticket.get("status") != "已结案",
            "eligible": eligible,
            "takeover_eligible": eligible,
            "label": "已获得移交接管资格" if eligible else "未获得单方接管资格",
            "reason": ("原处置方已发起移交，可领用新凭据接管" if eligible else
                       "已领取未结案工单由原处置方锁定；源责任变更不自动转移处置责任，需显式移交"),
            "can_claim_new_assignment": True,
        }

    def request_takeover(self, ref: Any, payload: dict[str, Any]) -> dict[str, Any]:
        """新源责任域可以申请接管，但不自动夺走原领用单；需原处置方显式移交。"""
        ticket = self._find_ticket(ref)
        if ticket is None:
            return {"ok": False, "status_code": 404, "message": "交接工单不存在"}
        if ticket.get("status") == "已结案":
            return {"ok": False, "status_code": 409, "message": "工单已结案，无需接管"}
        domain = str(payload.get("domain") or payload.get("viewer_domain") or "").strip()
        request_row = {
            "id": len(ticket.setdefault("takeover_requests", [])) + 1,
            "requested_at": now_iso(),
            "domain": domain,
            "owner": payload.get("actor") or payload.get("owner") or "",
            "status": "待原处置方移交",
        }
        ticket["takeover_requests"].append(request_row)
        ticket.setdefault("takeover", {})["last_request"] = deepcopy(request_row)
        self._add_event(
            ticket, "申请接管", "takeover_requested",
            actor=request_row["owner"], domain=domain,
            detail="新源责任域申请接管未结单；在原处置方显式移交前不获得路径或处置权")
        self._sync_ticket_credentials(ticket)
        result = self.takeover_eligibility(ticket["ticket_no"], domain)
        result["request"] = request_row
        result["message"] = "接管申请已记录，等待原处置方移交；原本单只读凭据不因此失效"
        return result

    def handoff_ticket(self, ref: Any, payload: dict[str, Any]) -> dict[str, Any]:
        ticket = self._find_ticket(ref)
        if ticket is None:
            return {"ok": False, "status_code": 404, "message": "交接工单不存在"}
        if ticket.get("status") == "已结案":
            return {"ok": False, "status_code": 409, "message": "已结案工单不能移交"}
        target_domain = str(payload.get("target_domain") or payload.get("to_domain")
                            or payload.get("移交域") or "").strip()
        target_owner = str(payload.get("target_owner") or payload.get("to_owner")
                           or payload.get("责任人") or "").strip()
        if not target_domain:
            return {"ok": False, "status_code": 422, "message": "移交必须指定目标数据域"}

        actor_domain = str(payload.get("domain") or payload.get("actor_domain")
                           or ticket.get("responsible_domain") or "")
        token = payload.get("credential_token") or payload.get("token")
        cred = self.find_credential(token) if token else None
        if actor_domain != ticket.get("responsible_domain") and not (
                cred and cred.get("ticket_id") == ticket["ticket_id"]
                and cred.get("status") == "active"):
            return {"ok": False, "status_code": 403,
                    "message": "只有当前处置方或持有效本单凭据者可以移交"}

        previous = next((cred for cred in store.rows("path_credentials")
                         if cred.get("ticket_id") == ticket["ticket_id"]
                         and cred.get("credential_type") == "ticket_read_only"
                         and cred.get("status") == "active"), None)
        if previous is None:
            previous = next((cred for cred in store.rows("path_credentials")
                             if cred.get("ticket_id") == ticket["ticket_id"]
                             and cred.get("credential_type") == "ticket_read_only"
                             and cred.get("status") in {"issued", "active"}), None)
        if previous:
            previous["status"] = "ended"
            previous["status_label"] = "已结束"
            previous["ended_step"] = "移交"
            previous["ended_at"] = now_iso()

        new_cred = self._issue_credential(
            ticket, ticket.get("confirmed_path_ids", []), "移交", target_domain,
            previous=previous, previous_end_step="移交")
        ticket["handed_over"] = True
        ticket["handed_over_at"] = now_iso()
        ticket["previous_responsible_domain"] = ticket.get("responsible_domain")
        ticket["responsible_domain"] = target_domain
        ticket["responsible_owner"] = target_owner or ticket.get("responsible_owner")
        ticket["status"] = "处理中"
        ticket["takeover"] = {"automatic_eligible": False, "pending_to_domain": target_domain}
        self._add_event(
            ticket, "移交", "ticket_handoff", actor=payload.get("actor", ""),
            domain=actor_domain,
            detail=f"工单移交至 {target_domain}；上一份凭据在移交步骤结束，新凭据仍仅限本单和已确认路径",
            credential=new_cred, previous=previous, previous_end_step="移交")
        self._sync_ticket_credentials(ticket)
        return self.public_ticket(ref, target_domain, new_cred["token"])

    def read_with_credential(self, token: str, path_ids: list[str] | None = None) -> dict[str, Any]:
        cred = self.find_credential(token)
        if cred is None:
            return {"ok": False, "status_code": 401, "message": "凭据不存在"}
        if cred.get("access") not in READ_ACCESS_VALUES:
            return {"ok": False, "status_code": 403, "message": "凭据不具备只读权限"}
        if cred.get("status") == "ended":
            return {"ok": False, "status_code": 403,
                    "message": f"凭据已在「{cred.get('ended_step')}」步骤结束"}
        ticket = self._find_ticket(cred.get("ticket_id"))
        if ticket is None:
            return {"ok": False, "status_code": 404, "message": "凭据对应工单不存在"}
        allowed = set(cred.get("path_ids", []))
        requested = set(path_ids or allowed)
        forbidden = sorted(requested - allowed)
        if forbidden:
            return {"ok": False, "status_code": 403,
                    "message": "凭据只能读取本单已确认路径", "forbidden_path_ids": forbidden}
        paths = [deepcopy(path) for path in ticket.get("confirmed_paths", [])
                 if path.get("path_id") in requested]
        cred["last_used_at"] = now_iso()
        cred["use_count"] = int(cred.get("use_count", 0)) + 1
        return {
            "ok": True,
            "ticket_id": ticket["ticket_no"],
            "credential_id": cred["credential_id"],
            "access": "read",
            "can_write_lineage_edge": False,
            "paths": paths,
            "path_texts": [path.get("path_text") for path in paths],
            "restricted_node_count": ticket.get("restricted_node_count", 0),
            "restricted_summary": ticket.get("restricted_summary"),
        }

    # ------------------------------------------------------------------
    # 源授权变更与追溯
    # ------------------------------------------------------------------

    def change_source_authorization(self, source_ref: Any, payload: dict[str, Any]) -> dict[str, Any]:
        source = self.find_source(source_ref)
        if source is None:
            return {"ok": False, "status_code": 404, "message": "源系统不存在"}

        values = payload.get("values") if isinstance(payload.get("values"), dict) else payload
        new_domain = str(values.get("数据域") or values.get("domain") or values.get("to_domain") or "").strip()
        new_owner = str(values.get("责任人") or values.get("owner") or values.get("to_owner") or "").strip()
        credential_ref = (payload.get("credential_id") or payload.get("credential_token")
                          or values.get("credential_id") or values.get("credential_token"))
        ticket_ref = payload.get("ticket_id") or values.get("ticket_id")
        cred = self.find_credential(credential_ref) if credential_ref else None
        ticket = self._find_ticket(ticket_ref) if ticket_ref else None
        if cred and not ticket:
            ticket = self._find_ticket(cred.get("ticket_id"))
        if ticket and cred is None:
            # 调用方只带工单或登录头时，自动追溯到该单当前有效的只读凭据。
            cred = next((item for item in store.rows("path_credentials")
                         if item.get("ticket_id") == ticket.get("ticket_id")
                         and item.get("credential_type") == "ticket_read_only"
                         and item.get("status") in {"issued", "active"}), None)
            if cred and not credential_ref:
                credential_ref = cred.get("credential_id")

        old_domain = source.get("数据域", "")
        old_owner = source.get("责任人", "")
        if new_domain:
            source["数据域"] = new_domain
        if new_owner:
            source["责任人"] = new_owner

        change_id = _next_id("authorization_changes")
        change = {
            "id": change_id,
            "changed_at": now_iso(),
            "source_system_id": source.get("id"),
            "source_system": source.get("系统标识"),
            "from_domain": old_domain,
            "to_domain": new_domain or old_domain,
            "from_owner": old_owner,
            "to_owner": new_owner or old_owner,
            "reason": payload.get("reason") or values.get("reason") or "源系统责任交接",
            "ticket_id": ticket.get("ticket_no") if ticket else None,
            "check_id": (ticket or {}).get("check_id"),
            "credential_id": cred.get("credential_id") if cred else (credential_ref or None),
            "traceable_to_investigation_credential": bool(cred or credential_ref),
            "read_credentials_revoked": False,
            "retained_credential_ids": [],
        }
        # 源授权转移不撤销任何未结束的本单只读凭据。
        for candidate in store.rows("path_credentials"):
            if (candidate.get("ticket_id") == (ticket or {}).get("ticket_id")
                    and candidate.get("status") in {"issued", "active"}):
                change["retained_credential_ids"].append(candidate.get("credential_id"))
        store.rows("authorization_changes").append(change)
        # 直接在源系统登记行保留最近一次/全部追溯索引，方便通用资源详情和页面读取。
        source.setdefault("authorization_change_ids", []).append(change["id"])
        source["last_authorization_change_id"] = change["id"]
        source["last_authorization_change"] = deepcopy(change)
        source["last_trace_credential_id"] = change["credential_id"]
        source["trace_credential_id"] = change["credential_id"]
        source["授权变更追溯凭据"] = change["credential_id"]
        source["authorization_changes"] = deepcopy([
            row for row in store.rows("authorization_changes")
            if row.get("source_system_id") == source.get("id")
        ])

        if ticket:
            ticket.setdefault("authorization_change_ids", []).append(change_id)
            self._add_event(
                ticket, "源系统授权变更", "source_authorization_changed",
                actor=payload.get("actor", ""), domain=new_domain,
                detail="源系统数据域/责任人已变更；该变更可追溯到本单凭据，已发放只读凭据不撤销",
                credential=cred)
            self._sync_ticket_credentials(ticket)

        return {"ok": True, "message": "源系统授权已更新，变化已记录并可追溯到排查凭据",
                "change": change, "source": deepcopy(source)}

    def source_authorization_changes(self, source_ref: Any = None) -> dict[str, Any]:
        rows = store.rows("authorization_changes")
        source = self.find_source(source_ref) if source_ref is not None else None
        if source is not None:
            rows = [row for row in rows if row.get("source_system_id") == source.get("id")]
        elif source_ref is not None:
            rows = [row for row in rows if row.get("source_system") == str(source_ref)]
        return {"items": deepcopy(rows), "total": len(rows)}

    # ------------------------------------------------------------------
    # 结案、源关系登记与血缘核验
    # ------------------------------------------------------------------

    def close_ticket(self, ref: Any, payload: dict[str, Any]) -> dict[str, Any]:
        ticket = self._find_ticket(ref)
        if ticket is None:
            return {"ok": False, "status_code": 404, "message": "交接工单不存在"}
        if ticket.get("status") == "已结案":
            return self.public_ticket(ref, payload.get("domain"), payload.get("credential_token"))

        domain = str(payload.get("domain") or payload.get("actor_domain") or "").strip()
        token = payload.get("credential_token") or payload.get("token") or payload.get("credential_id")
        cred = self.find_credential(token) if token else None
        valid_cred = bool(cred and cred.get("ticket_id") == ticket["ticket_id"]
                          and cred.get("status") not in {"ended"})
        responsible = domain == ticket.get("responsible_domain")
        original_holder = (domain == ticket.get("domain") and not ticket.get("handed_over"))
        if not (valid_cred or responsible or original_holder):
            return {"ok": False, "status_code": 403,
                    "message": "只有当前处置方或持有效本单凭据的原领用方可以结案"}

        disposition = str(payload.get("disposition") or payload.get("conclusion")
                          or payload.get("处置结论") or "已按确认范围完成交付影响排查与处置")
        ticket["status"] = "已结案"
        ticket["status_code"] = "closed"
        ticket["closed_at"] = now_iso()
        ticket["closed_by"] = payload.get("actor") or domain or ticket.get("claimed_by")
        ticket["disposition"] = disposition
        # 不可变快照：后续源系统重新授权不得改写。
        ticket["confirmed_authorization_basis"] = deepcopy(ticket.get("authorization_basis"))
        ticket["confirmed_scope_snapshot"] = {
            "confirmed_path_ids": deepcopy(ticket.get("confirmed_path_ids", [])),
            "confirmed_paths": deepcopy(ticket.get("confirmed_paths", [])),
            "restricted_node_count": ticket.get("restricted_node_count", 0),
            "confirmed_at": now_iso(),
        }
        self._add_event(ticket, "结案处置", "ticket_closed",
                        actor=ticket["closed_by"], domain=domain,
                        detail=disposition, credential=cred if valid_cred else None)
        registration = self.apply_source_relation_registration(ticket["ticket_no"], payload)
        ticket["source_registration_id"] = registration.get("registration_id")
        self._sync_ticket_credentials(ticket)
        result = self.public_ticket(ref, domain or ticket.get("responsible_domain"), token)
        result["source_registration"] = registration
        result["message"] = "排查已结案，授权依据已封存；源系统登记已按确认范围更新来源关系"
        return result

    def apply_source_relation_registration(self, ticket_ref: Any,
                                           payload: dict[str, Any] | None = None) -> dict[str, Any]:
        ticket = self._find_ticket(ticket_ref)
        if ticket is None:
            return {"ok": False, "status_code": 404, "message": "工单不存在"}
        payload = payload or {}
        existing_id = ticket.get("source_registration_id")
        if existing_id:
            existing = next((row for row in store.rows("source_relation_registrations")
                              if row.get("registration_id") == existing_id), None)
            if existing:
                return {"ok": True, **deepcopy(existing)}

        reg_pk = _next_id("source_relation_registrations")
        registration_id = f"SRR-{reg_pk:04d}"
        relation_rows = []
        for path in ticket.get("confirmed_paths", []):
            for edge_info in path.get("edges", []):
                row = {
                    "id": _next_id("source_relation_rows"),
                    "registration_id": registration_id,
                    "ticket_id": ticket["ticket_no"],
                    "source_system_id": ticket.get("source_system_id"),
                    "path_id": path.get("path_id"),
                    "edge_id": edge_info.get("edge_id"),
                    "edge_key": edge_info.get("edge_key"),
                    "upstream": edge_info.get("upstream"),
                    "downstream": edge_info.get("downstream"),
                    "relation_scope": "confirmed-delivery-path",
                    "write_actor": "source_system_registry",
                    "created_at": now_iso(),
                    "status": "源系统已登记_待血缘核验",
                }
                store.rows("source_relation_rows").append(row)
                relation_rows.append(deepcopy(row))

        registration = {
            "id": reg_pk,
            "registration_id": registration_id,
            "ticket_id": ticket["ticket_no"],
            "check_id": ticket.get("check_id"),
            "source_system_id": ticket.get("source_system_id"),
            "source_system": ticket.get("source_system"),
            "confirmed_path_ids": ticket.get("confirmed_path_ids", []),
            "relation_count": len(relation_rows),
            "relations": relation_rows,
            "restricted_node_count": ticket.get("restricted_node_count", 0),
            "status": "源系统已登记_待血缘核验",
            "registered_by": "源系统登记",
            "registration_authority": "source_system_registry",
            "read_credential_used_for_write": False,
            "trace_credential_id": payload.get("credential_id") or payload.get("credential_token"),
            "created_at": now_iso(),
        }
        store.rows("source_relation_registrations").append(registration)
        source = self.find_source(ticket.get("source_system_id"))
        if source is not None:
            source["来源关系登记状态"] = "待血缘核验"
            ids = source.setdefault("source_relation_registration_ids", [])
            if registration_id not in ids:
                ids.append(registration_id)
        ticket["source_registration_id"] = registration_id
        self._add_event(ticket, "源系统登记更新来源关系", "source_relations_registered",
                        actor="源系统登记", domain=ticket.get("responsible_domain", ""),
                        detail=f"已按确认范围登记 {len(relation_rows)} 条来源关系，等待血缘核验接收")
        return {"ok": True, **deepcopy(registration)}

    def verify_lineage_for_ticket(self, ref: Any, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        ticket = self._find_ticket(ref)
        if ticket is None:
            return {"ok": False, "status_code": 404, "message": "工单不存在"}
        payload = payload or {}
        registration_id = ticket.get("source_registration_id")
        registration = next((row for row in store.rows("source_relation_registrations")
                             if row.get("registration_id") == registration_id), None)
        if registration is None:
            applied = self.apply_source_relation_registration(ref, payload)
            registration_id = applied["registration_id"]
            registration = next(row for row in store.rows("source_relation_registrations")
                                if row.get("registration_id") == registration_id)

        verified_edges: list[Any] = []
        missing_edges: list[Any] = []
        for relation in registration.get("relations", []):
            edge = store.find("lineage_graph", int(relation["edge_id"])) if relation.get("edge_id") is not None else None
            if edge is None:
                missing_edges.append(relation.get("edge_key") or relation.get("edge_id"))
                continue
            edge["status"] = "已登记"
            edge["pending"] = False
            edge["abnormal"] = False
            edge["血缘核验"] = {
                "ticket_id": ticket["ticket_no"],
                "registration_id": registration_id,
                "verified_at": now_iso(),
                "result": "接收源系统登记结果",
            }
            verified_edges.append(edge.get("血缘边标识") or edge.get("id"))

        verification_pk = _next_id("lineage_verifications")
        verification_id = f"LV-{verification_pk:04d}"
        passed = not missing_edges
        verification = {
            "id": verification_pk,
            "verification_id": verification_id,
            "ticket_id": ticket["ticket_no"],
            "registration_id": registration_id,
            "verified_at": now_iso(),
            "verified_by": payload.get("actor") or "血缘关系图",
            "status": "核验通过" if passed else "核验发现缺失",
            "accepted_source_registration": passed,
            "verified_edges": verified_edges,
            "missing_edges": missing_edges,
            "message": "血缘核验已接收源系统登记结果" if passed else "部分登记边在血缘图中缺失",
        }
        store.rows("lineage_verifications").append(verification)
        ticket["lineage_verification_id"] = verification_id
        ticket["lineage_verification"] = deepcopy(verification)
        registration["status"] = "血缘核验已接收" if passed else "核验异常"
        source = self.find_source(ticket.get("source_system_id"))
        if source is not None:
            source["来源关系登记状态"] = "血缘核验已接收" if passed else "核验异常"
        self._add_event(ticket, "血缘核验", "lineage_verified",
                        actor=verification["verified_by"],
                        domain=payload.get("domain") or ticket.get("responsible_domain", ""),
                        detail=verification["message"])
        self._sync_ticket_credentials(ticket)
        return {"ok": passed, **deepcopy(verification),
                "ticket": self.public_ticket(ref, payload.get("domain"), payload.get("credential_token"))}

    # ------------------------------------------------------------------
    # 影响分析批次
    # ------------------------------------------------------------------

    def create_impact_batch(self, payload: dict[str, Any]) -> dict[str, Any]:
        ticket = self._find_ticket(payload.get("ticket_id") or payload.get("ticket_no"))
        check = self._find_check_row(payload.get("check_id")) if payload.get("check_id") else None
        domain = str(payload.get("domain") or "")
        token = payload.get("credential_token") or payload.get("token") or payload.get("credential_id")
        cred = self.find_credential(token) if token else None

        if ticket is not None:
            domain = domain or ticket.get("responsible_domain", "")
            if cred is None:
                cred = next((c for c in store.rows("path_credentials")
                             if c.get("ticket_id") == ticket["ticket_id"]
                             and c.get("status") in {"issued", "active"}
                             and c.get("credential_type") == "ticket_read_only"), None)
            requested_ids = payload.get("path_ids") or (cred or {}).get("path_ids") or ticket.get("confirmed_path_ids", [])
            read_result = self.read_with_credential(cred["token"], requested_ids) if cred else {
                "ok": domain == ticket.get("responsible_domain"),
                "paths": ticket.get("confirmed_paths", []),
                "forbidden_path_ids": [],
            }
            obtained_paths = read_result.get("paths", []) if read_result.get("ok") else []
            obtained_ids = [path["path_id"] for path in obtained_paths]
            # 用当前血缘图重新计算该来源真实存在的路径。
            source = self.find_source(ticket.get("source_system_id"))
            current_raw = self.enumerate_source_paths(source, ticket.get("domain", "")) if source else []
            lineage_ids = {path["path_id"] for path in current_raw}
            missing = [path_id for path_id in obtained_ids if path_id not in lineage_ids]
            consistent = bool(read_result.get("ok")) and not read_result.get("forbidden_path_ids") and not missing
            batch_pk = _next_id("impact_batches")
            batch = {
                "id": batch_pk,
                "batch_id": f"IA-{batch_pk:04d}",
                "ticket_id": ticket["ticket_no"],
                "check_id": ticket.get("check_id"),
                "domain": domain,
                "credential_id": (cred or {}).get("credential_id"),
                "created_at": now_iso(),
                "requested_path_ids": requested_ids,
                "obtained_path_ids": obtained_ids,
                "lineage_path_ids": sorted(lineage_ids),
                "verified_path_ids": [path_id for path_id in obtained_ids if path_id in lineage_ids],
                "missing_path_ids": missing,
                "forbidden_path_ids": read_result.get("forbidden_path_ids", []),
                "obtained_paths": obtained_paths,
                "actual_obtained_paths": obtained_paths,
                "restricted_node_count": ticket.get("restricted_node_count", 0),
                "consistent": consistent,
                "status": "一致" if consistent else "不一致",
                "message": "影响分析批次已核对实际取得的血缘路径" if consistent else "实际取得路径与授权/血缘范围不一致",
            }
            store.rows("impact_batches").append(batch)
            return {"ok": True, **deepcopy(batch)}

        if check is not None:
            paths = check.get("paths", [])
            batch_pk = _next_id("impact_batches")
            batch = {
                "id": batch_pk,
                "batch_id": f"IA-{batch_pk:04d}",
                "check_id": check.get("check_id"),
                "domain": domain or check.get("domain"),
                "created_at": now_iso(),
                "requested_path_ids": [p["path_id"] for p in paths],
                "obtained_path_ids": [p["path_id"] for p in paths],
                "verified_path_ids": [p["path_id"] for p in paths],
                "missing_path_ids": [],
                "forbidden_path_ids": [],
                "obtained_paths": paths,
                "actual_obtained_paths": paths,
                "consistent": True,
                "status": "一致",
                "message": "影响分析批次已核对血缘结果中实际取得的路径",
            }
            store.rows("impact_batches").append(batch)
            return {"ok": True, **deepcopy(batch)}

        return {"ok": False, "status_code": 422,
                "message": "影响分析批次需要提供 ticket_id 或 check_id"}

    def list_batches(self) -> dict[str, Any]:
        rows = store.rows("impact_batches")
        return {"items": deepcopy(rows), "total": len(rows)}

    def register_node_domain(self, payload: dict[str, Any]) -> dict[str, Any]:
        node = str(payload.get("node") or payload.get("节点") or "").strip()
        domain = str(payload.get("domain") or payload.get("数据域") or "").strip()
        if not node or not domain:
            return {"ok": False, "status_code": 422, "message": "节点和数据域不能为空"}
        row = next((item for item in store.rows("lineage_node_domains") if item.get("node") == node), None)
        if row is None:
            row = {"id": _next_id("lineage_node_domains"), "node": node}
            store.rows("lineage_node_domains").append(row)
        row["domain"] = domain
        row["asset_name"] = payload.get("asset_name") or payload.get("资产名称") or node
        return {"ok": True, "item": deepcopy(row)}


domain_delivery_service = DomainDeliveryService()
