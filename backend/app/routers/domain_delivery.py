"""数据域授权交付排查专用接口。

除了语义化的 /api/domain-delivery 路径，也在 /api/lineage_graph 下暴露一组
短别名，方便从血缘页面或既有血缘模块前缀发起调用。
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.services.domain_delivery import domain_delivery_service as service

router = APIRouter(tags=["数据域授权交付排查"])


def _body(payload: Any) -> dict[str, Any]:
    return payload if isinstance(payload, dict) else {}


def _response(result: dict[str, Any] | Any) -> Any:
    if isinstance(result, dict) and result.get("ok") is False and "status_code" in result:
        status = int(result.pop("status_code"))
        return JSONResponse(status_code=status, content=result)
    return result


async def _payload(request: Request) -> dict[str, Any]:
    if request.method == "GET":
        return dict(request.query_params)
    try:
        data = await request.json()
    except Exception:
        data = {}
    if not isinstance(data, dict):
        data = {"value": data}
    # 同时允许 query 参数补充凭据。
    data.update({k: v for k, v in request.query_params.items() if k not in data})
    if not data.get("domain"):
        data["domain"] = (
            request.headers.get("x-data-domain")
            or request.headers.get("x-domain")
            or request.headers.get("x-actor-domain")
        )
    if not data.get("actor"):
        data["actor"] = request.headers.get("x-actor") or request.headers.get("x-user")
    return data


# ----------------------------------------------------------------------
# 元数据与重置
# ----------------------------------------------------------------------

@router.get("/api/domain-delivery/domains")
def domains() -> dict[str, Any]:
    return {"items": service.domains(), "domains": service.domains()}


@router.get("/api/domain-delivery/authorized-paths")
@router.get("/api/lineage_graph/authorized-paths")
def authorized_paths(domain: str, source_system_id: str | None = None,
                     source_system: str | None = None) -> Any:
    return _response(service.create_check({
        "domain": domain,
        "source_system_id": source_system_id or source_system,
    }))


@router.get("/api/domain-delivery/meta")
def meta() -> dict[str, Any]:
    return {"domains": service.domains(), "features": [
        "domain-check", "restricted-summary", "scoped-read-credential",
        "credential-chain", "takeover-eligibility", "impact-batch",
        "source-authorization-trace", "lineage-verification",
    ]}


@router.post("/api/domain-delivery/reset")
@router.post("/api/test/reset-domain-delivery")
@router.post("/api/reset")
def reset() -> dict[str, Any]:
    return service.reset()


# ----------------------------------------------------------------------
# 核对
# ----------------------------------------------------------------------

@router.post("/api/domain-delivery/checks")
@router.post("/api/domain-delivery/domain-check")
@router.post("/api/domain-delivery/domain-impact")
async def create_check(request: Request) -> Any:
    return _response(service.create_check(await _payload(request)))


@router.post("/api/lineage_graph/domain-check")
@router.post("/api/lineage_graph/domain_check")
@router.post("/api/lineage_graph/domain-impact")
@router.post("/api/lineage_graph/domain-delivery/checks")
async def lineage_create_check(request: Request) -> Any:
    return _response(service.create_check(await _payload(request)))


@router.get("/api/domain-delivery/checks")
def list_checks(domain: str | None = None, viewer_domain: str | None = None) -> dict[str, Any]:
    from app.store import store
    active_domain = viewer_domain or domain
    rows = store.rows("domain_checks")
    if active_domain:
        rows = [row for row in rows if row.get("domain") == active_domain]
    return {
        "items": [service.public_check(row["check_id"], active_domain) for row in rows],
        "total": len(rows),
        "domain": active_domain,
    }


@router.get("/api/domain-delivery/checks/{check_ref}")
def get_check(check_ref: str, domain: str | None = None, credential_token: str | None = None) -> Any:
    return _response(service.public_check(check_ref, domain, credential_token))


@router.post("/api/domain-delivery/checks/{check_ref}/reopen")
async def reopen_check(check_ref: str, request: Request) -> Any:
    payload = await _payload(request)
    return _response(service.reopen_check(
        check_ref, payload.get("domain") or payload.get("viewer_domain"),
        payload.get("credential_token") or payload.get("token")))


@router.get("/api/domain-delivery/checks/{check_ref}/reopen")
def reopen_check_get(check_ref: str, domain: str | None = None,
                     credential_token: str | None = None) -> Any:
    return _response(service.reopen_check(check_ref, domain, credential_token))


@router.get("/api/domain-delivery/checks/{check_ref}/paths/{path_id}")
@router.post("/api/domain-delivery/checks/{check_ref}/paths/{path_id}/open")
def open_check_path(check_ref: str, path_id: str, domain: str | None = None,
                    credential_token: str | None = None) -> Any:
    view = service.public_check(check_ref, domain, credential_token)
    if view.get("ok") is False:
        return _response(view)
    for relation in view.get("relations", []):
        for path in relation.get("paths", []):
            if path.get("path_id") == path_id:
                return {"ok": True, "check_id": check_ref, "relation_id": relation.get("relationship_id"), "path": path}
    return JSONResponse(status_code=404, content={"ok": False, "message": "有权路径不存在或当前视角不可见"})


@router.get("/api/lineage_graph/domain-check/{check_ref}")
def lineage_get_check(check_ref: str, domain: str | None = None,
                      credential_token: str | None = None) -> Any:
    return _response(service.public_check(check_ref, domain, credential_token))


# ----------------------------------------------------------------------
# 工单
# ----------------------------------------------------------------------

@router.post("/api/domain-delivery/handoffs")
@router.post("/api/domain-delivery/handoff-orders")
@router.post("/api/domain-delivery/tickets")
@router.post("/api/lineage_graph/domain-handoffs")
async def lineage_create_handoff(request: Request) -> Any:
    return _response(service.create_handoff(await _payload(request)))


@router.get("/api/domain-delivery/handoffs")
@router.get("/api/domain-delivery/handoff-orders")
@router.get("/api/domain-delivery/tickets")
def list_handoffs(domain: str | None = None, viewer_domain: str | None = None) -> Any:
    return service.list_tickets(viewer_domain or domain)


@router.get("/api/domain-delivery/handoffs/{ticket_ref}")
@router.get("/api/domain-delivery/handoff-orders/{ticket_ref}")
@router.get("/api/domain-delivery/tickets/{ticket_ref}")
def get_handoff(ticket_ref: str, domain: str | None = None,
                viewer_domain: str | None = None, credential_token: str | None = None) -> Any:
    return _response(service.public_ticket(
        ticket_ref, viewer_domain or domain, credential_token))


@router.post("/api/domain-delivery/handoffs/{ticket_ref}/claim")
async def claim_handoff(ticket_ref: str, request: Request) -> Any:
    return _response(service.claim_ticket(ticket_ref, await _payload(request)))


@router.post("/api/domain-delivery/handoffs/{ticket_ref}/receive")
async def receive_handoff(ticket_ref: str, request: Request) -> Any:
    return _response(service.claim_ticket(ticket_ref, await _payload(request)))


@router.post("/api/domain-delivery/handoffs/{ticket_ref}/handoff")
@router.post("/api/domain-delivery/handoffs/{ticket_ref}/transfer")
async def handoff_ticket(ticket_ref: str, request: Request) -> Any:
    return _response(service.handoff_ticket(ticket_ref, await _payload(request)))


@router.post("/api/domain-delivery/handoffs/{ticket_ref}/takeover")
async def takeover_ticket(ticket_ref: str, request: Request) -> Any:
    payload = await _payload(request)
    # 显式移交后的接受动作与领用同权；未移交时 claim 会拒绝单方接管。
    return _response(service.claim_ticket(ticket_ref, payload))


@router.get("/api/domain-delivery/handoffs/{ticket_ref}/takeover-eligibility")
def takeover_eligibility(ticket_ref: str, domain: str | None = None,
                         viewer_domain: str | None = None) -> Any:
    return _response(service.takeover_eligibility(ticket_ref, viewer_domain or domain))


@router.post("/api/domain-delivery/handoffs/{ticket_ref}/request-takeover")
async def request_takeover(ticket_ref: str, request: Request) -> Any:
    return _response(service.request_takeover(ticket_ref, await _payload(request)))


@router.post("/api/domain-delivery/handoffs/{ticket_ref}/close")
@router.post("/api/domain-delivery/handoffs/{ticket_ref}/dispose")
@router.post("/api/domain-delivery/handoffs/{ticket_ref}/settle")
@router.post("/api/domain-delivery/handoffs/{ticket_ref}/resolve")
async def close_handoff(ticket_ref: str, request: Request) -> Any:
    return _response(service.close_ticket(ticket_ref, await _payload(request)))


@router.post("/api/domain-delivery/handoffs/{ticket_ref}/register-source-relations")
async def register_relations(ticket_ref: str, request: Request) -> Any:
    return _response(service.apply_source_relation_registration(ticket_ref, await _payload(request)))


@router.post("/api/domain-delivery/handoffs/{ticket_ref}/verify-lineage")
@router.post("/api/domain-delivery/handoffs/{ticket_ref}/verify")
async def verify_handoff(ticket_ref: str, request: Request) -> Any:
    return _response(service.verify_lineage_for_ticket(ticket_ref, await _payload(request)))


# ----------------------------------------------------------------------
# 凭据读取与越权写边拦截
# ----------------------------------------------------------------------

@router.post("/api/domain-delivery/credentials/{token}/read")
async def credential_read(token: str, request: Request) -> Any:
    payload = await _payload(request)
    return _response(service.read_with_credential(token, payload.get("path_ids")))


@router.get("/api/domain-delivery/credentials/{token}/paths")
def credential_paths(token: str, path_id: list[str] | None = None) -> Any:
    return _response(service.read_with_credential(token, path_id))


@router.post("/api/domain-delivery/handoffs/{ticket_ref}/actions")
@router.post("/api/domain-delivery/tickets/{ticket_ref}/actions")
async def handoff_action(ticket_ref: str, request: Request) -> Any:
    payload = await _payload(request)
    action = str(payload.get("action") or "").strip().lower()
    if action in {"领用", "实际领用", "claim", "receive"}:
        return _response(service.claim_ticket(ticket_ref, payload))
    if action in {"移交", "转交", "handoff", "transfer"}:
        return _response(service.handoff_ticket(ticket_ref, payload))
    if action in {"接管", "takeover", "accept"}:
        return _response(service.claim_ticket(ticket_ref, payload))
    if action in {"申请接管", "request-takeover", "request_takeover"}:
        return _response(service.request_takeover(ticket_ref, payload))
    if action in {"结案", "处置", "结清", "close", "dispose", "settle", "resolve"}:
        return _response(service.close_ticket(ticket_ref, payload))
    if action in {"核验", "血缘核验", "verify", "verify-lineage"}:
        return _response(service.verify_lineage_for_ticket(ticket_ref, payload))
    if action in {"影响分析", "生成批次", "impact-batch", "batch"}:
        payload["ticket_id"] = ticket_ref
        return _response(service.create_impact_batch(payload))
    return JSONResponse(status_code=400, content={"ok": False, "message": f"不支持的交接动作：{payload.get('action')}"})


@router.post("/api/domain-delivery/lineage/edges")
async def write_lineage_edge_with_credential(request: Request) -> Any:
    payload = await _payload(request)
    cred = service.credential_from_request(payload, request.headers, dict(request.query_params))
    if cred and cred.get("access") in {"read", "只读", "ro", "readonly"}:
        return JSONResponse(status_code=403, content={
            "ok": False,
            "message": "只读领用凭据不能直接写边；请由源系统登记更新来源关系后走血缘核验接收",
            "credential_id": cred.get("credential_id"),
        })
    # 无凭据时不在此重复实现通用登记，引导使用既有资源接口。
    return JSONResponse(status_code=400, content={
        "ok": False,
        "message": "请使用 POST /api/lineage_graph 登记血缘边；本入口仅校验凭据写权限",
    })


# ----------------------------------------------------------------------
# 源授权变化追溯
# ----------------------------------------------------------------------

@router.post("/api/source_system/{source_ref}/authorization")
@router.post("/api/source_system/{source_ref}/transfer")
@router.post("/api/domain-delivery/sources/{source_ref}/authorization")
@router.post("/api/domain-delivery/sources/{source_ref}/transfer")
async def change_source_authorization(source_ref: str, request: Request) -> Any:
    payload = await _payload(request)
    credential = service.credential_from_request(payload, request.headers, dict(request.query_params))
    if credential:
        payload.setdefault("credential_id", credential.get("credential_id"))
    return _response(service.change_source_authorization(source_ref, payload))


@router.get("/api/domain-delivery/authorization-changes")
def all_authorization_changes() -> dict[str, Any]:
    return service.source_authorization_changes(None)


@router.get("/api/source_system/{source_ref}/authorization-changes")
def source_authorization_changes(source_ref: str) -> Any:
    return _response(service.source_authorization_changes(source_ref))


# ----------------------------------------------------------------------
# 影响分析批次与节点域登记
# ----------------------------------------------------------------------

@router.post("/api/domain-delivery/impact-batches")
@router.post("/api/lineage_graph/impact-batches")
@router.post("/api/lineage_graph/impact-analysis")
@router.post("/api/lineage_graph/impact_analysis")
@router.post("/api/lineage_graph/impact/batch")
async def create_impact_batch(request: Request) -> Any:
    return _response(service.create_impact_batch(await _payload(request)))


@router.get("/api/domain-delivery/impact-batches")
@router.get("/api/lineage_graph/impact-batches")
def list_impact_batches() -> dict[str, Any]:
    return service.list_batches()


@router.get("/api/domain-delivery/impact-batches/{batch_ref}")
def get_impact_batch(batch_ref: str) -> Any:
    for batch in service.list_batches()["items"]:
        if batch.get("batch_id") == batch_ref or str(batch.get("id")) == batch_ref:
            return {"ok": True, **batch}
    return JSONResponse(status_code=404, content={"ok": False, "message": "影响分析批次不存在"})


@router.post("/api/domain-delivery/node-domains")
async def register_node_domain(request: Request) -> Any:
    return _response(service.register_node_domain(await _payload(request)))


@router.get("/api/domain-delivery/node-domains")
def list_node_domains() -> dict[str, Any]:
    from app.store import store
    rows = store.rows("lineage_node_domains")
    return {"items": rows, "total": len(rows)}
