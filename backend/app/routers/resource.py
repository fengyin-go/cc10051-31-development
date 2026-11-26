"""统一资源接口：查询、导出、登记和动作按模块 key 分派到领域服务。"""
from __future__ import annotations

import csv
import io
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse

from app.schemas import ActionPayload, ActionResult, EntryPayload, PageResult
from app.services import service_for
from app.services.domain_delivery import domain_delivery_service

router = APIRouter(prefix="/api", tags=["业务资源"])


def require_service(module: str):
    service = service_for(module)
    if service is None:
        raise HTTPException(status_code=404, detail=f"未知业务模块：{module}")
    return service


@router.get("/{module}", response_model=PageResult[dict])
def list_entries(
    module: str,
    request: Request,
    keyword: str | None = Query(default=None),
    status: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=200),
) -> PageResult[dict]:
    service = require_service(module)
    filters = {
        key: value.strip()
        for key, value in request.query_params.items()
        if key in service.LIST_FIELDS and value.strip()
    }
    items, total = service.list_entries(
        filters=filters, keyword=keyword, status=status, page=page, size=size)
    return PageResult(items=items, total=total, page=page, size=size)


@router.get("/{module}/export")
def export_entries(
    module: str,
    request: Request,
    keyword: str | None = Query(default=None),
    status: str | None = Query(default=None),
) -> StreamingResponse:
    service = require_service(module)
    filters = {
        key: value.strip()
        for key, value in request.query_params.items()
        if key in service.LIST_FIELDS and value.strip()
    }
    items, _ = service.list_entries(
        filters=filters, keyword=keyword, status=status, page=1, size=1_000_000)
    output = io.StringIO()
    output.write("\ufeff")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(["id", *service.LIST_FIELDS, "status"])
    for item in items:
        values = [item.get("id"), *(item.get(field, "") for field in service.LIST_FIELDS),
                  item.get("status", "")]
        writer.writerow([
            "'" + str(value) if str(value or "").startswith(("=", "+", "-", "@")) else value
            for value in values
        ])
    return StreamingResponse(
        iter([output.getvalue()]), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{module}.csv"'},
    )


@router.get("/{module}/{entry_id}", response_model=dict)
def get_entry(module: str, entry_id: int) -> dict[str, Any]:
    service = require_service(module)
    entry = service.get_entry(entry_id)
    if entry is None:
        raise HTTPException(status_code=404, detail=f"{service.ENTITY} {entry_id} 不存在或已归档")
    return entry


@router.post("/{module}", response_model=ActionResult)
def create_entry(module: str, payload: EntryPayload, request: Request) -> ActionResult | JSONResponse:
    service = require_service(module)
    auth_payload = {
        **(payload.values if isinstance(payload.values, dict) else {}),
        **payload.model_dump(exclude_none=True),
    }
    credential = domain_delivery_service.credential_from_request(
        auth_payload, request.headers, dict(request.query_params))
    if module == "lineage_graph" and credential and credential.get("access") in {"read", "只读", "ro", "readonly"}:
        return JSONResponse(status_code=403, content={
            "ok": False,
            "message": "只读领用凭据不能直接写边；请由源系统登记更新来源关系并通过血缘核验接收",
            "credential_id": credential.get("credential_id"),
        })
    entry, missing = service.create_entry(payload.values)
    if missing:
        return ActionResult(ok=False, message=f"缺少必填字段：{'、'.join(missing)}")
    return ActionResult(ok=True, message=f"{service.ENTITY}已登记", entry=entry)


@router.patch("/{module}/{entry_id}", response_model=ActionResult)
@router.put("/{module}/{entry_id}", response_model=ActionResult)
async def update_entry(module: str, entry_id: int, request: Request) -> ActionResult | JSONResponse:
    service = require_service(module)
    try:
        data = await request.json()
    except Exception:
        data = {}
    payload = data if isinstance(data, dict) else {}
    values = payload.get("values") if isinstance(payload.get("values"), dict) else payload
    credential = domain_delivery_service.credential_from_request(
        payload if isinstance(payload, dict) else {}, request.headers, dict(request.query_params))
    if credential and not payload.get("credential_id"):
        payload["credential_id"] = credential.get("credential_id")
    if module == "lineage_graph" and credential and credential.get("access") in {"read", "只读", "ro", "readonly"}:
        return JSONResponse(status_code=403, content={
            "ok": False,
            "message": "只读领用凭据不能直接改写血缘边；请走源系统登记与血缘核验流程",
            "credential_id": credential.get("credential_id"),
        })

    # 源系统数据域/责任人变化必须形成授权变更记录，并允许追溯到排查凭据。
    if module == "source_system" and (
        "数据域" in values or "责任人" in values or "domain" in values or "owner" in values
    ):
        change_result = domain_delivery_service.change_source_authorization(entry_id, payload)
        if change_result.get("ok") is False:
            raise HTTPException(status_code=int(change_result.get("status_code", 400)),
                                detail=change_result.get("message"))

    entry = service.update_entry(entry_id, values)
    if entry is None:
        raise HTTPException(status_code=404, detail=f"{service.ENTITY} {entry_id} 不存在或已归档")
    return ActionResult(ok=True, message=f"{service.ENTITY}已更新", entry=entry)


@router.post("/{module}/{entry_id}/actions", response_model=ActionResult)
def run_action(module: str, entry_id: int, payload: ActionPayload, request: Request) -> ActionResult | JSONResponse:
    service = require_service(module)
    auth_payload = {
        **payload.model_dump(exclude_none=True),
        **(payload.model_extra or {}),
    }
    credential = domain_delivery_service.credential_from_request(
        auth_payload, request.headers, dict(request.query_params))
    if credential:
        auth_payload.setdefault("credential_id", credential.get("credential_id"))
    if module == "lineage_graph" and credential and credential.get("access") in {"read", "只读", "ro", "readonly"}:
        return JSONResponse(status_code=403, content={
            "ok": False,
            "message": "只读领用凭据不能直接写边或改边；请走源系统登记与血缘核验流程",
            "credential_id": credential.get("credential_id"),
        })
    transfer_actions = {"转交", "移交", "源责任转交", "变更数据域", "变更授权", "transfer", "handoff"}
    if module == "source_system" and payload.action.strip() in transfer_actions:
        result = domain_delivery_service.change_source_authorization(entry_id, auth_payload)
        if result.get("ok") is False:
            return JSONResponse(status_code=int(result.get("status_code", 400)), content=result)
        return ActionResult(ok=True, message=result.get("message", "源系统授权已变更"),
                            entry=result.get("source"))

    entry, message = service.run_action(entry_id, payload.action.strip())
    return ActionResult(ok=entry is not None, message=message, entry=entry)
