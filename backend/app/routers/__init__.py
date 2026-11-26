"""业务路由汇总：专用交付排查路由先注册，随后是通用资源路由。"""
from __future__ import annotations

from app.routers import domain_delivery, resource

ROUTERS = [domain_delivery, resource]
