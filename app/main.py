import logging
import os
from contextlib import asynccontextmanager
from dataclasses import asdict
from typing import Literal
from uuid import UUID

from fastapi import FastAPI, HTTPException, Query, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.core.body_limit import BodyLimit
from app.database.store import Store
from app.models.requests import InspectionRequest, ScanRequest
from scanner.engine import scan
from scanner.parsers import InputError
from scanner.rules import CATALOG

log = logging.getLogger("cloudfence")


def create_app(url=None):
    @asynccontextmanager
    async def lifespan(api):
        api.state.store = Store(
            url or os.getenv("CLOUDFENCE_DATABASE_URL", "sqlite:///./data/cloudfence.sqlite3")
        )
        try:
            yield
        finally:
            api.state.store.engine.dispose()

    api = FastAPI(
        title="CloudFence",
        version="1.0.0",
        lifespan=lifespan,
        description="Local infrastructure configuration review. Upload source as UTF-8 JSON fields.",
    )
    api.add_middleware(BodyLimit)
    api.add_middleware(
        TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "[::1]", "api", "testserver"]
    )

    @api.exception_handler(RequestValidationError)
    async def validation_error(_, exc):
        return JSONResponse(
            {"detail": "Invalid request. Check field types, names and size limits in /docs."}, status_code=422
        )

    @api.get("/health")
    def health():
        return {"status": "ok", "aws_enabled": os.getenv("CLOUDFENCE_AWS_ENABLED", "").lower() == "true"}

    @api.get("/rules")
    def rules():
        return [asdict(rule) for rule in CATALOG.values()]

    @api.post("/scan", status_code=201)
    def submit(payload: ScanRequest):
        try:
            result = scan([(f.path, f.content) for f in payload.files], payload.account_scope)
        except InputError as exc:
            raise HTTPException(422, str(exc)) from None
        api.state.store.save(result)
        log.info("Completed scan %s with %d findings", result["id"], result["summary"]["total"])
        return result

    @api.get("/history")
    def history(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
        return api.state.store.history(limit, offset)

    @api.get("/scan/{scan_id}")
    def fetch(scan_id: UUID):
        result = api.state.store.get(str(scan_id))
        if result is None:
            raise HTTPException(404, "Scan not found.")
        return result

    @api.get("/scan/{scan_id}/findings")
    def findings(
        scan_id: UUID, severity: Literal["Critical", "High", "Medium", "Low", "Informational"] | None = None
    ):
        return [f for f in fetch(scan_id)["findings"] if severity is None or f["severity"] == severity]

    @api.get("/scan/{scan_id}/summary")
    def summary(scan_id: UUID):
        return fetch(scan_id)["summary"]

    @api.get("/scan/{scan_id}/report")
    def report(scan_id: UUID, format: Literal["json", "html", "sarif"] = "json"):
        from reports.export import render

        content, mime = render(fetch(scan_id), format)
        return Response(
            content,
            media_type=mime,
            headers={"Content-Disposition": f'attachment; filename="cloudfence-{scan_id}.{format}"'},
        )

    @api.post("/aws/inspect", status_code=201)
    def inspect_aws(payload: InspectionRequest):
        if not health()["aws_enabled"]:
            raise HTTPException(403, "Enable AWS inspection on the local API host first.")
        try:
            from botocore.exceptions import BotoCoreError

            from aws.inspector import inspect
        except ImportError:
            raise HTTPException(503, "Install the optional AWS dependencies on the API host.") from None
        try:
            result = inspect(payload.region, payload.services)
        except BotoCoreError:
            raise HTTPException(503, "AWS credential profile or session unavailable.") from None
        return api.state.store.save(result)

    return api


app = create_app()
