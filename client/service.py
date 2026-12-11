"""Licensed HTTP service (FastAPI). Every request is checked against the license, offline.

Run:  uvicorn client.service:app --port 8000
"""
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from client.engine import analyse
from client.guard import LicenseGuard
from common import watermark
from common.license_format import LicenseError


class AnalyseIn(BaseModel):
    text: str


def create_app(guard: LicenseGuard | None = None) -> FastAPI:
    guard = guard or LicenseGuard(verify_code=True)
    app = FastAPI(title="Innefu licensed client service",
                  description="Each endpoint runs only if the offline license allows it. "
                              "Every result is watermarked with the license that produced it.")

    @app.get("/license")
    def license_status():
        try:
            st = guard.check()
        except LicenseError as e:
            raise HTTPException(status_code=403, detail=str(e))
        lic = st.license
        return {"license_id": lic.license_id, "customer": lic.customer, "state": st.state,
                "services": lic.features, "data_period": lic.data_epoch,
                "expires_at": lic.expires_at, "days_left": st.days_left,
                "license_file_immutable": st.immutable_attr}

    @app.post("/services/{feature}")
    def run_service(feature: str, body: AnalyseIn):
        try:
            service = guard.require(feature)
            result, report = analyse(service, body.text, guard)
            return watermark.stamp(result, report, guard.license.license_id, guard.watermark_key())
        except LicenseError as e:
            raise HTTPException(status_code=403, detail=str(e))

    return app


app = create_app()
