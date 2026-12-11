"""Licensed HTTP service (FastAPI). Every request is checked against the license, offline.

Run:  uvicorn client.service:app --port 8000
"""
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from client.engine import analyse
from client.guard import LicenseGuard
from common.license_format import LicenseError


class AnalyseIn(BaseModel):
    text: str


def create_app(guard: LicenseGuard | None = None) -> FastAPI:
    guard = guard or LicenseGuard(verify_code=True)
    app = FastAPI(title="Innefu licensed client service",
                  description="Each endpoint runs only if the offline license allows it.")

    @app.get("/license")
    def license_status():
        try:
            st = guard.check()
        except LicenseError as e:
            raise HTTPException(status_code=403, detail=str(e))
        lic = st.license
        return {"license_id": lic.license_id, "customer": lic.customer, "state": st.state,
                "services": lic.features, "expires_at": lic.expires_at, "days_left": st.days_left,
                "license_file_immutable": st.immutable_attr}

    @app.post("/services/{feature}")
    def run_service(feature: str, body: AnalyseIn):
        try:
            asset = guard.require(feature)
        except LicenseError as e:
            raise HTTPException(status_code=403, detail=str(e))
        return {"service": feature, **analyse(asset, body.text)}

    return app


app = create_app()
