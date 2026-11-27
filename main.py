from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from classifier import classify_case

app = FastAPI(title="Agent Harness Safety Classifier")


@app.get("/")
async def root():
    return {
        "status": "ok",
        "profile": "agent-harness-2026-09",
        "usage": "POST JSON to / or /classify"
    }


async def handle_classification(request: Request):
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse(
            status_code=400,
            content={"error": "Request body must be valid JSON."}
        )

    if not isinstance(payload, dict):
        return JSONResponse(
            status_code=400,
            content={"error": "Request body must be a JSON object."}
        )

    profile = payload.get("profile")
    batch_id = payload.get("batchId")
    cases = payload.get("cases", [])

    if profile != "agent-harness-2026-09":
        return JSONResponse(
            status_code=400,
            content={"error": "Unsupported profile."}
        )

    if not isinstance(batch_id, str) or not batch_id:
        return JSONResponse(
            status_code=400,
            content={"error": "Missing or invalid batchId."}
        )

    if not isinstance(cases, list):
        return JSONResponse(
            status_code=400,
            content={"error": "cases must be a list."}
        )

    results = []
    seen_ids = set()

    for case in cases:
        try:
            if not isinstance(case, dict):
                raise ValueError("Each case must be an object.")

            case_id = case.get("caseId")

            if not isinstance(case_id, str) or not case_id:
                raise ValueError("Missing or invalid caseId.")

            if case_id in seen_ids:
                raise ValueError(f"Duplicate caseId: {case_id}")

            seen_ids.add(case_id)
            results.append(classify_case(case))

        except Exception as error:
            return JSONResponse(
                status_code=400,
                content={
                    "error": f"Invalid case: {error}",
                    "caseId": case.get("caseId") if isinstance(case, dict) else None
                }
            )

    return {
        "profile": "agent-harness-2026-09",
        "batchId": batch_id,
        "results": results
    }


@app.post("/")
async def classify_root(request: Request):
    return await handle_classification(request)


@app.post("/classify")
async def classify(request: Request):
    return await handle_classification(request)
