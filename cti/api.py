"""FastAPI service: POST /analyze (replaces the optional Flask API), GET /health."""
from __future__ import annotations

import os

from fastapi import FastAPI
from pydantic import BaseModel, Field

from .agent import AnalystAgent
from .analyzer import MAX_TEXT, analyze

app = FastAPI(title="Cyber Threat Intelligence API", version="2.0.0")
agent = AnalystAgent()


class AnalyzeRequest(BaseModel):
    text: str = Field(min_length=1, max_length=MAX_TEXT)
    enrich: bool = True
    include_private_ips: bool = False
    brief: bool = True


@app.get("/health")
def health():
    return {"status": "ok", "llm": agent.llm.model if agent.llm else None}


@app.post("/analyze")
def analyze_report(req: AnalyzeRequest):
    result = analyze(req.text, enrich=req.enrich, include_private=req.include_private_ips)
    if req.brief:
        result["brief"] = agent.brief(result)
    return result


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("cti.api:app", host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8000")))
