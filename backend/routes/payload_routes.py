from fastapi import APIRouter, Depends, HTTPException
from pathlib import Path
import json

from auth.auth import get_current_user

router = APIRouter(prefix="/api/payloads", tags=["Payloads"])

PAYLOADS_PATH = Path(__file__).resolve().parents[1] / "scanner" / "payloads.json"


def _load_payloads() -> dict:
    try:
        return json.loads(PAYLOADS_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


@router.get("")
def list_payloads():
    return _load_payloads()


@router.post("/{category}")
def add_payload(category: str, payload: str, current_user=Depends(get_current_user)):
    data = _load_payloads()
    if category not in data:
        data[category] = []
    if payload in data[category]:
        raise HTTPException(status_code=400, detail="Payload already exists")

    data[category].append(payload)
    PAYLOADS_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"ok": True}


@router.delete("/{category}")
def remove_payload(category: str, payload: str, current_user=Depends(get_current_user)):
    data = _load_payloads()
    if category not in data or payload not in data[category]:
        raise HTTPException(status_code=404, detail="Payload not found")

    data[category].remove(payload)
    PAYLOADS_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"ok": True}
