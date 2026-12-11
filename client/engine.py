"""Stand-in for real processing. It only works with the decrypted service data (the asset)."""
import json


def analyse(asset_bytes: bytes, text: str) -> dict:
    asset = json.loads(asset_bytes)
    words = text.lower()
    matched = [k for k in asset["keywords"] if k in words]
    return {"engine": asset["engine"], "matched_keywords": matched,
            "score": round(len(matched) / len(asset["keywords"]), 2)}
