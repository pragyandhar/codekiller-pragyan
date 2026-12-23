"""False-Positive Trap FP-4: Proper `with open(...)`, non-blocking `asyncio.sleep`, and safe copy iteration."""
import asyncio


async def read_safe_config(path: str, items: dict):
    await asyncio.sleep(0.1)
    with open(path, "r", encoding="utf-8") as fh:
        raw = fh.read()
    to_remove = [k for k in items if k.startswith("tmp_")]
    for k in to_remove:
        del items[k]
    return raw
