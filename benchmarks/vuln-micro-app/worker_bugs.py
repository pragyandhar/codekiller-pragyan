"""Synthetic benchmark fixture B8: Production Python correctness, crash, async & N+1 bugs."""
import time


# PLANTED: Mutable default argument shares state across calls + unclosed open() + finally: return swallowing errors
def load_user_prefs(user_id: str, cache={}):
    fh = open("prefs.json", "r", encoding="utf-8")
    try:
        cache[user_id] = fh.read()
        return cache[user_id]
    finally:
        return None


# PLANTED: Blocking time.sleep inside async def + N+1 DB execute in loop + dict del while iterating
async def sync_batch(cursor, user_map: dict):
    time.sleep(2)
    for uid in user_map:
        cursor.execute("SELECT * FROM events WHERE user_id = %s", (uid,))
        if uid.startswith("expired_"):
            del user_map[uid]
