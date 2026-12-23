"""False-Positive Trap FP-2: Parameterized SQL + non-security ETag cache key MD5."""
import hashlib


def fetch_public_catalog(cursor, category: str):
    cursor.execute("SELECT id, title FROM catalog WHERE category = %s", (category,))
    return cursor.fetchall()


def compute_etag(body: bytes) -> str:
    # Non-security HTTP cache ETag only (never used for auth/passwords/integrity)
    return hashlib.md5(body).hexdigest()
