"""
Test environment defaults.

Set before any app module is imported, so tests never need a real .env
and never touch the local database file.
"""

import os

os.environ.setdefault("SECRET_KEY", "test-only-secret-key-not-for-production-use")
os.environ.setdefault("DATABASE_URL", "sqlite://")
