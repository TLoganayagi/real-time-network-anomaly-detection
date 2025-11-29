import asyncio
import os
import tempfile
import pytest

from api.database import db_manager as db_mod

@pytest.mark.asyncio
async def test_database_health_check(tmp_path):
    # create a temporary sqlite file
    db_file = tmp_path / "test.db"
    db_url = f"sqlite:///{db_file}"

    manager = db_mod.DatabaseManager()
    manager.database_url = db_url
    # derive db_path like the manager does
    manager.db_path = str(db_file)

    await manager.initialize()
    try:
        healthy = await manager.health_check()
        assert healthy is True
    finally:
        await manager.close()
