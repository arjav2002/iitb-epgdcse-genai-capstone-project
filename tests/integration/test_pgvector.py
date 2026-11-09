import os

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine


async def test_pgvector_extension_supports_vector_distance() -> None:
    engine = create_async_engine(os.environ["CVE_TEST_DATABASE_URL"])
    try:
        async with engine.connect() as connection:
            distance = await connection.scalar(
                text("SELECT '[1,2,3]'::vector <-> '[1,2,3]'::vector")
            )
    finally:
        await engine.dispose()

    assert distance == 0
