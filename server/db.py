from collections.abc import Iterator
import os

from dotenv import load_dotenv
import psycopg
from psycopg_pool import ConnectionPool

load_dotenv()

DATABASE_URL = os.environ["DATABASE_URL"]

# open=False defers TCP connections until FastAPI's lifespan calls pool.open().
pool = ConnectionPool(
    conninfo=DATABASE_URL,
    min_size=1,
    max_size=10,
    open=False,
)


def get_conn() -> Iterator[psycopg.Connection]:
    """FastAPI dependency: borrow one pooled connection for the request, then return it."""
    with pool.connection() as conn:
        yield conn
