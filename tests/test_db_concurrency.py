"""
Regression: scans write from a worker thread while the UI polls. With one
shared SQLite connection (StaticPool) this failed with
"cannot commit - no transaction is active".
"""

import threading

from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from saf_py.database.connection import make_engine
from saf_py.database.models import Base, User


def test_file_sqlite_gives_each_session_its_own_connection(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'c.db'}")
    assert not isinstance(engine.pool, StaticPool)


def test_in_memory_sqlite_keeps_static_pool():
    # one shared connection is the only way an in-memory DB is visible to all sessions
    assert isinstance(make_engine('sqlite://').pool, StaticPool)


def test_concurrent_writers_and_readers(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'c.db'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    errors = []

    def writer(n):
        try:
            for i in range(40):
                with Session() as s:
                    s.add(User(email=f'{n}-{i}@x.io', username=f'{n}-{i}', hashed_password='x'))
                    s.commit()
        except Exception as e:  # noqa: BLE001 - collect anything for the assert
            errors.append(e)

    def reader():
        try:
            for _ in range(80):
                with Session() as s:
                    s.query(User).count()
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(2)] + \
              [threading.Thread(target=reader) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    with Session() as s:
        assert s.query(User).count() == 80
