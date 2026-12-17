import socket
from pathlib import Path

import pytest

from sae.detect import detect
from sae.generate import generate
from sae.store import connect


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def reject_network(*args, **kwargs):
        pytest.fail("Tests must not access the network")

    monkeypatch.setattr(socket.socket, "connect", reject_network)
    monkeypatch.setattr(socket.socket, "connect_ex", reject_network)


@pytest.fixture
def audit_db(tmp_path):
    path = tmp_path / "synthetic.db"
    generate(path, 1075)
    with connect(path) as db:
        detect(db)
        yield db
    db.close()


@pytest.fixture
def benchmark_fixture():
    return Path(__file__).parent / "fixtures" / "benchmark.json"
