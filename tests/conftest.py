from pathlib import Path

import pytest

from scanner.cli import collect
from scanner.engine import scan

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def vulnerable():
    return scan(collect(ROOT / "examples/vulnerable"), account_scope=True)


@pytest.fixture(scope="session")
def secure():
    return scan(collect(ROOT / "examples/secure"), account_scope=True)
