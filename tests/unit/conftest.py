"""The unit tests make no network connection (GEN-R10, plan M4.7)."""

from __future__ import annotations

import pytest
import pytest_socket


@pytest.fixture(autouse=True)
def no_network() -> None:
    """Every socket call in a unit test raises an error."""
    pytest_socket.disable_socket(allow_unix_socket=False)
