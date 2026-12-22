"""Fixtures for the Microsoft Account Sign-In tests."""

from collections.abc import Generator
from unittest.mock import AsyncMock, patch

import pytest


@pytest.fixture
def mock_setup_entry() -> Generator[AsyncMock]:
    """Mock setting up a Microsoft Account Sign-In config entry."""
    with patch(
        "homeassistant.components.microsoft_account_sign_in.async_setup_entry",
        return_value=True,
    ) as mock:
        yield mock
