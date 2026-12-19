"""The Microsoft Entra ID Sign-In integration."""

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Set up Microsoft Entra ID Sign-In from a config entry."""


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Unload Microsoft Entra ID Sign-In."""
