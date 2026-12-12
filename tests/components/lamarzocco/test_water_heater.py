"""Tests for the La Marzocco water heater."""

from unittest.mock import MagicMock, patch

from pylamarzocco.const import MachineMode, WidgetType
from pylamarzocco.exceptions import RequestNotSuccessful
from pylamarzocco.models import BluetoothMachineTelemetry
import pytest
from pytest_homeassistant.common import MockConfigEntry, snapshot_platform
from syrupy.assertion import SnapshotAssertion

from homeassistant.components.water_heater import (
    DOMAIN as WATER_HEATER_DOMAIN,
    STATE_ECO,
    STATE_ELECTRIC,
    WaterHeaterService,
    WaterHeaterServiceArgument,
    WaterHeaterStateAttribute,
)
from homeassistant.const import STATE_OFF, STATE_UNAVAILABLE, Platform, TargetKey
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er

from . import async_init_integration

ENTITY_ID = "water_heater.gs012345_coffee_boiler"

pytestmark = pytest.mark.usefixtures(
    "mock_websocket_terminated", "mock_ble_device_from_address"
)


async def test_water_heater(
    hass: HomeAssistant,
    mock_config_entry_bluetooth: MockConfigEntry,
    entity_registry: er.EntityRegistry,
    snapshot: SnapshotAssertion,
) -> None:
    """Test the La Marzocco water heater."""
    with patch(
        "homeassistant.components.lamarzocco.PLATFORMS", [Platform.WATER_HEATER]
    ):
        await async_init_integration(hass, mock_config_entry_bluetooth)
    await snapshot_platform(
        hass, entity_registry, snapshot, mock_config_entry_bluetooth.entry_id
    )


async def test_no_water_heater_without_bluetooth(
    hass: HomeAssistant,
    mock_lamarzocco: MagicMock,
    mock_config_entry: MockConfigEntry,
) -> None:
    """Test the water heater is not created without Bluetooth."""
    await async_init_integration(hass, mock_config_entry)

    assert hass.states.get(ENTITY_ID) is None


async def test_water_heater_follows_bluetooth_connection(
    hass: HomeAssistant,
    mock_lamarzocco: MagicMock,
    mock_config_entry_bluetooth: MockConfigEntry,
) -> None:
    """Test the water heater is only available while Bluetooth is connected."""
    await async_init_integration(hass, mock_config_entry_bluetooth)
    connection_callback = (
        mock_lamarzocco.register_bluetooth_connection_callback.call_args.args[0]
    )

    mock_lamarzocco.bluetooth_connected = False
    connection_callback(False)
    await hass.async_block_till_done()

    assert (state := hass.states.get(ENTITY_ID))
    assert state.state == STATE_UNAVAILABLE

    mock_lamarzocco.bluetooth_connected = True
    connection_callback(True)
    await hass.async_block_till_done()

    assert (state := hass.states.get(ENTITY_ID))
    assert state.state != STATE_UNAVAILABLE


@pytest.mark.parametrize(
    ("machine_mode", "operation"),
    [
        pytest.param(MachineMode.BREWING_MODE, STATE_ELECTRIC, id="brewing"),
        pytest.param(MachineMode.ECO_MODE, STATE_ECO, id="eco"),
        pytest.param(MachineMode.STANDBY, STATE_OFF, id="standby"),
    ],
)
async def test_water_heater_operation(
    hass: HomeAssistant,
    mock_lamarzocco: MagicMock,
    mock_config_entry_bluetooth: MockConfigEntry,
    machine_mode: MachineMode,
    operation: str,
) -> None:
    """Test the operation follows the machine mode."""
    mock_lamarzocco.dashboard.config[WidgetType.CM_MACHINE_STATUS].mode = machine_mode
    await async_init_integration(hass, mock_config_entry_bluetooth)

    assert (state := hass.states.get(ENTITY_ID))
    assert state.state == operation


async def test_water_heater_current_temperature(
    hass: HomeAssistant,
    mock_lamarzocco: MagicMock,
    mock_config_entry_bluetooth: MockConfigEntry,
) -> None:
    """Test the current temperature follows the Bluetooth telemetry."""
    await async_init_integration(hass, mock_config_entry_bluetooth)
    _, telemetry_callback = (
        mock_lamarzocco.connect_bluetooth_shot_counter.call_args.args
    )

    telemetry = BluetoothMachineTelemetry(coffee_boiler_temperature=93.4)
    mock_lamarzocco.bluetooth_telemetry = telemetry
    telemetry_callback(telemetry)
    await hass.async_block_till_done()

    assert (state := hass.states.get(ENTITY_ID))
    assert state.attributes[WaterHeaterStateAttribute.CURRENT_TEMPERATURE] == 93.4


async def test_set_temperature(
    hass: HomeAssistant,
    mock_lamarzocco: MagicMock,
    mock_config_entry_bluetooth: MockConfigEntry,
) -> None:
    """Test setting the coffee target temperature."""
    await async_init_integration(hass, mock_config_entry_bluetooth)

    await hass.services.async_call(
        WATER_HEATER_DOMAIN,
        WaterHeaterService.SET_TEMPERATURE,
        {
            TargetKey.ENTITY_ID: ENTITY_ID,
            WaterHeaterServiceArgument.TEMPERATURE: 94,
        },
        blocking=True,
    )

    mock_lamarzocco.set_coffee_target_temperature.assert_called_once_with(
        temperature=94
    )


@pytest.mark.parametrize(
    "result",
    [
        pytest.param(RequestNotSuccessful(""), id="exception"),
        # the library returns False when neither Bluetooth nor the cloud succeeded
        pytest.param(False, id="unsuccessful"),
    ],
)
async def test_set_temperature_error(
    hass: HomeAssistant,
    mock_lamarzocco: MagicMock,
    mock_config_entry_bluetooth: MockConfigEntry,
    result: Exception | bool,
) -> None:
    """Test an error while setting the coffee target temperature."""
    await async_init_integration(hass, mock_config_entry_bluetooth)
    mock_lamarzocco.set_coffee_target_temperature.side_effect = [result]

    with pytest.raises(
        HomeAssistantError,
        match="Error while setting the coffee target temperature to 94",
    ):
        await hass.services.async_call(
            WATER_HEATER_DOMAIN,
            WaterHeaterService.SET_TEMPERATURE,
            {
                TargetKey.ENTITY_ID: ENTITY_ID,
                WaterHeaterServiceArgument.TEMPERATURE: 94,
            },
            blocking=True,
        )
