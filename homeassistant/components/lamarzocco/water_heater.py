"""Water heater platform for La Marzocco espresso machines."""

from dataclasses import dataclass
from typing import Any, cast, override

from pylamarzocco.const import MachineMode, WidgetType
from pylamarzocco.exceptions import LaMarzoccoError
from pylamarzocco.models import CoffeeBoiler, MachineStatus

from homeassistant.components.water_heater import (
    STATE_ECO,
    STATE_ELECTRIC,
    WaterHeaterEntity,
    WaterHeaterEntityDescription,
    WaterHeaterEntityFeature,
    WaterHeaterServiceArgument,
)
from homeassistant.const import STATE_OFF, UnitOfTemperature
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .const import DOMAIN
from .coordinator import (
    LaMarzoccoBluetoothUpdateCoordinator,
    LaMarzoccoConfigEntry,
    LaMarzoccoUpdateCoordinator,
)
from .entity import LaMarzoccoEntity, LaMarzoccoEntityDescription

PARALLEL_UPDATES = 1

MACHINE_MODE_TO_OPERATION = {
    MachineMode.BREWING_MODE: STATE_ELECTRIC,
    MachineMode.ECO_MODE: STATE_ECO,
    MachineMode.STANDBY: STATE_OFF,
}


@dataclass(frozen=True, kw_only=True)
class LaMarzoccoWaterHeaterEntityDescription(
    LaMarzoccoEntityDescription,
    WaterHeaterEntityDescription,
):
    """Description of a La Marzocco water heater entity."""


COFFEE_BOILER = LaMarzoccoWaterHeaterEntityDescription(
    key="coffee_boiler",
    translation_key="coffee_boiler",
    bt_offline_mode=True,
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: LaMarzoccoConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up water heater entities."""
    # the current temperature is only sent over Bluetooth
    if (bluetooth_coordinator := entry.runtime_data.bluetooth_coordinator) is None:
        return

    async_add_entities(
        [
            LaMarzoccoCoffeeBoilerWaterHeaterEntity(
                entry.runtime_data.config_coordinator,
                COFFEE_BOILER,
                bluetooth_coordinator,
            )
        ]
    )


class LaMarzoccoCoffeeBoilerWaterHeaterEntity(LaMarzoccoEntity, WaterHeaterEntity):
    """La Marzocco coffee boiler water heater entity."""

    entity_description: LaMarzoccoWaterHeaterEntityDescription
    _attr_native_temperature_unit = UnitOfTemperature.CELSIUS
    _attr_supported_features = WaterHeaterEntityFeature.TARGET_TEMPERATURE

    def __init__(
        self,
        coordinator: LaMarzoccoUpdateCoordinator,
        entity_description: LaMarzoccoWaterHeaterEntityDescription,
        bluetooth_coordinator: LaMarzoccoBluetoothUpdateCoordinator,
    ) -> None:
        """Initialize the coffee boiler entity."""
        super().__init__(coordinator, entity_description, bluetooth_coordinator)
        boiler = self._coffee_boiler
        self._attr_min_temp = boiler.target_temperature_min
        self._attr_max_temp = boiler.target_temperature_max
        self._attr_target_temperature_step = boiler.target_temperature_step

    @property
    def _coffee_boiler(self) -> CoffeeBoiler:
        """Return the coffee boiler widget."""
        return cast(
            CoffeeBoiler,
            self.coordinator.device.dashboard.config[WidgetType.CM_COFFEE_BOILER],
        )

    @property
    @override
    def available(self) -> bool:
        """Return True if the machine is connected over Bluetooth."""
        return super().available and self.coordinator.device.bluetooth_connected

    @property
    @override
    def current_operation(self) -> str:
        """Return the operation of the machine."""
        machine_status = cast(
            MachineStatus,
            self.coordinator.device.dashboard.config[WidgetType.CM_MACHINE_STATUS],
        )
        return MACHINE_MODE_TO_OPERATION[machine_status.mode]

    @property
    @override
    def native_current_temperature(self) -> float | None:
        """Return the current coffee boiler temperature."""
        return self.coordinator.device.bluetooth_telemetry.coffee_boiler_temperature

    @property
    @override
    def native_target_temperature(self) -> float:
        """Return the coffee target temperature."""
        return self._coffee_boiler.target_temperature

    @override
    async def async_set_temperature(self, **kwargs: Any) -> None:
        """Set the coffee target temperature."""
        temperature = kwargs[WaterHeaterServiceArgument.TEMPERATURE]
        error = HomeAssistantError(
            translation_domain=DOMAIN,
            translation_key="set_temperature_error",
            translation_placeholders={"temperature": str(temperature)},
        )
        try:
            success = await self.coordinator.device.set_coffee_target_temperature(
                temperature=temperature
            )
        except (LaMarzoccoError, TimeoutError) as exc:
            raise error from exc
        if not success:
            raise error
        self.async_write_ha_state()
