import logging

from typing import Any

from pymodbus import FramerType
from qtoggleserver.core import ports as core_ports

from . import constants


class BaseModbus:
    DEFAULT_TIMEOUT = 10  # seconds
    DEFAULT_UNIT_ID = 1

    FRAMERS_BY_METHOD = {
        "ascii": FramerType.ASCII,
        "rtu": FramerType.RTU,
        "socket": FramerType.SOCKET,
    }

    PARAMS = {
        "method": {
            "display_name": "Method",
            "description": "How messages are framed.",
            "group": "Connection",
            "order": 10,
        },
        "unit_id": {
            "display_name": "Unit ID",
            "description": "The address of the Modbus unit.",
            "min": 0,
            "max": 255,
            "group": "Connection",
            "order": 80,
        },
        "timeout": {
            "display_name": "Timeout",
            "description": "How long to wait for a connection or for a response.",
            "unit": "seconds",
            "min": 1,
            "group": "Connection",
            "order": 90,
        },
        "use_single_functions": {
            "display_name": "Use Single Functions",
            "description": "Write one coil or register at a time, for units that can't write several at once.",
            "group": "Connection",
            "order": 105,
        },
        "ports": {
            "type": "object",
            "display_name": "Ports",
            "description": "The coils, inputs and registers to use as ports.",
            "group": "Ports",
            "order": 200,
            "keys": {"type": "string", "display_name": "Port ID", "pattern": core_ports.ID_PATTERN},
            "values": {
                "type": "object",
                "properties": {
                    "modbus_type": {
                        "type": "string",
                        "display_name": "Modbus Type",
                        "description": "Coils and discrete inputs give boolean ports, registers give number ports.",
                        "choices": [
                            {"value": constants.MODBUS_TYPE_COIL, "display_name": "Coil"},
                            {"value": constants.MODBUS_TYPE_DISCRETE_INPUT, "display_name": "Discrete Input"},
                            {"value": constants.MODBUS_TYPE_INPUT_REGISTER, "display_name": "Input Register"},
                            {"value": constants.MODBUS_TYPE_HOLDING_REGISTER, "display_name": "Holding Register"},
                        ],
                        "required": True,
                    },
                    "address": {
                        "type": "union",
                        "display_name": "Address",
                        "variants": [
                            {"type": "number", "display_name": "Decimal", "integer": True, "min": 0, "max": 65535},
                            {"type": "string", "display_name": "Hexadecimal", "pattern": "^0[xX][0-9a-fA-F]{1,4}$"},
                        ],
                        "required": True,
                    },
                    "length": {
                        "type": "number",
                        "display_name": "Length",
                        "description": "How many successive registers make up the value, starting at the address.",
                        "integer": True,
                        "min": 1,
                        "default": 1,
                    },
                    "writable": {
                        "type": "boolean",
                        "display_name": "Writable",
                        "description": "By default, coils and holding registers are writable.",
                        "nullable": True,
                    },
                    "value_fmt": {
                        "type": "string",
                        "display_name": "Value Format",
                        "description": (
                            "How to turn the bytes of the registers into a value, as a format of Python's struct "
                            "module. Some examples are >h for a signed and >H for an unsigned 16-bit integer, >i for a "
                            "signed 32-bit integer, and >f for a 32-bit float."
                        ),
                        "min": 1,
                        "default": ">h",
                    },
                    "register_group_fmt": {
                        "type": "string",
                        "display_name": "Register Group Format",
                        "description": (
                            "How to put the registers together into bytes, as a format of Python's struct module. By "
                            "default, it is > followed by one H for each register."
                        ),
                        "nullable": True,
                    },
                },
            },
        },
    }

    def __init__(
        self,
        *,
        method: str,
        unit_id: int = DEFAULT_UNIT_ID,
        timeout: int = DEFAULT_TIMEOUT,
        use_single_functions: bool = False,
        ports: dict[str, dict[str, Any]],
        **kwargs,
    ) -> None:
        self.method: str = method
        self.unit_id: int = unit_id
        self.timeout: int = timeout
        self.use_single_functions: bool = use_single_functions
        self.port_details: dict[str, dict[str, Any]] = ports

        # TODO: use a common way of adjusting default logging settings from addons
        logging.getLogger("pymodbus").setLevel(logging.INFO)
