import abc
import asyncio
import logging

from typing import Any

from pymodbus.client import AsyncModbusSerialClient as InternalAsyncModbusSerialClient
from pymodbus.client import AsyncModbusTcpClient as InternalAsyncModbusTcpClient
from pymodbus.client.base import ModbusBaseClient as InternalModbusBaseClient
from pymodbus.pdu import ExceptionResponse
from qtoggleserver.core import ports as core_ports
from qtoggleserver.lib import polled
from qtoggleserver.utils import json as json_utils

from . import constants
from .base import BaseModbus
from .exceptions import ModbusException
from .passive.serial import InternalSerialClient
from .passive.tcpdump import InternalTcpDumpClient


# The params of a serial line, shared by the serial clients
SERIAL_PARAMS = {
    "serial_port": {
        "display_name": "Serial Port",
        "description": "The path of the serial device, such as /dev/ttyUSB0.",
        "min": 1,
        "group": "Connection",
        "order": 20,
    },
    "serial_baud": {
        "display_name": "Baud Rate",
        "min": 1,
        "group": "Connection",
        "order": 30,
    },
    "serial_bytesize": {
        "display_name": "Data Bits",
        "choices": [{"value": 5}, {"value": 6}, {"value": 7}, {"value": 8}],
        "group": "Connection",
        "order": 40,
    },
    "serial_parity": {
        "display_name": "Parity",
        "choices": [
            {"value": "N", "display_name": "None"},
            {"value": "E", "display_name": "Even"},
            {"value": "O", "display_name": "Odd"},
        ],
        "group": "Connection",
        "order": 50,
    },
    "serial_stopbits": {
        "display_name": "Stop Bits",
        "choices": [{"value": 1}, {"value": 2}],
        "group": "Connection",
        "order": 60,
    },
}


class BaseModbusClient(BaseModbus, polled.PolledPeripheral, metaclass=abc.ABCMeta):
    DEFAULT_POLL_INTERVAL = 5
    POLL_AFTER_WRITE = True

    PARAMS = {
        "initial_delay": {
            "display_name": "Initial Delay",
            "description": "How long to wait after connecting, before the first read.",
            "unit": "seconds",
            "min": 0,
            "group": "Connection",
            "order": 100,
        },
    }

    logger = logging.getLogger(__name__)

    def __init__(self, initial_delay: int = 0, **kwargs) -> None:
        polled.PolledPeripheral.__init__(self, **kwargs)
        BaseModbus.__init__(self, **kwargs)

        self.initial_delay: int = initial_delay

        self._values_by_type_and_address: dict[str, dict[int, Any]] = {}
        self._lengths_by_type_and_address: dict[str, dict[int, int]] = {}
        for port_detail in self.port_details.values():
            address = port_detail["address"]
            # Convert string numbers (e.g. hex) to integer
            if isinstance(address, str):
                address = int(address, base=0)
            lengths_by_address = self._lengths_by_type_and_address.setdefault(port_detail["modbus_type"], {})
            length = port_detail.get("length", 1)
            lengths_by_address[address] = length

        # Merge intersecting address spaces
        for modbus_type, lengths_by_address in self._lengths_by_type_and_address.items():
            lengths_by_address_items = list(lengths_by_address.items())
            i = 0
            while i < len(lengths_by_address_items) - 1:
                j = i + 1
                while j < len(lengths_by_address_items):
                    address1, length1 = lengths_by_address_items[i]
                    address2, length2 = lengths_by_address_items[j]
                    merged = self._try_merge_address_length(address1, length1, address2, length2)
                    if merged:
                        lengths_by_address_items[i] = merged
                        lengths_by_address_items.pop(j)
                    else:
                        j += 1
                i += 1

            self._lengths_by_type_and_address[modbus_type] = dict(lengths_by_address_items)

        self._pymodbus_client: InternalModbusBaseClient | None = None

    @abc.abstractmethod
    async def make_internal_client(self) -> InternalModbusBaseClient:
        raise NotImplementedError()

    @staticmethod
    def _try_merge_address_length(address1: int, length1: int, address2: int, length2: int) -> tuple[int, int] | None:
        end1 = address1 + length1
        end2 = address2 + length2
        if address1 <= address2:
            if end1 >= address2:
                if end1 <= end2:  # address1, address2, end1, end2
                    return address1, end2 - address1
                else:  # address1, address2, end2, end1
                    return address1, end1 - address1
        else:  # address1 > address2
            if end2 >= address1:
                if end2 <= end1:  # address2, address1, end2, end1
                    return address2, end1 - address2
                else:  # address2, address1, end1, end2
                    return address2, end2 - address2

        return None

    async def ensure_client(self) -> bool:
        if self._pymodbus_client and self._pymodbus_client.connected:
            return True

        self.info("connecting to unit")
        self._pymodbus_client = await self.make_internal_client()
        await self._pymodbus_client.connect()

        if self.initial_delay:
            self.debug("waiting %d seconds for initial delay", self.initial_delay)
            await asyncio.sleep(self.initial_delay)

        for _ in range(self.timeout * 10):
            if self._pymodbus_client.connected:
                break
            await asyncio.sleep(0.1)

        if not self._pymodbus_client.connected:
            self.warning("could not connect to unit")
            # Don't leave the client (partially) connected
            try:
                self._pymodbus_client.close()
            except Exception:
                self.debug("client closing failed, probably already closed")
                # We don't care if connection closing fails - we're going to recreate the client from scratch anyway
            return False

        return True

    def close_client(self) -> None:
        self.info("disconnecting from unit")
        try:
            self._pymodbus_client.close()
        except Exception:
            # We don't care if connection closing fails - we're going to recreate the client from scratch anyway
            self.debug("client closing failed, probably already closed")

        self._pymodbus_client = None

    async def make_port_args(self) -> list[dict[str, Any] | type[core_ports.BasePort]]:
        from .ports import ModbusClientPort

        port_args = []
        for id_, details in self.port_details.items():
            port_args.append({"driver": ModbusClientPort, "id": id_, **details})

        return port_args

    async def handle_enable(self) -> None:
        await self.ensure_client()
        await super().handle_enable()

    async def handle_disable(self) -> None:
        await super().handle_disable()
        self.close_client()

    async def poll(self) -> None:
        if not await self.ensure_client():
            raise ModbusException("Could not connect to Modbus unit")

        values_by_type_and_address: dict[str, dict[int, Any]] = {}
        for modbus_type, lengths_by_address in self._lengths_by_type_and_address.items():
            for address, length in lengths_by_address.items():
                if modbus_type == constants.MODBUS_TYPE_COIL:
                    self.debug("reading %d coils at 0x%04X", length, address)
                    response = await self._pymodbus_client.read_coils(address, count=length, device_id=self.unit_id)
                    if isinstance(response, ExceptionResponse):
                        raise ModbusException(f"Got Modbus erroneous response: {response}")

                    values = response.bits
                    if self.is_log_enabled(logging.DEBUG):
                        values_str = ", ".join(str(v) for v in values).lower()
                        self.debug("read coil values (%s) at 0x%04X", values_str, address)
                elif modbus_type == constants.MODBUS_TYPE_DISCRETE_INPUT:
                    self.debug("reading %d discrete inputs at 0x%04X", length, address)
                    response = await self._pymodbus_client.read_discrete_inputs(
                        address, count=length, device_id=self.unit_id
                    )
                    if isinstance(response, ExceptionResponse):
                        raise ModbusException(f"Got Modbus erroneous response: {response}")

                    values = response.bits
                    if self.is_log_enabled(logging.DEBUG):
                        values_str = ", ".join(str(v) for v in values).lower()
                        self.debug("read discrete input values (%s) at 0x%04X", values_str, address)
                elif modbus_type == constants.MODBUS_TYPE_INPUT_REGISTER:
                    self.debug("reading %d input registers at 0x%04X", length, address)
                    response = await self._pymodbus_client.read_input_registers(
                        address, count=length, device_id=self.unit_id
                    )
                    if isinstance(response, ExceptionResponse):
                        raise ModbusException(f"Got Modbus erroneous response: {response}")

                    values = response.registers
                    if self.is_log_enabled(logging.DEBUG):
                        values_str = ", ".join(str(v) for v in values)
                        self.debug("read input registers values (%s) at 0x%04X", values_str, address)
                elif modbus_type == constants.MODBUS_TYPE_HOLDING_REGISTER:
                    self.debug("reading %d holding registers at 0x%04X", length, address)
                    response = await self._pymodbus_client.read_holding_registers(
                        address, count=length, device_id=self.unit_id
                    )
                    if isinstance(response, ExceptionResponse):
                        raise ModbusException(f"Got Modbus erroneous response: {response}")

                    values = response.registers
                    if self.is_log_enabled(logging.DEBUG):
                        values_str = ", ".join(str(v) for v in values)
                        self.debug("read holding registers values (%s) at 0x%04X", values_str, address)
                else:
                    continue

                if len(values) < length:
                    raise ModbusException(f"Unexpected number of values read: {len(values)} < {length}")

                for i in range(length):
                    values_by_type_and_address.setdefault(modbus_type, {})[address + i] = values[i]

            self._values_by_type_and_address = values_by_type_and_address

    def get_last_coil_value(self, address: int) -> bool | None:
        values_by_address = self._values_by_type_and_address.get(constants.MODBUS_TYPE_COIL, {})
        return values_by_address.get(address)

    def get_last_discrete_input_value(self, address: int) -> bool | None:
        values_by_address = self._values_by_type_and_address.get(constants.MODBUS_TYPE_DISCRETE_INPUT, {})
        return values_by_address.get(address)

    def get_last_input_register_values(self, address: int, length: int) -> list[int] | None:
        values_by_address = self._values_by_type_and_address.get(constants.MODBUS_TYPE_INPUT_REGISTER, {})
        values = []
        for i in range(length):
            value = values_by_address.get(address + i)
            if value is None:  # a single None value in the list makes the entire result None
                return None
            values.append(value)

        return values

    def get_last_holding_register_values(self, address: int, length: int) -> list[int] | None:
        values_by_address = self._values_by_type_and_address.get(constants.MODBUS_TYPE_HOLDING_REGISTER, {})
        values = []
        for i in range(length):
            value = values_by_address.get(address + i)
            if value is None:  # a single None value in the list makes the entire result None
                return None
            values.append(value)

        return values

    async def write_coil_value(self, address: int, value: bool) -> None:
        self.debug("writing coil value %s to 0x%04X", json_utils.dumps(value), address)
        if self.use_single_functions:
            await self._pymodbus_client.write_coil(address, value, device_id=self.unit_id)
        else:
            await self._pymodbus_client.write_coils(address, [value], device_id=self.unit_id)

    async def write_holding_register_values(self, address: int, values: list[int]) -> None:
        values_str = ", ".join([f"{v:04X}" for v in values])
        self.debug("writing holding register values %s to 0x%04X", values_str, address)
        if self.use_single_functions:
            for value in values:
                await self._pymodbus_client.write_register(address, value, device_id=self.unit_id)
        else:
            await self._pymodbus_client.write_registers(address, values, device_id=self.unit_id)


class ModbusSerialClient(BaseModbusClient):
    DISPLAY_NAME = "Modbus Serial Client"
    DESCRIPTION = "Reads and writes a Modbus device through a serial line."

    DEFAULT_METHOD = "ascii"
    DEFAULT_SERIAL_BAUD = 9600
    DEFAULT_SERIAL_STOPBITS = 1
    DEFAULT_SERIAL_BYTESIZE = 8
    DEFAULT_SERIAL_PARITY = "N"

    PARAMS = SERIAL_PARAMS | {
        "method": {
            "choices": [{"value": "ascii", "display_name": "ASCII"}, {"value": "rtu", "display_name": "RTU"}],
        },
        "handle_local_echo": {
            "display_name": "Handle Local Echo",
            "description": "Ignore what the serial adapter sends back while we write.",
            "group": "Connection",
            "order": 70,
        },
    }

    def __init__(
        self,
        *,
        method: str = DEFAULT_METHOD,
        serial_port: str,
        serial_baud: int = DEFAULT_SERIAL_BAUD,
        serial_stopbits: int = DEFAULT_SERIAL_STOPBITS,
        serial_bytesize: int = DEFAULT_SERIAL_BYTESIZE,
        serial_parity: str = DEFAULT_SERIAL_PARITY,
        handle_local_echo: bool = False,
        **kwargs,
    ) -> None:
        self.serial_port: str = serial_port
        self.serial_baud: int = serial_baud
        self.serial_stopbits: int = serial_stopbits
        self.serial_bytesize: int = serial_bytesize
        self.serial_parity: str = serial_parity
        self.handle_local_echo: bool = handle_local_echo

        super().__init__(method=method, **kwargs)

    async def make_internal_client(self) -> InternalModbusBaseClient:
        framer_cls = self.FRAMERS_BY_METHOD[self.method]

        return InternalAsyncModbusSerialClient(
            self.serial_port,
            baudrate=self.serial_baud,
            stopbits=self.serial_stopbits,
            bytesize=self.serial_bytesize,
            parity=self.serial_parity,
            handle_local_echo=self.handle_local_echo,
            timeout=self.timeout,
            framer=framer_cls,
        )


class ModbusTcpClient(BaseModbusClient):
    DISPLAY_NAME = "Modbus TCP Client"
    DESCRIPTION = "Reads and writes a Modbus device through the network."

    DEFAULT_METHOD = "socket"
    DEFAULT_TCP_PORT = 502

    PARAMS = {
        "method": {
            "choices": [
                {"value": "socket", "display_name": "Modbus TCP"},
                {"value": "rtu", "display_name": "RTU over TCP"},
                {"value": "ascii", "display_name": "ASCII over TCP"},
            ],
        },
        "tcp_host": {
            "display_name": "Host",
            "description": "The IP address or the host name of the Modbus device.",
            "min": 1,
            "group": "Connection",
            "order": 20,
        },
        "tcp_port": {
            "display_name": "TCP Port",
            "min": 1,
            "max": 65535,
            "group": "Connection",
            "order": 30,
        },
    }

    def __init__(
        self, *, method: str = DEFAULT_METHOD, tcp_host: str, tcp_port: int = DEFAULT_TCP_PORT, **kwargs
    ) -> None:
        self.tcp_host: str = tcp_host
        self.tcp_port: int = tcp_port

        super().__init__(method=method, **kwargs)

    async def make_internal_client(self) -> InternalModbusBaseClient:
        framer_cls = self.FRAMERS_BY_METHOD[self.method]

        return InternalAsyncModbusTcpClient(
            host=self.tcp_host,
            port=self.tcp_port,
            framer=framer_cls,
            timeout=self.timeout,
            reconnect_delay=0,
        )

    def handle_offline(self) -> None:
        # Automatically close and cleanup any existing client if peripheral goes offline. We want to start from scratch
        # with a brand-new client.
        self.close_client()


class BasePassiveModbusClient(BaseModbusClient, metaclass=abc.ABCMeta):
    # The method is set below, and passive clients never write
    PARAMS = {"method": None, "use_single_functions": None}

    def __init__(self, **kwargs) -> None:
        super().__init__(method="ignored", **kwargs)


class PassiveModbusSerialClient(BasePassiveModbusClient):
    DISPLAY_NAME = "Passive Modbus Serial Client"
    DESCRIPTION = "Listens to the traffic between other Modbus devices on a serial line."

    DEFAULT_SERIAL_BAUD = 9600
    DEFAULT_SERIAL_STOPBITS = 1
    DEFAULT_SERIAL_BYTESIZE = 8
    DEFAULT_SERIAL_PARITY = "N"

    PARAMS = SERIAL_PARAMS

    def __init__(
        self,
        *,
        serial_port: str,
        serial_baud: int = DEFAULT_SERIAL_BAUD,
        serial_stopbits: int = DEFAULT_SERIAL_STOPBITS,
        serial_bytesize: int = DEFAULT_SERIAL_BYTESIZE,
        serial_parity: str = DEFAULT_SERIAL_PARITY,
        **kwargs,
    ) -> None:
        self.serial_port: str = serial_port
        self.serial_baud: int = serial_baud
        self.serial_stopbits: int = serial_stopbits
        self.serial_bytesize: int = serial_bytesize
        self.serial_parity: str = serial_parity

        super().__init__(**kwargs)

    async def make_internal_client(self) -> InternalModbusBaseClient:
        return InternalSerialClient(
            serial_port=self.serial_port,
            serial_baud=self.serial_baud,
            serial_stopbits=self.serial_stopbits,
            serial_bytesize=self.serial_bytesize,
            serial_parity=self.serial_parity,
            unit_id=self.unit_id,
            timeout=self.timeout,
            logger=self.logger,
        )


class PassiveModbusTcpClient(BasePassiveModbusClient):
    DISPLAY_NAME = "Passive Modbus TCP Client"
    DESCRIPTION = "Listens to the traffic between other Modbus devices on the network, using tcpdump."

    PARAMS = {
        "port": {
            "display_name": "TCP Port",
            "description": "The TCP port whose traffic to listen to.",
            "min": 1,
            "max": 65535,
            "group": "Connection",
            "order": 10,
        },
        "iface": {
            "display_name": "Network Interface",
            "description": "The network interface to listen on, such as eth0, or any for all of them.",
            "min": 1,
            "group": "Connection",
            "order": 20,
        },
        "master_ip": {
            "display_name": "Master IP Address",
            "description": "Only listen to the traffic of this Modbus master.",
            "group": "Connection",
            "order": 30,
        },
        "master_port": {
            "display_name": "Master TCP Port",
            "min": 1,
            "max": 65535,
            "group": "Connection",
            "order": 40,
        },
        "slave_ip": {
            "display_name": "Slave IP Address",
            "description": "Only listen to the traffic of this Modbus slave.",
            "group": "Connection",
            "order": 50,
        },
        "slave_port": {
            "display_name": "Slave TCP Port",
            "min": 1,
            "max": 65535,
            "group": "Connection",
            "order": 60,
        },
        "tcpdump": {
            "display_name": "Tcpdump Path",
            "description": "The full path of the tcpdump program. By default, it is looked up.",
            "group": "Connection",
            "order": 70,
        },
    }

    def __init__(
        self,
        *,
        port: int,
        iface: str = "any",
        master_ip: str | None = None,
        slave_ip: str | None = None,
        master_port: int | None = None,
        slave_port: int | None = None,
        tcpdump: str | None = None,
        **kwargs,
    ) -> None:
        self.port: int = port
        self.iface: str = iface
        self.master_ip: str | None = master_ip
        self.slave_ip: str | None = slave_ip
        self.master_port: int | None = master_port
        self.slave_port: int | None = slave_port
        self.tcpdump: str | None = tcpdump

        super().__init__(**kwargs)

    async def make_internal_client(self) -> InternalModbusBaseClient:
        return InternalTcpDumpClient(
            port=self.port,
            iface=self.iface,
            unit_id=self.unit_id,
            master_ip=self.master_ip,
            slave_ip=self.slave_ip,
            master_port=self.master_port,
            slave_port=self.slave_port,
            tcpdump=self.tcpdump,
            logger=self.logger,
        )
