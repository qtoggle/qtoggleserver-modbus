## About

This is an addon for [qToggleServer](https://github.com/qtoggle/qtoggleserver).

With this addon you can read and control Modbus-enabled devices (such as energy meters) via qToggleServer.


## Install

Install the `qtoggleserver-modbus` package as shown in
[Add-ons](https://github.com/qtoggle/qtoggleserver/wiki/Add-ons#installation), then restart qToggleServer.


## Usage

In qToggleServer, open _Peripherals_, choose _Add Peripheral_ and pick one of the _Modbus_ drivers as the driver. The
form describes each field. See [Peripheral Drivers](https://github.com/qtoggle/qtoggleserver/wiki/Peripheral-Drivers)
for more.

 * _Modbus Serial Client_ and _Modbus TCP Client_ read and write a Modbus unit.
 * _Passive Modbus Serial Client_ and _Passive Modbus TCP Client_ only listen to the traffic between other Modbus
   devices.


## Value Formats

Modbus registers have 16 bits. A port may put several of them together, by setting its _Length_. The _Value Format_
tells how to turn their bytes into a value. It is a format of Python's
[`struct`](https://docs.python.org/3/library/struct.html#format-strings) module, starting with the byte order:

| Value Format | Length | Value |
|---|---|---|
| `>h` (default) | 1 | signed 16-bit integer |
| `>H` | 1 | unsigned 16-bit integer |
| `>i` | 2 | signed 32-bit integer |
| `>I` | 2 | unsigned 32-bit integer |
| `>f` | 2 | 32-bit floating point number |

The _Register Group Format_ tells how the registers become bytes. By default, it is `>` followed by one `H` for each
register, so the first register holds the most significant bytes.


## Example

Paste this into the _JSON_ view of the form:

``` json
{
    "name": "energy_meter",
    "driver": "qtoggleserver.modbus.ModbusTcpClient",
    "params": {
        "tcp_host": "192.168.0.2",
        "unit_id": 1,
        "ports": {
            "relay": {"modbus_type": "coil", "address": 0},
            "voltage": {"modbus_type": "input_register", "address": "0x0010"},
            "energy": {"modbus_type": "input_register", "address": 32, "length": 2, "value_fmt": ">f"}
        }
    }
}
```
