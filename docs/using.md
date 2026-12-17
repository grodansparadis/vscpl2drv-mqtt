# Use the driver

## Try it with a local broker

Install the mosquitto broker and its command line clients:

```bash
sudo apt install mosquitto mosquitto-clients
```

Configure the driver as in [the example](./README.md#an-example), with `"host": "localhost"`, and add it to the daemon (see [Install](./install.md)). After a restart of the daemon:

**Watch what the driver publishes:**

```bash
mosquitto_sub -t 'vscp/#' -t 'home/#' -v
```

Every event the daemon sends shows up as JSON on `vscp/<guid>/<class>/<type>`. Measurements also show up as plain values on `home/<guid>/temperature/<sensorindex>`.

**Send the daemon a value:**

```bash
mosquitto_pub -t home/sensors/7/temperature -m 22.5
```

The daemon gets a temperature event (CLASS2.MEASUREMENT_STR, type 6, Celsius, sensor index 7) from the driver's GUID. You can see it in VSCP Works, or with the daemon's TCP/IP interface (`telnet localhost 9598`, log in, then `rcvloop`).

**Send the daemon a VSCP event:**

```bash
mosquitto_pub -t vscp/in/test -m '{"vscpHead":0,"vscpClass":20,"vscpType":3,"vscpData":[1,2,3]}'
```

An event without a GUID gets the driver's GUID.

## Publish to a home automation system

Many systems, such as Home Assistant, openHAB and Node-RED, read plain values from MQTT. For example, one topic per sensor, with the value retained so a new subscriber gets it at once:

```json
"publish-values": [
  { "topic": "vscp/sensor/{{nickname}}/{{measurement-sensorindex}}/temperature",
    "payload": "{{measurement-value}}",
    "filter": "0,10,6,", "mask": "0,0xffff,0xffff,", "retain": true },
  { "topic": "vscp/sensor/{{nickname}}/{{measurement-sensorindex}}/humidity",
    "payload": "{{measurement-value}}",
    "filter": "0,10,35,", "mask": "0,0xffff,0xffff,", "retain": true }
]
```

* The filter `0,10,6,` with mask `0,0xffff,0xffff,` matches CLASS1.MEASUREMENT temperature events only.
* Type 35 is humidity.

## Read sensors that publish JSON

Many devices publish their values as one JSON message, such as Tasmota's `tele/<device>/SENSOR`:

```json
{"Time":"2026-12-17T10:00:00","DS18B20":{"Id":"01144A0CB2AA","Temperature":21.4},"TempUnit":"C"}
```

```json
"subscribe-values": [
  { "topic": "tele/+/SENSOR",
    "value": "{{json.DS18B20.Temperature}}",
    "event": { "class": 1060, "type": 6, "unit": 1, "sensorindex": 0 } }
]
```

## Connect two VSCP systems

Two daemons connected to the same broker can exchange events. Each publishes on its own topic and subscribes to the other's:

```json
"subscribe": [ { "topic": "site-b/vscp/#", "format": "auto" } ],
"publish":   [ { "topic": "site-a/vscp/{{guid}}/{{class}}/{{type}}", "format": "json" } ]
```

On site B, swap `site-a` and `site-b`. Keep the topics apart, or events loop between the sites. Use the `filter` to send only what the other site needs.

## Check the driver

* **Its log:** see `logging` in [Configure](./configure.md). With `"debug": true` and the file log level at `debug`, every published and received value is logged.
* **Connection problems:** the log tells you when the driver could not connect, and that it tries again every `connect-retry` seconds. For TLS problems, try `mosquitto_sub` with the same `--cafile`, `--cert` and `--key`.
* **The daemon:** it logs that it loaded the driver. On Linux, `journalctl -u vscpd` shows it.

[filename](./bottom-copyright.md ':include')
