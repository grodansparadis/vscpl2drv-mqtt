# vscpl2drv-mqtt

* **Available for**: Linux (also Raspberry Pi, 32- and 64-bit), Windows, macOS
* **Driver Linux**: libvscpl2drv-mqtt.so
* **Driver Windows**: vscpl2drv-mqtt.dll
* **Driver macOS**: libvscpl2drv-mqtt.dylib

vscpl2drv-mqtt is a VSCP Level II driver that connects the VSCP daemon to an MQTT broker. The [VSCP daemon](https://github.com/grodansparadis/vscp-tcpip-daemon) (vscpd) and the [VSCP MQTT daemon](https://github.com/grodansparadis/vscp-mqtt-daemon) (mqttvscpd) can both load it.

It works in both directions:

* **Events to MQTT.** Every event the daemon sends the driver is published on the topics in the `publish` list, as JSON, XML, a string or binary. The topics can hold the event's tokens, such as `vscp/{{guid}}/{{class}}/{{type}}`.
* **MQTT to events.** Every VSCP event published on a topic in the `subscribe` list, in any of those formats, is sent to the daemon.
* **Values to MQTT.** A measurement can also be published as a plain value. A `publish-values` item has a filter, a topic and a payload template, for example `{{measurement-value}}`. So `home/kitchen/temperature` gets `21.5`, which most MQTT tools and home automation systems can use as it is.
* **Values to events.** A plain value, or a value inside a JSON payload, on a `subscribe-values` topic becomes a measurement event. The event's class, type, unit and sensor index are set in the configuration. They can come from the topic, such as `{{topic[2]}}`.

The driver uses the same MQTT client as the VSCP MQTT daemon, with the same `mqtt` configuration block. It supports:

* MQTT 3.1, 3.1.1 and 5;
* TLS with a CA, a client certificate, or a pre-shared key (PSK);
* users and passwords;
* a last will;
* automatic reconnection.

When the broker is not there at start, the driver keeps trying to connect. The daemon starts and runs anyway.

* The source is [on GitHub](https://github.com/grodansparadis/vscpl2drv-mqtt).
* The manual is [here](https://grodansparadis.github.io/vscpl2drv-mqtt), and as [a PDF](https://github.com/grodansparadis/vscpl2drv-mqtt/releases/download/docs-latest/vscpl2drv-mqtt.pdf).
* The Level II driver interface is described in [the VSCP specification](https://grodansparadis.github.io/vscp-doc-spec/#/./vscp_driver_interfaces).

## An example

The driver below:

* publishes every event from the daemon as JSON;
* publishes temperatures as plain values;
* reads plain temperature values that other devices publish.

```json
{
  "mqtt": {
    "host": "localhost",
    "port": 1883,
    "user-escapes": { "site": "home" },
    "subscribe": [ { "topic": "vscp/in/#", "format": "auto" } ],
    "publish": [ { "topic": "vscp/{{guid}}/{{class}}/{{type}}", "format": "json" } ]
  },
  "publish-values": [
    { "topic": "{{site}}/{{guid}}/temperature/{{measurement-sensorindex}}",
      "payload": "{{measurement-value}}",
      "filter": "0,10,6,", "mask": "0,0xffff,0xffff," }
  ],
  "subscribe-values": [
    { "topic": "{{site}}/sensors/+/temperature",
      "event": { "class": 1040, "type": 6, "unit": 1, "sensorindex": "{{topic[2]}}" } }
  ]
}
```

A thermometer that publishes `22.5` on `home/sensors/7/temperature` gives the daemon a CLASS2.MEASUREMENT_STR temperature event, in degrees Celsius, with sensor index 7.

[filename](./bottom-copyright.md ':include')
