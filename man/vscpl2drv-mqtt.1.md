% VSCPL2DRV-MQTT(1) VSCP Level II driver
% Åke Hedman, the VSCP project
% December 2026

# NAME

vscpl2drv-mqtt - connect VSCP to an MQTT broker

# SYNOPSIS

**libvscpl2drv-mqtt.so** (Linux), **vscpl2drv-mqtt.dll** (Windows), **libvscpl2drv-mqtt.dylib** (macOS)

A VSCP Level II driver, loaded by the VSCP daemon (**vscpd**(8)) or the VSCP MQTT daemon (**mqttvscpd**(8)). It is configured with a JSON file. The path of that file, or the JSON itself, is **path-config** in the daemon's driver entry.

# DESCRIPTION

The driver connects the daemon to an MQTT broker:

* events from the daemon are published on the **publish** topics (JSON, XML, string or binary);
* VSCP events on the **subscribe** topics are sent to the daemon;
* measurements can also be published as plain values (**publish-values**);
* plain values, or values in JSON messages, become measurement events (**subscribe-values**).

Topics, payloads and values are mustache templates with tokens such as **{{guid}}**, **{{class}}**, **{{measurement-value}}**, **{{payload}}**, **{{topic[2]}}** and **{{json.room.temp}}**.

The MQTT connection uses the MQTT client of the VSCP MQTT daemon, with the same **mqtt** configuration block. It supports MQTT 3.1, 3.1.1 and 5, a user and password, TLS with CA and client certificates, TLS-PSK, a last will, and reconnection. When the broker is not there at start, the driver keeps trying to connect.

# DAEMON CONFIGURATION

In */etc/vscp/vscpd.json* (or */etc/vscp/mqttvscpd.json*), in the **level2** list of **drivers**:

```
{
  "enable": true,
  "name": "mqtt1",
  "path-driver": "/var/lib/vscp/drivers/level2/libvscpl2drv-mqtt.so",
  "path-config": "/etc/vscp/mqtt.json",
  "guid": "FF:FF:FF:FF:FF:FF:FF:F5:03:00:00:00:00:00:00:01"
}
```

Events from MQTT that have no GUID get the driver's **guid**.

# CONFIGURATION FILE

```
{
  "debug": false,
  "connect-retry": 10,
  "max-in-queue": 32000,
  "max-out-queue": 32000,
  "logging": { "file-enable-log": true, "file-log-level": "info",
               "file-path": "/var/log/vscp/vscpl2drv-mqtt.log" },
  "filter": { "in-filter": "", "in-mask": "", "out-filter": "", "out-mask": "" },
  "mqtt": {
    "host": "localhost", "port": 1883, "user": "", "password": "",
    "clientid": "vscpl2drv-mqtt-{{rnd}}",
    "tls": { "cafile": "", "certfile": "", "keyfile": "", "psk": "", "psk-identity": "" },
    "user-escapes": { "site": "home" },
    "subscribe": [ { "topic": "vscp/in/#", "format": "auto" } ],
    "publish": [ { "topic": "vscp/{{guid}}/{{class}}/{{type}}", "format": "json" } ]
  },
  "publish-values": [
    { "topic": "{{site}}/{{guid}}/temperature", "payload": "{{measurement-value}}",
      "filter": "0,10,6,", "mask": "0,0xffff,0xffff," }
  ],
  "subscribe-values": [
    { "topic": "{{site}}/sensors/+/temperature", "value": "{{payload}}",
      "event": { "class": 1040, "type": 6, "unit": 1, "sensorindex": "{{topic[2]}}" } }
  ]
}
```

**debug**
:   Log every published and received value at the debug level.

**connect-retry**
:   Seconds between attempts to make the first connection. Default 10.

**max-in-queue**, **max-out-queue**
:   The most events waiting in each direction. Default 32000.

**logging**
:   The driver's own log: **file-enable-log**, **file-log-level**, **file-pattern**, **file-path**, **file-max-size**, **file-max-files**, **console-enable-log**, **console-log-level**, **console-pattern**.

**filter**
:   Filters and masks, in the form *priority,class,type,GUID*, for events from MQTT (**in-**) and from the daemon (**out-**). Empty lets everything through.

**mqtt**
:   The broker connection, the same as the **mqtt** block of the VSCP MQTT daemon.

**publish-values**
:   Items of **topic**, **payload** (default **{{measurement-value}}**), **filter**, **mask**, **qos** and **retain**. Each event from the daemon that matches the filter is published on the rendered topic, with the rendered payload.

**subscribe-values**
:   Items of **topic** (wildcards allowed), **qos**, **value** (default **{{payload}}**) and **event**:

    * **class** is 10, 1040 or 1060;
    * **type**, **unit**, **sensorindex**, **zone**, **subzone** and **guid** describe the event.

    The numbers in **event** can also be templates. A message on the topic gives a measurement event with the rendered value.

# FILES

*/var/lib/vscp/drivers/level2/libvscpl2drv-mqtt.so*
:   The driver.

*/usr/share/vscpl2drv-mqtt/mqtt.json*
:   A sample configuration.

*/var/log/vscp/vscpl2drv-mqtt.log*
:   The driver's log, when enabled.

# SECURITY

The configuration file may hold a password or a key. Make it readable by root and the vscp group only (mode 640).

# SEE ALSO

**vscpd**(8), **mqttvscpd**(8), **mosquitto**(8)

The manual: <https://grodansparadis.github.io/vscpl2drv-mqtt>

The source: <https://github.com/grodansparadis/vscpl2drv-mqtt>
