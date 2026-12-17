# Configure the driver

The configuration is a JSON file, whose path is `path-config` in the daemon's driver entry. `path-config` can also be the JSON itself, as a string that starts with `{`.

A full sample is installed as `/usr/share/vscpl2drv-mqtt/mqtt.json`. It is also [in the repository](https://github.com/grodansparadis/vscpl2drv-mqtt/blob/master/resources/linux/mqtt.json).

```json
{
  "debug": false,
  "connect-retry": 10,
  "max-in-queue": 32000,
  "max-out-queue": 32000,
  "logging": { ... },
  "filter": { ... },
  "mqtt": { ... },
  "publish-values": [ ... ],
  "subscribe-values": [ ... ]
}
```

Only `mqtt` is required.

## debug

`true` logs every value the driver publishes or receives, at the debug level. **Default:** `false`.

## connect-retry

When the broker is not there at start, the driver tries again after this many seconds, until it connects. **Default:** `10`.

Once connected, a lost connection is reconnected by the MQTT client itself. The `reconnect` settings in `mqtt` control that.

## max-in-queue, max-out-queue

The most events that wait in each direction:

* `max-in-queue` counts events from MQTT that wait for the daemon;
* `max-out-queue` counts events from the daemon that wait to be published.

When a queue is full, new events are dropped with a warning. **Default:** `32000`.

## logging

The driver has its own log, apart from the daemon's.

```json
"logging": {
  "file-enable-log": true,
  "file-log-level": "info",
  "file-pattern": "[vscpl2drv-mqtt %c] [%^%l%$] %v",
  "file-path": "/var/log/vscp/vscpl2drv-mqtt.log",
  "file-max-size": 5242880,
  "file-max-files": 7,
  "console-enable-log": false,
  "console-log-level": "info",
  "console-pattern": "[vscpl2drv-mqtt %c] [%^%l%$] %v"
}
```

* **Levels:** `trace`, `debug`, `info`, `warn`, `error`, `critical` and `off`.
* **Rotation:** the file is rotated at `file-max-size` bytes, and `file-max-files` files are kept.
* **Patterns:** see the [spdlog documentation](https://github.com/gabime/spdlog/wiki/3.-Custom-formatting).
* **Default:** no log.

## filter

Which events pass, in each direction:

```json
"filter": {
  "in-filter": "",
  "in-mask": "",
  "out-filter": "",
  "out-mask": ""
}
```

* `in-filter` and `in-mask` apply to events from MQTT, before they go to the daemon.
* `out-filter` and `out-mask` apply to events from the daemon, before they are published. This covers both `publish` and `publish-values`.
* Empty lets everything through.

The format is `priority,class,type,GUID`, as everywhere in VSCP. A mask bit that is set means the matching bit of the filter must match. So `"out-filter": "0,10,0,"` with `"out-mask": "0,0xffff,0,"` publishes only CLASS1.MEASUREMENT events.

## mqtt

The connection to the broker. **This block is the same as the `mqtt` block of the [VSCP MQTT daemon](https://github.com/grodansparadis/vscp-mqtt-daemon)**, and the same code reads it, so a block that works there works here.

```json
"mqtt": {
  "bind": "",
  "host": "localhost",
  "port": 1883,
  "mqtt-options": {
    "tcp-nodelay": true,
    "protocol-version": 311,
    "receive-maximum": 20,
    "send-maximum": 20,
    "ssl-ctx-with-defaults": 0,
    "tls-ocsp-required": 0,
    "tls-use-os-certs": 0
  },
  "user": "",
  "password": "",
  "clientid": "vscpl2drv-mqtt-{{rnd}}",
  "publish-format": "json",
  "subscribe-format": "auto",
  "qos": 1,
  "bcleansession": false,
  "bretain": false,
  "keepalive": 60,
  "bjsonmeasurementblock": true,
  "reconnect": { "delay": 2, "delay-max": 10, "exponential-backoff": false },
  "tls": { ... },
  "will": {
    "topic": "vscp/{{driver-guid}}/status",
    "qos": 1,
    "retain": true,
    "payload": "offline"
  },
  "subscribe": [
    { "topic": "vscp/in/#", "qos": 0, "v5-options": 0, "format": "auto" }
  ],
  "bescape-pub-topics": true,
  "user-escapes": { "site": "home" },
  "publish": [
    { "topic": "vscp/{{guid}}/{{class}}/{{type}}", "qos": 0, "retain": false, "format": "json" }
  ],
  "v5": { "user-properties": {} }
}
```

| Setting | |
| --- | --- |
| host, port | The broker. Port 1883 is the usual one without TLS and 8883 with it. |
| bind | The local address to connect from. Empty is any. |
| user, password | For a broker that wants a login. See [Security](./security.md). |
| clientid | The client id. It must be unique on the broker. `{{rnd}}` is replaced with 16 random hex digits. With an empty id the broker makes one, and `bcleansession` is then always true. |
| mqtt-options | `protocol-version` is 31 (MQTT 3.1), 311 (3.1.1) or 500 (MQTT 5). `tcp-nodelay` sends small messages at once. |
| keepalive | Seconds between keepalive messages. |
| bcleansession | true (the default): every connection starts afresh. false: the broker keeps the subscriptions and the QoS 1/2 messages while the driver is away; use it with a fixed `clientid`. |
| reconnect | Seconds to wait before reconnecting after a lost connection, and the most to wait. With exponential backoff, the wait doubles each time. |
| tls | See [Security](./security.md). |
| will | A message the broker publishes for the driver if the driver goes away without disconnecting. The topic can hold [tokens](./templates.md). When the driver connects, it clears a retained will on that topic. |
| subscribe | Topics to receive VSCP events on (wildcards `+` and `#` work). `format` is `json`, `xml`, `string`, `binary` or `auto`, where `auto` works it out from the payload. User escapes and `{{driver-guid}}` can be used in the topics. |
| publish | Topics every event from the daemon is published on, in `format`: `json`, `xml`, `string` or `binary`. The topics can hold [tokens](./templates.md), such as `{{guid}}` or `{{class}}`, when `bescape-pub-topics` is true. |
| bjsonmeasurementblock | true: a measurement published as JSON gets a `measurement` object with the value, unit, sensor index, zone and subzone. |
| user-escapes | Your own tokens, such as `{{site}}`, for all topics and templates. |
| v5 | MQTT 5 user properties. |

**An event published on a topic the driver also subscribes to comes back to the daemon.** Keep the publish topics out of the subscribe topics, for example `vscp/out/...` and `vscp/in/...`.

## publish-values

Measurements published as plain values. Each item has a filter: every event from the daemon that matches is published on `topic` with `payload` as the message. Both are [templates](./templates.md).

```json
"publish-values": [
  {
    "topic": "{{site}}/{{guid}}/temperature/{{measurement-sensorindex}}",
    "payload": "{{measurement-value}}",
    "filter": "0,10,6,",
    "mask": "0,0xffff,0xffff,",
    "qos": 0,
    "retain": true
  }
]
```

| Setting | |
| --- | --- |
| topic | The topic template. Required. |
| payload | The payload template. **Default:** `{{measurement-value}}`. |
| filter, mask | Which events, in the format of the [filter](#filter). Empty is all events. |
| qos | 0, 1 or 2. **Default:** 0. |
| retain | true: the broker keeps the last value for new subscribers. **Default:** false. |

The payload need not be just the number. `{"t":{{measurement-value}},"unit":{{measurement-unit}}}` gives a small JSON object, and `{{json}}` gives the whole event as JSON.

## subscribe-values

Plain values that become measurement events. A message on a topic that matches `topic` is handled like this:

1. The message is rendered with the `value` template, which must give a number.
2. The number is sent to the daemon as an event of the class and type in `event`.

```json
"subscribe-values": [
  {
    "topic": "{{site}}/sensors/+/temperature",
    "qos": 0,
    "value": "{{payload}}",
    "event": {
      "class": 1040,
      "type": 6,
      "unit": 1,
      "sensorindex": "{{topic[2]}}",
      "zone": 0,
      "subzone": 0,
      "guid": ""
    }
  }
]
```

| Setting | |
| --- | --- |
| topic | The subscription. `+` and `#` work, and user escapes and `{{driver-guid}}` are filled in. Required. |
| value | The value template. `{{payload}}` is the whole message; `{{json.a.b}}` is a member of a JSON message. **Default:** `{{payload}}`. |
| event.class | 10 (CLASS1.MEASUREMENT, float coding), 1040 (CLASS2.MEASUREMENT_STR) or 1060 (CLASS2.MEASUREMENT_FLOAT). Required. |
| event.type | The measurement type, such as 6 for temperature. See [the class definitions](https://grodansparadis.github.io/vscp-doc-spec/#/./class1.measurement). Required. |
| event.unit | The unit, as the type defines it. For a temperature, 0 = Kelvin, 1 = Celsius and 2 = Fahrenheit. **Default:** 0. |
| event.sensorindex, zone, subzone | **Default:** 0. Level I (class 10) events have no zone or subzone. |
| event.guid | The event's GUID. Empty means the driver's GUID. |

Every number in `event` can be a template instead, such as `"{{topic[2]}}"`. Then the sensor index, the type or even the class can come from the topic or the message.

A message whose value is not a number is logged and ignored.

[filename](./bottom-copyright.md ':include')
