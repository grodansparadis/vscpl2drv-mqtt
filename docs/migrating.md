# From the old driver

The driver was rewritten in December 2026, and an old configuration must be redone:

* **The configuration is a JSON file.** The old XML configuration (`<config ...>`) is not read.
* **Remote variables are gone.** The old driver read settings from daemon variables whose names started with `_`, such as `mqtt1_host`, `mqtt1_topic` and `mqtt1_simplify`. The current VSCP daemons have no such variables. Their settings are now in the JSON file, and what made topics and values flexible is now done with [templates](./templates.md).
* **One driver does both directions.** The old driver was either a subscriber or a publisher (`type`). Now the `publish` and `subscribe` lists, and the value lists, can be used together in one driver.
* **The MQTT connection is the VSCP MQTT daemon's.** That brings TLS, client certificates, PSK, MQTT 5, a last will and automatic reconnection.

## Old settings and their new places

| Old | New |
| --- | --- |
| `remote-host`, `_host` (`host:port`) | `mqtt.host` and `mqtt.port` |
| `remote-user`, `remote-password`, `_user`, `_password` | `mqtt.user`, `mqtt.password` |
| `sessionid`, `_sessionid` | `mqtt.clientid` |
| `keepalive`, `_keepalive` | `mqtt.keepalive`; reconnection is `mqtt.reconnect` |
| `type="subscribe"`, `topic` | an item in `mqtt.subscribe` |
| `type="publish"`, `topic` | an item in `mqtt.publish` |
| `prefix`, `_prefix` | put it in the topic: `myprefix/vscp/{{guid}}` |
| `format` (string, xml, json, encrypted) | `format` of each topic: `string`, `xml`, `json`, `binary` |
| `qos` | `qos` of each topic |
| `sub-filter`, `sub-mask` | `filter.in-filter`, `filter.in-mask` |
| `pub-filter`, `pub-mask` | `filter.out-filter`, `filter.out-mask` |
| `cafile`, `capath`, `certfile`, `keyfile` | `mqtt.tls` |
| `<simple ...>`, `_simplify` (publish) | an item in `publish-values` with `"payload": "{{measurement-value}}"` |
| `<simple ...>`, `_simplify` (subscribe) | an item in `subscribe-values` with `event.class`, `type`, `unit`, `sensorindex`, `zone`, `subzone` |
| `index`, `zone`, `subzone` of the driver | the filter, or the `event` of a value subscription |
| `access`, HLO load/save | not needed: the configuration is read at start |

## An old configuration, converted

The old driver published the temperatures of sensor 2 as plain numbers on `home/temp`:

```xml
<config type="publish" topic="home/temp" remote-host="localhost:1883">
  <simple enable="true" vscpclass="10" vscptype="6" unit="1" sensorindex="2" />
</config>
```

Now:

```json
{
  "mqtt": { "host": "localhost", "port": 1883 },
  "publish-values": [
    { "topic": "home/temp", "payload": "{{measurement-value}}",
      "filter": "0,10,6,", "mask": "0,0xffff,0xffff," }
  ]
}
```

A filter selects by class, type and GUID, not by sensor index. To keep the sensors apart, put the sensor index in the topic, `home/temp/{{measurement-sensorindex}}`, and subscribe to the one you want.

[filename](./bottom-copyright.md ':include')
