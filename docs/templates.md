# Topic and value templates

Topics, payloads and values are [mustache](https://mustache.github.io/mustache.5.html) templates. A `{{token}}` is replaced with its value, and text around it is kept. So `vscp/{{guid}}/{{class}}/{{type}}` becomes `vscp/FF:FF:FF:FF:FF:FF:FF:FE:00:11:22:33:44:55:66:77/10/6` for a temperature event.

The old driver used *remote variables* whose names started with `_` (`_host`, `_topic`, `_simplify`, ...). Templates and the JSON configuration take their place; see [From the old driver](./migrating.md).

## Tokens of an event

These are used in the `publish` topics (when `bescape-pub-topics` is true), and in the `topic` and `payload` of `publish-values`.

| Token | Value |
| --- | --- |
| `{{guid}}` | The event's GUID, `FF:FF:...:77` |
| `{{guid[0]}}` ... `{{guid[15]}}` | A byte of the GUID, decimal (`{{xguid[n]}}` in hex) |
| `{{nickname}}` | The node's nickname: the last two bytes of the GUID, as one 16-bit number |
| `{{class}}`, `{{type}}` | The class and type, decimal (`{{xclass}}`, `{{xtype}}` in hex) |
| `{{head}}`, `{{obid}}`, `{{timestamp}}` | The event's head, object id and timestamp |
| `{{datetime}}` | The event's date and time, ISO 8601 (UTC) |
| `{{year}}`, `{{month}}`, `{{day}}`, `{{hour}}`, `{{minute}}`, `{{second}}` | Parts of it |
| `{{sizedata}}` | The number of data bytes |
| `{{data}}` | The data bytes, `1,2,3` |
| `{{data[0]}}` ... | A data byte, decimal (`{{xdata[n]}}` in hex) |
| `{{is-measurement}}` | `true` or `false` |
| `{{measurement-value}}`, `{{value}}` | The measured value, such as `23.48` |
| `{{measurement-unit}}` | The unit (0-3) |
| `{{measurement-sensorindex}}` | The sensor index |
| `{{measurement-zone}}`, `{{measurement-subzone}}` | The zone and subzone (0 for Level I measurements) |
| `{{json}}` | The whole event as JSON (`publish-values` only) |
| `{{string}}` | The whole event as a VSCP string, `head,class,type,obid,datetime,timestamp,GUID,data` (`publish-values` only) |
| `{{driver-guid}}`, `{{ifguid}}`, `{{srvguid}}` | The driver's GUID |
| `{{driver-name}}`, `{{driver-version}}` | `vscpl2drv-mqtt` and its version (`publish` topics and the will) |
| `{{clientid}}`, `{{user}}`, `{{host}}` | From the `mqtt` block (`publish` topics) |
| `{{rnd}}` | 16 random hex digits (in `clientid` only) |

**User escapes** are your own tokens, set in `mqtt.user-escapes`:

```json
"user-escapes": { "site": "home", "building": "garage" }
```

They can be used in all templates: `{{site}}/{{building}}/temperature`.

## Tokens of a message

These are used in the `value` and `event` templates of `subscribe-values`.

| Token | Value |
| --- | --- |
| `{{payload}}` | The whole message |
| `{{topic}}` | The topic the message came on |
| `{{topic[0]}}`, `{{topic[1]}}`, ... | Its levels: for `home/sensors/7/temperature`, `{{topic[2]}}` is `7` |
| `{{json.name}}` | A member of a JSON message. Objects nest: `{{json.room.temp}}`. Array items are numbered: `{{json.list.0}}` |
| `{{driver-guid}}` and the user escapes | As above |

For example, a sensor that publishes `{"room":{"temp":19.5,"hum":40}}` on `office/climate`:

```json
"subscribe-values": [
  { "topic": "office/climate", "value": "{{json.room.temp}}",
    "event": { "class": 1060, "type": 6, "unit": 1 } },
  { "topic": "office/climate", "value": "{{json.room.hum}}",
    "event": { "class": 1060, "type": 35, "unit": 0 } }
]
```

This gives a temperature event and a humidity event (type 35) for each message.

## Escaping

Values are inserted as they are, without HTML escaping. So `{{json}}` in a payload is the event's JSON, quotes and all, and `{"value":{{value}},"event":{{json}}}` is valid JSON.

[filename](./bottom-copyright.md ':include')
