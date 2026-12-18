# Install the driver

Every [release](https://github.com/grodansparadis/vscpl2drv-mqtt/releases) has packages for all platforms. The checksums are in SHA256SUMS, and the manual is attached as a PDF.

| Platform | Package |
| --- | --- |
| Debian, Ubuntu, Raspberry Pi OS (64-bit PC) | `vscpl2drv-mqtt_<version>_amd64.deb` |
| Raspberry Pi OS 13 (trixie), 64-bit | `vscpl2drv-mqtt_<version>_arm64_trixie.deb` |
| Raspberry Pi OS 13 (trixie), 32-bit | `vscpl2drv-mqtt_<version>_armhf_trixie.deb` |
| Raspberry Pi OS 12 (bookworm), 64-bit | `vscpl2drv-mqtt_<version>_arm64_bookworm.deb` |
| Raspberry Pi OS 12 (bookworm), 32-bit | `vscpl2drv-mqtt_<version>_armhf_bookworm.deb` |
| Fedora, RHEL and similar | `vscpl2drv-mqtt-<version>-1.x86_64.rpm` |
| Other Linux | `vscpl2drv-mqtt_<version>_Linux-x86_64.tar.gz` |
| macOS (Apple Silicon) | `vscpl2drv-mqtt_<version>_Darwin-arm64.tar.gz` |
| Windows (64-bit) | `vscpl2drv-mqtt_<version>_Windows-AMD64.zip` |

`cat /etc/os-release` shows which Raspberry Pi OS release you have (`VERSION_CODENAME`). Take the package for that release: trixie renamed the OpenSSL library package (`libssl3t64`), so a bookworm package stops with "Depends: libssl3 but it is not installable" on trixie.

## Install with apt

Released packages (`vscpl2drv-mqtt`) are served by the signed VSCP apt repository
[apt.vscp.org](https://apt.vscp.org), for Debian and Raspberry Pi OS (bookworm and trixie) and Ubuntu (jammy and noble).
Add the repository once:

```bash
curl -fsSL https://apt.vscp.org/vscp-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/vscp-archive-keyring.gpg >/dev/null
. /etc/os-release
echo "deb [signed-by=/usr/share/keyrings/vscp-archive-keyring.gpg] https://apt.vscp.org/ $VERSION_CODENAME main" \
  | sudo tee /etc/apt/sources.list.d/vscp.list
sudo apt update
```

then install with

```bash
sudo apt install vscpl2drv-mqtt
```

and `sudo apt upgrade` brings new releases. Not every release is built for
every distribution and architecture: if apt does not find the package or the
newest version, take it from the
[releases page](https://github.com/grodansparadis/vscpl2drv-mqtt/releases). See the
[VSCP apt repository](https://github.com/grodansparadis/vscp/wiki/VSCP-apt-repository) wiki page for more.

## Linux

```bash
sudo apt install ./vscpl2drv-mqtt_<version>_amd64.deb
```

The package needs libmosquitto1 and OpenSSL; apt installs them. It installs:

| File | |
| --- | --- |
| /var/lib/vscp/drivers/level2/libvscpl2drv-mqtt.so | The driver |
| /usr/share/vscpl2drv-mqtt/mqtt.json | A sample configuration |
| /usr/share/man/man1/vscpl2drv-mqtt.1 | The man page |

Copy the sample configuration to where the daemon keeps its driver configurations, and edit it (see [Configure the driver](./configure.md)):

```bash
sudo cp /usr/share/vscpl2drv-mqtt/mqtt.json /etc/vscp/mqtt.json
sudo chown root:vscp /etc/vscp/mqtt.json
sudo chmod 640 /etc/vscp/mqtt.json   # It may hold a password
```

## macOS

Install the libraries with Homebrew, and unpack the archive:

```bash
brew install mosquitto openssl@3 expat
sudo mkdir -p /var/lib/vscp/drivers/level2
sudo tar -xzf vscpl2drv-mqtt_<version>_Darwin-arm64.tar.gz -C /
```

## Windows

Unpack the zip archive, for example in `C:\Program Files\vscp\drivers\level2`. Keep the DLLs from the archive (mosquitto, OpenSSL, pthreads) in the same folder as `vscpl2drv-mqtt.dll`. A sample configuration is in `config\mqtt.json`.

## Add the driver to the daemon

### The VSCP daemon (vscpd)

Add the driver to the `level2` list in `/etc/vscp/vscpd.json`:

```json
"drivers": {
  "level2": [
    {
      "enable": true,
      "name": "mqtt1",
      "path-driver": "/var/lib/vscp/drivers/level2/libvscpl2drv-mqtt.so",
      "path-config": "/etc/vscp/mqtt.json",
      "guid": "FF:FF:FF:FF:FF:FF:FF:F5:03:00:00:00:00:00:00:01"
    }
  ]
}
```

Then restart the daemon with `sudo systemctl restart vscpd`.

* **name**: A name for the driver, which the daemon shows and logs.
* **path-driver**: The driver library.
* **path-config**: The configuration file. It can also be the JSON configuration itself, as a string that starts with `{`.
* **guid**: The driver's GUID. Events from MQTT without a GUID of their own get it. Every driver needs a GUID of its own. How to get GUIDs is described [here](https://grodansparadis.github.io/vscp-doc-spec/#/./vscp_globally_unique_identifiers).

### The VSCP MQTT daemon (mqttvscpd)

The driver entry in `/etc/vscp/mqttvscpd.json` is the same. The VSCP MQTT daemon is itself connected to a broker, so the driver is mostly useful there to reach a *second* broker. Use a client id that is different from the daemon's.

## The driver's log

With `"file-enable-log": true` in the configuration, the driver logs to `/var/log/vscp/vscpl2drv-mqtt.log`. The folder must be writable for the user the daemon runs as (vscp). The daemons create it.

[filename](./bottom-copyright.md ':include')
