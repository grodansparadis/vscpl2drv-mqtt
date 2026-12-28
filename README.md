# vscpl2drv-mqtt

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Linux](https://github.com/grodansparadis/vscpl2drv-mqtt/actions/workflows/build-linux.yml/badge.svg?branch=master)](https://github.com/grodansparadis/vscpl2drv-mqtt/actions/workflows/build-linux.yml?query=branch%3Amaster)
[![Windows](https://github.com/grodansparadis/vscpl2drv-mqtt/actions/workflows/build-windows.yml/badge.svg?branch=master)](https://github.com/grodansparadis/vscpl2drv-mqtt/actions/workflows/build-windows.yml?query=branch%3Amaster)
[![macOS](https://github.com/grodansparadis/vscpl2drv-mqtt/actions/workflows/build-macos.yml/badge.svg?branch=master)](https://github.com/grodansparadis/vscpl2drv-mqtt/actions/workflows/build-macos.yml?query=branch%3Amaster)
[![Raspberry Pi 64-bit](https://github.com/grodansparadis/vscpl2drv-mqtt/actions/workflows/build-raspberry-pi-arm64.yml/badge.svg?branch=master)](https://github.com/grodansparadis/vscpl2drv-mqtt/actions/workflows/build-raspberry-pi-arm64.yml?query=branch%3Amaster)
[![Raspberry Pi 32-bit](https://github.com/grodansparadis/vscpl2drv-mqtt/actions/workflows/build-raspberry-pi-armhf.yml/badge.svg?branch=master)](https://github.com/grodansparadis/vscpl2drv-mqtt/actions/workflows/build-raspberry-pi-armhf.yml?query=branch%3Amaster)
[![PDF manual](https://github.com/grodansparadis/vscpl2drv-mqtt/actions/workflows/docs-pdf.yml/badge.svg?branch=master)](https://github.com/grodansparadis/vscpl2drv-mqtt/actions/workflows/docs-pdf.yml?query=branch%3Amaster)

<img src="./logo.png" width="100">

**Documentation:** <https://grodansparadis.github.io/vscpl2drv-mqtt/>

* **Available for**: Linux (also Raspberry Pi, 32- and 64-bit), Windows, macOS
* **Driver Linux**: libvscpl2drv-mqtt.so
* **Driver Windows**: vscpl2drv-mqtt.dll
* **Driver macOS**: libvscpl2drv-mqtt.dylib

A VSCP Level II driver that connects the [VSCP daemon](https://github.com/grodansparadis/vscp-tcpip-daemon) or the [VSCP MQTT daemon](https://github.com/grodansparadis/vscp-mqtt-daemon) to an MQTT broker:

* events from the daemon are published on MQTT topics, as JSON, XML, a string or binary;
* VSCP events published on MQTT topics are sent to the daemon;
* measurements can also be published as plain values, for example `21.5` on `home/kitchen/temperature`;
* plain values, or values inside JSON messages, become measurement events.

Topics, payloads and values are mustache templates with tokens such as `{{guid}}`, `{{class}}`, `{{measurement-value}}`, `{{topic[2]}}` and `{{json.room.temp}}`. The configuration is a JSON file. The MQTT connection is that of the VSCP MQTT daemon, with the same `mqtt` configuration and the same security: user and password, TLS with CA and client certificates, TLS-PSK, MQTT 5, a last will and reconnection.

## Documentation

* **The manual:** <https://grodansparadis.github.io/vscpl2drv-mqtt>
* **As a PDF:** [vscpl2drv-mqtt.pdf](https://github.com/grodansparadis/vscpl2drv-mqtt/releases/download/docs-latest/vscpl2drv-mqtt.pdf). Every release also has the PDF of its own version.
* **Man page:** `man vscpl2drv-mqtt`
* **The Level II driver API:** described in [the VSCP specification](https://grodansparadis.github.io/vscp-doc-spec/#/./vscp_driver_interfaces)

## Install

[Releases](https://github.com/grodansparadis/vscpl2drv-mqtt/releases) have packages for Linux (deb, rpm, tar.gz), Raspberry Pi (arm64 and armhf deb, for Raspberry Pi OS bookworm and trixie), macOS and Windows, with SHA256 checksums. See [Install the driver](https://grodansparadis.github.io/vscpl2drv-mqtt/#/install).

## Build

The VSCP sources are fetched with CMake's FetchContent, at the commit named in `cmake/vscp-sources.cmake`.

**Linux** (also on a Raspberry Pi):

```bash
sudo apt install build-essential cmake pandoc libmosquitto-dev libssl-dev libexpat1-dev mosquitto
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

**macOS:**

```bash
brew install cmake pandoc mosquitto openssl@3 expat cjson
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH="$(brew --prefix openssl@3);$(brew --prefix expat);$(brew --prefix mosquitto)"
cmake --build build -j
```

**Windows**, with Visual Studio 2022 and [vcpkg](https://vcpkg.io):

```powershell
vcpkg install mosquitto:x64-windows openssl:x64-windows expat:x64-windows pthreads:x64-windows
cmake -S . -B build -A x64 -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake
cmake --build build --config Release
```

Then run `cpack` in the build folder to make the packages. More in [Build the driver from source](https://grodansparadis.github.io/vscpl2drv-mqtt/#/build).

## Changes

See [README_CHANGES.md](README_CHANGES.md).

## License

MIT, see [LICENSE](LICENSE).
