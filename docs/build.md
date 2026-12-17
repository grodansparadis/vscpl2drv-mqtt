# Build the driver from source

The driver is built with CMake 3.16 or newer and a C++17 compiler.

CMake downloads the VSCP sources the driver uses with FetchContent, at a fixed commit that `cmake/vscp-sources.cmake` names. It also downloads nlohmann/json, spdlog and mustache. Every download is checked against its SHA256.

To build against a local vscp checkout instead, add `-DFETCHCONTENT_SOURCE_DIR_VSCP_SOURCES=/path/to/vscp`. With `-DFETCHCONTENT_FULLY_DISCONNECTED=ON`, the sources downloaded before are used without network access.

The libraries the driver needs are:

* libmosquitto (the MQTT client);
* OpenSSL;
* Expat;
* pthreads, which on Windows comes from PThreads4W.

## Linux (also Raspberry Pi)

```bash
sudo apt install build-essential cmake git pandoc \
                 libmosquitto-dev libssl-dev libexpat1-dev
git clone https://github.com/grodansparadis/vscpl2drv-mqtt.git
cd vscpl2drv-mqtt
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

The driver is `build/libvscpl2drv-mqtt.so`. Then:

* install it in /var/lib/vscp/drivers/level2 with `sudo cmake --install build`;
* or make packages (deb, rpm, tar.gz, zip) in the build folder with `cd build && cpack`.

pandoc makes the man page; without pandoc, the build leaves out the man page.

### Tests

```bash
sudo apt install mosquitto   # The broker, for the full test
ctest --test-dir build --output-on-failure
```

The test loads the driver and checks the driver API. If the mosquitto broker program is installed, it also starts a private broker on a free port and checks four things, both ways:

* events become MQTT messages;
* MQTT messages become events;
* measurements are published as values;
* values become measurement events.

The test does not touch a broker that already runs.

### Cross-compiling for the Raspberry Pi

On Debian or Ubuntu, for 64-bit Raspberry Pi OS (use `armhf` and `arm-linux-gnueabihf` for 32-bit):

```bash
sudo dpkg --add-architecture arm64
sudo apt update
sudo apt install g++-aarch64-linux-gnu libmosquitto-dev:arm64 libssl-dev:arm64 libexpat1-dev:arm64
cmake -S . -B build-arm64 -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
  -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc -DCMAKE_CXX_COMPILER=aarch64-linux-gnu-g++ \
  -DCPACK_DEBIAN_PACKAGE_ARCHITECTURE=arm64 -DBUILD_TESTING=OFF
cmake --build build-arm64 -j
cd build-arm64 && cpack -G DEB
```

## macOS

Install the Xcode command line tools (`xcode-select --install`) and [Homebrew](https://brew.sh), then:

```bash
brew install cmake pandoc mosquitto openssl@3 expat cjson
git clone https://github.com/grodansparadis/vscpl2drv-mqtt.git
cd vscpl2drv-mqtt
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH="$(brew --prefix openssl@3);$(brew --prefix expat);$(brew --prefix mosquitto)"
cmake --build build -j
ctest --test-dir build --output-on-failure
```

The driver is `build/libvscpl2drv-mqtt.dylib`. `cpack` makes tar.gz and zip archives.

Newer libmosquitto headers include `cjson/cJSON.h`, which is why cjson is in the list.

## Windows

You need Visual Studio 2022 or newer, with "Desktop development with C++" (it includes CMake), and [vcpkg](https://vcpkg.io) for the libraries.

In a *Developer PowerShell for VS*:

```powershell
git clone https://github.com/microsoft/vcpkg.git C:\vcpkg
C:\vcpkg\bootstrap-vcpkg.bat
C:\vcpkg\vcpkg install mosquitto:x64-windows openssl:x64-windows expat:x64-windows pthreads:x64-windows

git clone https://github.com/grodansparadis/vscpl2drv-mqtt.git
cd vscpl2drv-mqtt
cmake -S . -B build -A x64 `
  -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake `
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build build --config Release
```

The driver is `build\Release\vscpl2drv-mqtt.dll`. vcpkg copies the DLLs it needs next to it, and they must stay together.

* To make a zip archive with the driver, its DLLs, the license and a sample configuration, run `cpack --config build/CPackConfig.cmake -G ZIP -C Release`.
* With [NSIS](https://nsis.sourceforge.io) installed, `-G NSIS` makes an installer.

## Build artifacts from CI

Every push builds the driver on GitHub Actions for:

* Linux;
* Windows;
* macOS;
* Raspberry Pi, 32-bit and 64-bit.

Each platform has its own workflow and status badge. To download the newest packages of a branch, with their checksums checked, run:

```bash
scripts/download-artifacts.sh
```

It needs the [GitHub CLI](https://cli.github.com), signed in with `gh auth login`.

[filename](./bottom-copyright.md ':include')
