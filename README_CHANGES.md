# Changes in vscpl2drv-mqtt

Every change that goes into a release is listed here, newest release first.
Add each change under **Unreleased** when it is made. When a release is
tagged, rename **Unreleased** to the version and date, and start a new
**Unreleased** section above it.

## Unreleased

- Docs: link to the documentation at the top of the README
- vscp library b77097bc: VSCP event dates read from JSON and XML were one month late, and the legacy JSON key `vscpObId` is read
- Docs: install with apt from the VSCP apt repository, https://apt.vscp.org

## v26.12.3 - 2026-12-17

- Raspberry Pi packages for both Debian releases: `_bookworm` and `_trixie` (Raspberry Pi OS 13). The armhf package did not install on trixie ("Depends: libssl3 but it is not installable"): trixie renamed OpenSSL's package libssl3t64, and on 32-bit ARM it is not compatible with libssl3. The cross build names the package the build system has

## v26.12.1 - 2026-12-17

The driver is rewritten. Old configurations must be redone; see "From the old driver" in the manual.

- Uses the MQTT client of the VSCP MQTT daemon, with the same "mqtt" configuration block and the same security: user and password, TLS with CA and client certificates, TLS-PSK, MQTT 3.1/3.1.1/5, a last will and reconnection. When the broker is not there at start, the driver keeps trying to connect, and the daemon starts anyway
- The configuration is a JSON file (or a JSON string in path-config). The XML configuration and the "_" remote variables (_host, _topic, _simplify, ...) are gone
- One driver publishes and subscribes. Events from the daemon go to the "publish" topics (JSON, XML, string or binary); VSCP events on the "subscribe" topics go to the daemon
- Mustache templates for topics and values: "publish-values" publishes measurements as plain values ({{measurement-value}}, {{json}}, ... in topic and payload); "subscribe-values" turns plain values, or values in JSON messages ({{payload}}, {{json.room.temp}}, {{topic[2]}}), into CLASS1.MEASUREMENT, CLASS2.MEASUREMENT_STR or CLASS2.MEASUREMENT_FLOAT events. Templates are not HTML-escaped
- Events from MQTT without a GUID get the driver's GUID
- Incoming and outgoing filters, queue limits, and a log of its own (file and console)
- Built with CMake; the VSCP sources are fetched with FetchContent (cmake/vscp-sources.cmake, vscp 895b7918f). Linux, Raspberry Pi (arm64, armhf), Windows (MSVC and vcpkg) and macOS; the old autotools, Visual Studio and MinGW files are removed
- Directory layout of the other drivers: src/, resources/, cmake/, man/, test/, docs/
- Only the driver API is exported, so the driver's spdlog, json, mosquitto client and VSCP helpers never mix with the daemon's
- Packages: deb, rpm, tar.gz and zip on Linux, deb for Raspberry Pi, tar.gz and zip on macOS, zip on Windows
- Version is year.month.patch (26.12.x), raised by the "Update version" workflow
- Test (ctest): loads the driver and checks the API; with the mosquitto broker installed, events and values both ways through a private broker
- CI: one workflow and status badge per platform (Linux, Windows, macOS, Raspberry Pi 64/32-bit)
- Manual: docsify on GitHub Pages and as a PDF on every release; man page rewritten
- Builds again: sockettcp.c is no longer part of vscp; the driver now builds vscphelper-common.cpp and the helper logging sources instead
- Build against the latest vscp master (d75d4f5c6)
- Man page vscpl2drv-mqtt(1) describes the driver and its configuration file. It is converted from man/vscpl2drv-mqtt.1.md with pandoc when the driver is built and installed in share/man/man1; old man page scripts and generated files are removed
- Fix the CI checksum step: readable SHA256SUMS files, bash 3.2 on macOS, and jobs that run in a subfolder
- Replace the third-party git submodules (vscp, fmt, spdlog, Mustache, json) with CMake FetchContent (same pinned commits)
- Add scripts/download-artifacts.sh to download and verify the newest CI build artifacts
- CI writes a SHA256SUMS-<artifact> checksum file into every uploaded build artifact
- Added CI artifact creation (556be94)
- Initial plan (591a508)
- Fix macOS build: replace sem_timedwait with portable sem_trywait fallback (4c070d7)
- Initial plan (132bcae)
- Added CI workflows (8d66bf3)
- Updated to work with latest vscp base code (5dcc046)
- Now using cmake (49e782a)
- Added checkout info (7fd5a09)
- Paths now realtive to submodule (ca9f121)
- Updated build instructions (67fb44d)
- Cleaned up (94f59d6)
- Ignoring config and make file (bd48f4f)
- Ignoring build files (f1739a7)
- Fixed type (5ddc279)
- Added build info (57e4f88)
- Updated fundings (2bb483b)
- Changed copyright year (d7571cf)
- Reading encryption key (3c7ad3a)
- Rearranged (e613d41)
- submodule update (b22483c)
- simple subscribe is now in place (cf3e1d0)
- pub/sub works (2ffd917)
- Adopted helper changes (d1fc127)
- publish functionality in place (0f618d2)
- mongoose removed (5374323)
- Removed mongoose submodule (8931450)
- Driver builds again (5b61921)
- Adopting submodules instead of copies (4e90518)
- using  submodules instead of copies (748dd22)
- Added submosule (fff8758)
- Reverting to /srv folder (e825a32)
- cleared rules (573276f)
- override dh_build (03fbea1)
- Adding buildflags to rules (6595174)
- Set verbose flag i rules (30a220d)
- Changed mean build tool from 11 to 10.2 (c240d63)
- Added confiog.log to gitignore (689b430)
- Fixed misspelled static file (8ba473f)
- Removed some junk (287f9ca)
- static now builds with dl (0679743)
- Remove all tag from toop make (3bcbbfa)
- Added static to install (5ed64d7)
- Removed default destdir setting from config (120c37e)
- removed override of auto install (94a32cf)
- changed install folder (5690b7e)
- Removed implicit autoreconf (9cd650a)
- Now removing static lib in 'clean' (5785c52)
- Added  readme for man page generation (a4dbd59)
- Removed some junk (4673042)
- deb file in sync with make (bffffba)
- ...and 9 earlier commits (see `git log`)

No release has been tagged yet.
