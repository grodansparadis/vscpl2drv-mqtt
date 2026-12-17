// pch.h
//
// Included first by the VSCP sources on Windows (the same as in
// vscp-mqtt-daemon).
//
// SPDX-License-Identifier: MIT

#ifndef VSCPL2DRV_MQTT_PCH_H
#define VSCPL2DRV_MQTT_PCH_H

#ifdef WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <process.h>

#ifdef _MSC_VER
#define strncasecmp _strnicmp
#define strcasecmp _stricmp
#endif
#endif

#endif
