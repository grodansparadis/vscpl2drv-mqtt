// vscpl2drv-mqtt.h
//
// The VSCP Level II driver API of the MQTT driver.
//
// This file is part of the VSCP Project (https://www.vscp.org)
//
// The MIT License (MIT)
//
// Copyright (C) 2000-2026 Ake Hedman, the VSCP project <info@vscp.org>
//
// SPDX-License-Identifier: MIT
//

#ifndef VSCPL2DRV_MQTT_H
#define VSCPL2DRV_MQTT_H

#include <vscp.h>

#ifdef WIN32
#define DRIVER_API __declspec(dllexport)
#else
#define DRIVER_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

DRIVER_API long VSCPOpen(const char *pPathConfig, const char *pguid);
DRIVER_API int VSCPClose(long handle);
DRIVER_API int VSCPWrite(long handle, const vscpEvent *pEvent, unsigned long timeout);
DRIVER_API int VSCPRead(long handle, vscpEvent *pEvent, unsigned long timeout);
DRIVER_API unsigned long VSCPGetVersion(void);
DRIVER_API const char *VSCPGetVendorString(void);

#ifdef __cplusplus
}
#endif

#endif
