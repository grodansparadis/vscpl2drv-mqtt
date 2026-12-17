// vscpl2drv-mqtt.cpp
//
// The VSCP Level II driver API of the MQTT driver: VSCPOpen, VSCPClose,
// VSCPWrite, VSCPRead, VSCPGetVersion and VSCPGetVendorString. The
// interface is described in
// https://grodansparadis.github.io/vscp-doc-spec/#/./vscp_driver_interfaces
//
// This file is part of the VSCP Project (https://www.vscp.org)
//
// The MIT License (MIT)
//
// Copyright (C) 2000-2026 Ake Hedman, the VSCP project <info@vscp.org>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//

#ifdef WIN32
#include <pch.h>
#endif

#include <map>
#include <mutex>
#include <string>

#include <canal.h>
#include <vscp.h>

#include "mqttobj.h"
#include "version.h"
#include "vscpl2drv-mqtt.h"

// The open drivers. A handle is the index plus an offset, so 0 is never a
// valid handle.
#define DRIVER_HANDLE_OFFSET 1681

static std::map<long, CMqttObj *> g_ifMap;
static std::mutex g_mapMutex;

static long
addDriverObject(CMqttObj *pobj)
{
  std::lock_guard<std::mutex> lock(g_mapMutex);
  long h = 0;
  while (g_ifMap.end() != g_ifMap.find(h)) {
    h++;
  }
  g_ifMap[h] = pobj;
  return h + DRIVER_HANDLE_OFFSET;
}

static CMqttObj *
getDriverObject(long handle)
{
  std::lock_guard<std::mutex> lock(g_mapMutex);
  auto it = g_ifMap.find(handle - DRIVER_HANDLE_OFFSET);
  return (g_ifMap.end() == it) ? nullptr : it->second;
}

static CMqttObj *
removeDriverObject(long handle)
{
  std::lock_guard<std::mutex> lock(g_mapMutex);
  auto it = g_ifMap.find(handle - DRIVER_HANDLE_OFFSET);
  if (g_ifMap.end() == it) {
    return nullptr;
  }
  CMqttObj *pobj = it->second;
  g_ifMap.erase(it);
  return pobj;
}

///////////////////////////////////////////////////////////////////////////////
// VSCPOpen
//

extern "C" DRIVER_API long
VSCPOpen(const char *pPathConfig, const char *pguid)
{
  if ((nullptr == pPathConfig) || (nullptr == pguid)) {
    return 0;
  }

  CMqttObj *pobj = new CMqttObj();
  if (VSCP_ERROR_SUCCESS != pobj->open(std::string(pPathConfig), reinterpret_cast<const uint8_t *>(pguid))) {
    delete pobj;
    return 0;
  }

  return addDriverObject(pobj);
}

///////////////////////////////////////////////////////////////////////////////
// VSCPClose
//

extern "C" DRIVER_API int
VSCPClose(long handle)
{
  CMqttObj *pobj = removeDriverObject(handle);
  if (nullptr == pobj) {
    return CANAL_ERROR_NOT_OPEN;
  }

  pobj->close();
  delete pobj;

  return CANAL_ERROR_SUCCESS;
}

///////////////////////////////////////////////////////////////////////////////
// VSCPWrite
//

extern "C" DRIVER_API int
VSCPWrite(long handle, const vscpEvent *pEvent, unsigned long /*timeout*/)
{
  if (nullptr == pEvent) {
    return CANAL_ERROR_PARAMETER;
  }

  CMqttObj *pobj = getDriverObject(handle);
  if (nullptr == pobj) {
    return CANAL_ERROR_NOT_OPEN;
  }

  return pobj->addEvent2SendQueue(pEvent) ? CANAL_ERROR_SUCCESS : CANAL_ERROR_FIFO_FULL;
}

///////////////////////////////////////////////////////////////////////////////
// VSCPRead
//

extern "C" DRIVER_API int
VSCPRead(long handle, vscpEvent *pEvent, unsigned long timeout)
{
  if (nullptr == pEvent) {
    return CANAL_ERROR_PARAMETER;
  }

  CMqttObj *pobj = getDriverObject(handle);
  if (nullptr == pobj) {
    return CANAL_ERROR_NOT_OPEN;
  }

  return pobj->readEvent(pEvent, timeout);
}

///////////////////////////////////////////////////////////////////////////////
// VSCPGetVersion
//

extern "C" DRIVER_API unsigned long
VSCPGetVersion(void)
{
  return ((unsigned long) MAJOR_VERSION << 24) + ((unsigned long) MINOR_VERSION << 16) +
         ((unsigned long) RELEASE_VERSION << 8) + BUILD_VERSION;
}

///////////////////////////////////////////////////////////////////////////////
// VSCPGetVendorString
//

extern "C" DRIVER_API const char *
VSCPGetVendorString(void)
{
  return VSCP_DLL_VENDOR;
}
