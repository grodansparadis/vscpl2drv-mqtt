// mqttobj.h
//
// The VSCP Level II MQTT driver: connects to an MQTT broker with the VSCP
// MQTT client (the same client and the same "mqtt" configuration as the
// VSCP MQTT daemon), publishes the events it gets from the daemon and turns
// what it receives on subscribed topics into events.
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

#ifndef VSCPL2DRV_MQTT_MQTTOBJ_H
#define VSCPL2DRV_MQTT_MQTTOBJ_H

#include <atomic>
#include <condition_variable>
#include <deque>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include <guid.h>
#include <vscp.h>

#include <nlohmann/json.hpp>

class vscpClientMqtt;
struct mosquitto_message;

/*!
    A topic the driver publishes a value on: when an event the daemon sends
    to the driver matches the filter, the topic and the payload templates
    are rendered with the event's tokens ({{guid}}, {{measurement-value}},
    ...) and published as they are.
*/
struct CValuePublish {
  std::string m_topic;   // Topic template
  std::string m_payload; // Payload template
  vscpEventFilter m_filter;
  int m_qos;
  bool m_bRetain;
};

/*!
    A topic the driver takes values from: the payload of a message on a
    matching topic is rendered with the "value" template ({{payload}},
    {{json.temperature}}, {{topic[2]}}, ...), converted to a number and sent
    to the daemon as a measurement event.
*/
struct CValueSubscribe {
  std::string m_topic; // Subscription (may hold + and #)
  int m_qos;
  std::string m_value;  // Value template, default "{{payload}}"
  nlohmann::json m_event; // "class", "type", "unit", "sensorindex", ... (numbers or templates)
};

class CMqttObj {
public:
  CMqttObj();
  ~CMqttObj();

  /*!
      Read the configuration, connect to the broker and start the worker.
      @param path Path to the JSON configuration file, or the JSON itself
      @param pguid The 16 byte GUID the daemon gave the driver
      @return VSCP_ERROR_SUCCESS or an error code
  */
  int open(const std::string &path, const uint8_t *pguid);

  /// Disconnect and stop
  void close(void);

  /*!
      An event from the daemon: queued for publishing if it passes the
      outgoing filter. The event is copied.
      @return true if queued or filtered away, false if the queue is full
  */
  bool addEvent2SendQueue(const vscpEvent *pEvent);

  /*!
      An event for the daemon: queued if it passes the incoming filter.
      The event is copied.
  */
  bool addEvent2ReceiveQueue(const vscpEvent *pEvent);

  /*!
      Wait for an event for the daemon.
      @param pEvent Gets the event (the caller frees its data)
      @param timeout Milliseconds to wait (0 = do not wait)
      @return CANAL_ERROR_SUCCESS, CANAL_ERROR_FIFO_EMPTY or CANAL_ERROR_TIMEOUT
  */
  int readEvent(vscpEvent *pEvent, unsigned long timeout);

  /// Read the configuration (a file path or a JSON string)
  int doLoadConfig(const std::string &path);

  /// The tokens an event gives templates (topic and payload)
  static void setEventTokens(void *pdata, const vscpEvent &ev, const cguid &drvguid);

  /// Called by the MQTT client for every message (value subscriptions)
  void handleRawMessage(const struct mosquitto_message *pmsg);

  /// Called by the MQTT client for every event it decoded from a message
  void handleClientEvent(vscpEvent &ev);

private:
  void workerThread(void);
  bool connectClient(void);
  void publishValues(const vscpEvent &ev);
  void setupLogging(const nlohmann::json &j);

public:
  // Configuration
  bool m_bDebug;
  std::string m_path;
  cguid m_guid;
  nlohmann::json m_j_config;
  nlohmann::json m_j_mqtt; // The "mqtt" block, as for the VSCP MQTT daemon
  vscpEventFilter m_filterIn;
  vscpEventFilter m_filterOut;
  size_t m_maxInQueue;
  size_t m_maxOutQueue;
  int m_connectRetry; // Seconds between attempts to make the first connection
  std::map<std::string, std::string> m_userEscapes;

  std::list<CValuePublish> m_valuePublish;
  std::list<CValueSubscribe> m_valueSubscribe;

private:
  std::unique_ptr<vscpClientMqtt> m_client;
  std::mutex m_mutexClient;

  std::atomic<bool> m_bQuit;
  std::thread m_worker;

  std::deque<vscpEvent *> m_sendQueue;
  std::mutex m_mutexSendQueue;
  std::condition_variable m_cvSendQueue;

  std::deque<vscpEvent *> m_receiveQueue;
  std::mutex m_mutexReceiveQueue;
  std::condition_variable m_cvReceiveQueue;
};

#endif
