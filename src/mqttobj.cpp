// mqttobj.cpp
//
// The VSCP Level II MQTT driver object. See mqttobj.h.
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

#include "mqttobj.h"
#include "version.h"

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <vector>

#include <mosquitto.h>

#include <canal.h>
#include <vscp-client-mqtt.h>
#include <vscphelper.h>

#include <mustache.hpp>
#include <nlohmann/json.hpp>

#include <spdlog/async.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/spdlog.h>

using json = nlohmann::json;
using namespace kainjow::mustache;

// Name of the driver's logger
#define DRIVER_LOGGER "vscpl2drv-mqtt"

///////////////////////////////////////////////////////////////////////////////
// Helpers
//

// A new, empty event
static vscpEvent *
newEvent(void)
{
  vscpEvent *pev = new vscpEvent;
  memset(pev, 0, sizeof(vscpEvent));
  return pev;
}

// Delete an event and its data
static void
deleteEvent(vscpEvent *pev)
{
  if (nullptr != pev) {
    vscp_deleteEvent_v2(&pev);
  }
}

// A filter from a "filter" and a "mask" string ("priority,class,type,GUID").
// Empty strings let everything through.
static bool
readFilter(vscpEventFilter &filter, const json &j, const char *filterKey, const char *maskKey)
{
  vscp_clearVSCPFilter(&filter);

  if (j.contains(filterKey) && j[filterKey].is_string() && j[filterKey].get<std::string>().length()) {
    if (!vscp_readFilterFromString(&filter, j[filterKey].get<std::string>())) {
      spdlog::error("Configuration: '{}' is not a valid filter: '{}'", filterKey, j[filterKey].get<std::string>());
      return false;
    }
  }

  if (j.contains(maskKey) && j[maskKey].is_string() && j[maskKey].get<std::string>().length()) {
    if (!vscp_readMaskFromString(&filter, j[maskKey].get<std::string>())) {
      spdlog::error("Configuration: '{}' is not a valid mask: '{}'", maskKey, j[maskKey].get<std::string>());
      return false;
    }
  }

  return true;
}

// A JSON value as mustache data: objects and arrays keep their structure, so
// {{json.sensor.temperature}} and {{json.list.0}} can be used in templates.
static data
jsonToData(const json &j)
{
  if (j.is_object()) {
    data d{ data::type::object };
    for (auto it = j.begin(); it != j.end(); ++it) {
      d.set(it.key(), jsonToData(it.value()));
    }
    return d;
  }
  if (j.is_array()) {
    // Array members are named by their index so {{json.list.0}} works
    data d{ data::type::object };
    for (size_t i = 0; i < j.size(); i++) {
      d.set(std::to_string(i), jsonToData(j[i]));
    }
    return d;
  }
  if (j.is_string()) {
    return data{ j.get<std::string>() };
  }
  if (j.is_null()) {
    return data{ std::string() };
  }
  return data{ j.dump() }; // Numbers and booleans
}

// Render a template. MQTT payloads and topics are not HTML, so values are
// inserted as they are ({{json}} stays JSON), not HTML-escaped.
static std::string
render(const std::string &tmpl, data &tokens)
{
  mustache m{ tmpl };
  if (!m.is_valid()) {
    spdlog::error("Template '{}' is not valid: {}", tmpl, m.error_message());
    return std::string();
  }
  m.set_custom_escape([](const std::string &str) { return str; });
  return m.render(tokens);
}

// A number from a JSON item that is a number or a template string
static bool
getTemplateNumber(const json &j, const char *key, data &tokens, double &value)
{
  if (!j.contains(key)) {
    return false;
  }
  if (j[key].is_number()) {
    value = j[key].get<double>();
    return true;
  }
  if (j[key].is_string()) {
    std::string str = render(j[key].get<std::string>(), tokens);
    vscp_trim(str);
    char *pend = nullptr;
    value      = strtod(str.c_str(), &pend);
    return (str.length() && (nullptr != pend) && ('\0' == *pend));
  }
  return false;
}

// Split a topic into its levels
static std::vector<std::string>
topicLevels(const std::string &topic)
{
  std::vector<std::string> levels;
  std::string level;
  std::istringstream stream(topic);
  while (std::getline(stream, level, '/')) {
    levels.push_back(level);
  }
  return levels;
}

///////////////////////////////////////////////////////////////////////////////
// Callbacks from the MQTT client
//

// Every event the client decodes from a message on a "subscribe" topic
static void
clientEventCallback(vscpEvent &ev, void *pobj)
{
  if (nullptr != pobj) {
    static_cast<CMqttObj *>(pobj)->handleClientEvent(ev);
  }
}

// Every message, before the client decodes it (value subscriptions)
#ifdef WIN32
static void __stdcall
#else
static void
#endif
clientMessageCallback(struct mosquitto * /*mosq*/, void *pobj, const struct mosquitto_message *pmsg)
{
  if (nullptr != pobj) {
    static_cast<CMqttObj *>(pobj)->handleRawMessage(pmsg);
  }
}

///////////////////////////////////////////////////////////////////////////////
// CMqttObj
//

CMqttObj::CMqttObj()
  : m_bDebug(false)
  , m_maxInQueue(32000)
  , m_maxOutQueue(32000)
  , m_connectRetry(10)
  , m_bQuit(true)
{
  vscp_clearVSCPFilter(&m_filterIn);
  vscp_clearVSCPFilter(&m_filterOut);
}

CMqttObj::~CMqttObj()
{
  close();

  for (auto pev : m_sendQueue) {
    deleteEvent(pev);
  }
  m_sendQueue.clear();

  for (auto pev : m_receiveQueue) {
    deleteEvent(pev);
  }
  m_receiveQueue.clear();
}

///////////////////////////////////////////////////////////////////////////////
// open
//

int
CMqttObj::open(const std::string &path, const uint8_t *pguid)
{
  if (nullptr == pguid) {
    return VSCP_ERROR_PARAMETER;
  }

  m_guid.getFromArray(pguid);
  m_path = path;

  int rv = doLoadConfig(path);
  if (VSCP_ERROR_SUCCESS != rv) {
    spdlog::critical("Failed to load the configuration. The driver will not start.");
    return rv;
  }

  spdlog::info("vscpl2drv-mqtt {} started. GUID {}", VSCPL2DRV_MQTT_DISPLAY_VERSION, m_guid.getAsString());

  m_bQuit  = false;
  m_worker = std::thread(&CMqttObj::workerThread, this);

  return VSCP_ERROR_SUCCESS;
}

///////////////////////////////////////////////////////////////////////////////
// close
//

void
CMqttObj::close(void)
{
  if (m_bQuit && !m_worker.joinable()) {
    return;
  }

  m_bQuit = true;
  m_cvSendQueue.notify_all();
  m_cvReceiveQueue.notify_all();

  if (m_worker.joinable()) {
    m_worker.join();
  }

  {
    std::lock_guard<std::mutex> lock(m_mutexClient);
    if (m_client) {
      // Also when not connected: the client's network thread may still be
      // trying to reconnect, and must be stopped before the client is freed
      m_client->disconnect();
      m_client.reset();
    }
  }

  spdlog::info("vscpl2drv-mqtt stopped.");
  spdlog::default_logger()->flush();
}

///////////////////////////////////////////////////////////////////////////////
// setupLogging
//
// "logging": { "file-enable-log", "file-log-level", "file-pattern",
// "file-path", "file-max-size", "file-max-files", "console-enable-log",
// "console-log-level", "console-pattern" }, as for the other VSCP drivers.
//

void
CMqttObj::setupLogging(const json &jlog)
{
  bool bFile               = false;
  std::string fileLevel    = "info";
  std::string filePattern  = "[vscpl2drv-mqtt %c] [%^%l%$] %v";
  std::string filePath     = "/var/log/vscp/vscpl2drv-mqtt.log";
  size_t fileMaxSize       = 5 * 1024 * 1024;
  size_t fileMaxFiles      = 7;
  bool bConsole            = false;
  std::string consoleLevel = "info";
  std::string consolePattern = "[vscpl2drv-mqtt %c] [%^%l%$] %v";

  if (jlog.is_object()) {
    bFile        = jlog.value("file-enable-log", bFile);
    fileLevel    = jlog.value("file-log-level", fileLevel);
    filePattern  = jlog.value("file-pattern", filePattern);
    filePath     = jlog.value("file-path", filePath);
    fileMaxSize  = jlog.value("file-max-size", fileMaxSize);
    fileMaxFiles = jlog.value("file-max-files", fileMaxFiles);
    bConsole     = jlog.value("console-enable-log", bConsole);
    consoleLevel = jlog.value("console-log-level", consoleLevel);
    consolePattern = jlog.value("console-pattern", consolePattern);
  }

  std::vector<spdlog::sink_ptr> sinks;

  if (bConsole) {
    auto console = std::make_shared<spdlog::sinks::stdout_color_sink_mt>();
    console->set_level(spdlog::level::from_str(consoleLevel));
    console->set_pattern(consolePattern);
    sinks.push_back(console);
  }

  if (bFile) {
    try {
      auto file = std::make_shared<spdlog::sinks::rotating_file_sink_mt>(filePath, fileMaxSize, fileMaxFiles);
      file->set_level(spdlog::level::from_str(fileLevel));
      file->set_pattern(filePattern);
      sinks.push_back(file);
    }
    catch (const spdlog::spdlog_ex &ex) {
      // Without a log file the driver still works
      fprintf(stderr, "vscpl2drv-mqtt: Can not open log file %s: %s\n", filePath.c_str(), ex.what());
    }
  }

  // The driver is built so that this logger is its own and not the
  // daemon's (see cmake/driver-exports.map)
  auto logger = std::make_shared<spdlog::logger>(DRIVER_LOGGER, sinks.begin(), sinks.end());
  logger->set_level(spdlog::level::trace); // The sinks decide
  logger->flush_on(spdlog::level::info);
  spdlog::drop(DRIVER_LOGGER);
  spdlog::set_default_logger(logger);
}

///////////////////////////////////////////////////////////////////////////////
// doLoadConfig
//

int
CMqttObj::doLoadConfig(const std::string &pathArg)
{
  std::string path = pathArg;
  vscp_trim(path);

  if (path.empty()) {
    fprintf(stderr, "vscpl2drv-mqtt: No configuration file given.\n");
    return VSCP_ERROR_PARAMETER;
  }

  // A JSON string or the path to a JSON file
  try {
    if ('{' == path.at(0)) {
      m_j_config = json::parse(path);
    }
    else {
      std::ifstream in(path, std::ifstream::in);
      if (!in.is_open()) {
        fprintf(stderr, "vscpl2drv-mqtt: Can not open configuration file %s\n", path.c_str());
        return VSCP_ERROR_PARAMETER;
      }
      in >> m_j_config;
    }
  }
  catch (const std::exception &ex) {
    fprintf(stderr, "vscpl2drv-mqtt: Configuration %s is not valid JSON: %s\n", path.c_str(), ex.what());
    return VSCP_ERROR_PARSING;
  }

  if (!m_j_config.is_object()) {
    fprintf(stderr, "vscpl2drv-mqtt: Configuration %s is not a JSON object\n", path.c_str());
    return VSCP_ERROR_PARSING;
  }

  setupLogging(m_j_config.contains("logging") ? m_j_config["logging"] : json());

  try {
    m_bDebug       = m_j_config.value("debug", false);
    m_maxInQueue   = m_j_config.value("max-in-queue", m_maxInQueue);
    m_maxOutQueue  = m_j_config.value("max-out-queue", m_maxOutQueue);
    m_connectRetry = m_j_config.value("connect-retry", m_connectRetry);
    if (m_connectRetry < 1) {
      m_connectRetry = 1;
    }

    // Filters
    if (m_j_config.contains("filter") && m_j_config["filter"].is_object()) {
      json jf = m_j_config["filter"];
      if (!readFilter(m_filterIn, jf, "in-filter", "in-mask") ||
          !readFilter(m_filterOut, jf, "out-filter", "out-mask")) {
        return VSCP_ERROR_PARSING;
      }
    }

    // The MQTT connection, the same block as for the VSCP MQTT daemon
    if (!m_j_config.contains("mqtt") || !m_j_config["mqtt"].is_object()) {
      spdlog::critical("Configuration: The 'mqtt' block is missing.");
      return VSCP_ERROR_PARSING;
    }
    m_j_mqtt = m_j_config["mqtt"];

    // User escapes are tokens for the value templates too
    if (m_j_mqtt.contains("user-escapes") && m_j_mqtt["user-escapes"].is_object()) {
      for (auto it = m_j_mqtt["user-escapes"].begin(); it != m_j_mqtt["user-escapes"].end(); ++it) {
        if (it.value().is_string()) {
          m_userEscapes[it.key()] = it.value().get<std::string>();
        }
      }
    }

    // Values to publish
    m_valuePublish.clear();
    if (m_j_config.contains("publish-values") && m_j_config["publish-values"].is_array()) {
      for (const auto &jp : m_j_config["publish-values"]) {
        CValuePublish pub;
        pub.m_topic   = jp.value("topic", std::string());
        pub.m_payload = jp.value("payload", std::string("{{measurement-value}}"));
        pub.m_qos     = jp.value("qos", 0);
        pub.m_bRetain = jp.value("retain", false);
        if (pub.m_topic.empty()) {
          spdlog::error("Configuration: A 'publish-values' item has no topic. Skipped.");
          continue;
        }
        if (!readFilter(pub.m_filter, jp, "filter", "mask")) {
          return VSCP_ERROR_PARSING;
        }
        m_valuePublish.push_back(pub);
      }
    }

    // Values to subscribe to
    m_valueSubscribe.clear();
    if (m_j_config.contains("subscribe-values") && m_j_config["subscribe-values"].is_array()) {
      for (const auto &js : m_j_config["subscribe-values"]) {
        CValueSubscribe sub;
        sub.m_topic = js.value("topic", std::string());
        {
          // The topic may hold user escapes and the driver's GUID
          data tokens;
          tokens.set("driver-guid", m_guid.getAsString());
          for (const auto &item : m_userEscapes) {
            tokens.set(item.first, item.second);
          }
          sub.m_topic = render(sub.m_topic, tokens);
        }
        sub.m_qos   = js.value("qos", 0);
        sub.m_value = js.value("value", std::string("{{payload}}"));
        sub.m_event = js.contains("event") ? js["event"] : json::object();
        if (sub.m_topic.empty() || !sub.m_event.is_object()) {
          spdlog::error("Configuration: A 'subscribe-values' item needs a topic and an event. Skipped.");
          continue;
        }
        if (!sub.m_event.contains("class") || !sub.m_event.contains("type")) {
          spdlog::error("Configuration: The event of 'subscribe-values' topic {} needs a class and a type. Skipped.",
                        sub.m_topic);
          continue;
        }
        m_valueSubscribe.push_back(sub);
      }
    }
  }
  catch (const std::exception &ex) {
    spdlog::critical("Configuration: {}", ex.what());
    return VSCP_ERROR_PARSING;
  }

  spdlog::debug("Configuration read from {}: {} value publish topics, {} value subscribe topics",
                (path.at(0) == '{') ? std::string("string") : path,
                m_valuePublish.size(),
                m_valueSubscribe.size());

  return VSCP_ERROR_SUCCESS;
}

///////////////////////////////////////////////////////////////////////////////
// connectClient
//
// A new client for every attempt: the VSCP MQTT client can not be connected
// again once its first connection has failed.
//

bool
CMqttObj::connectClient(void)
{
  std::unique_ptr<vscpClientMqtt> client(new vscpClientMqtt());

  json jmqtt = m_j_mqtt;

  // The VSCP MQTT client leaves these unset when they are not in the
  // configuration, and an unset clean-session flag can make the broker
  // refuse the connection ("Invalid Will QoS"), so they always get a value
  if (!jmqtt.contains("bcleansession") || !jmqtt["bcleansession"].is_boolean()) {
    jmqtt["bcleansession"] = true;
  }
  if (jmqtt.contains("will") && jmqtt["will"].is_object()) {
    if (!jmqtt["will"].contains("qos") || !jmqtt["will"]["qos"].is_number_unsigned()) {
      jmqtt["will"]["qos"] = 0;
    }
    if (!jmqtt["will"].contains("retain") || !jmqtt["will"]["retain"].is_boolean()) {
      jmqtt["will"]["retain"] = false;
    }
  }

  // The value subscriptions are subscribed to with the others, so they are
  // subscribed to again when the client reconnects
  if (!jmqtt.contains("subscribe") || !jmqtt["subscribe"].is_array()) {
    jmqtt["subscribe"] = json::array();
  }

  // The client leaves out every {{token}} in a subscribe topic, so the
  // driver's tokens (user escapes, {{driver-guid}}) are filled in here
  data tokens;
  tokens.set("driver-guid", m_guid.getAsString());
  for (const auto &item : m_userEscapes) {
    tokens.set(item.first, item.second);
  }
  for (auto &js : jmqtt["subscribe"]) {
    if (js.contains("topic") && js["topic"].is_string()) {
      js["topic"] = render(js["topic"].get<std::string>(), tokens);
    }
  }
  for (const auto &sub : m_valueSubscribe) {
    json js;
    js["topic"]  = sub.m_topic;
    js["qos"]    = sub.m_qos;
    js["format"] = "auto";
    jmqtt["subscribe"].push_back(js);
  }

  if (!client->initFromJson(jmqtt.dump())) {
    spdlog::critical("The 'mqtt' configuration is not valid.");
    return false;
  }

  client->setSrvGuid(m_guid);
  client->setIfGuid(m_guid);
  client->setUserEscape("driver-name", "vscpl2drv-mqtt");
  client->setUserEscape("driver-version", VSCPL2DRV_MQTT_DISPLAY_VERSION);
  client->setUserEscape("driver-guid", m_guid.getAsString());
  client->setParent(this);
  client->setFuncParentCallbackMessage(clientMessageCallback);
  client->setCallbackEv(clientEventCallback, this);

  int rv = client->connect();
  if (VSCP_ERROR_SUCCESS != rv && VSCP_ERROR_TIMEOUT != rv) {
    // Not connected. The client has no thread running.
    return false;
  }

  // Connected, or the network loop runs and keeps trying (timeout)
  if (VSCP_ERROR_TIMEOUT == rv) {
    spdlog::warn("The broker did not answer in time. Will keep trying.");
  }
  else {
    spdlog::info("Connected to the MQTT broker.");
  }

  std::lock_guard<std::mutex> lock(m_mutexClient);
  m_client = std::move(client);
  return true;
}

///////////////////////////////////////////////////////////////////////////////
// workerThread
//
// Makes the first connection (and tries again until it works), then
// publishes the events the daemon sends.
//

void
CMqttObj::workerThread(void)
{
  // First connection
  while (!m_bQuit) {
    if (connectClient()) {
      break;
    }
    spdlog::error("Could not connect to the MQTT broker. Will try again in {} seconds.", m_connectRetry);
    for (int i = 0; (i < m_connectRetry * 10) && !m_bQuit; i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  }

  // Publish
  while (!m_bQuit) {
    vscpEvent *pev = nullptr;
    {
      std::unique_lock<std::mutex> lock(m_mutexSendQueue);
      m_cvSendQueue.wait_for(lock, std::chrono::milliseconds(500), [this] {
        return m_bQuit || !m_sendQueue.empty();
      });
      if (m_bQuit) {
        break;
      }
      if (m_sendQueue.empty()) {
        continue;
      }
      pev = m_sendQueue.front();
      m_sendQueue.pop_front();
    }

    {
      std::lock_guard<std::mutex> lock(m_mutexClient);
      if (m_client) {
        int rv = m_client->send(*pev);
        if (VSCP_ERROR_SUCCESS != rv) {
          spdlog::error("Failed to publish event class={} type={}. rv={}", pev->vscp_class, pev->vscp_type, rv);
        }
      }
    }

    publishValues(*pev);
    deleteEvent(pev);
  }
}

///////////////////////////////////////////////////////////////////////////////
// setEventTokens
//
// The tokens an event gives the value templates. The names are the ones the
// VSCP MQTT client uses for topics ({{guid}}, {{class}}, ...), with
// {{value}}, {{class-token}}-like extras for values.
//

void
CMqttObj::setEventTokens(void *pdata, const vscpEvent &ev, const cguid &drvguidIn)
{
  data &d = *static_cast<data *>(pdata);
  cguid drvguid(drvguidIn); // cguid's getters are not const
  cguid evguid(ev.GUID);

  d.set("guid", evguid.getAsString());
  d.set("nickname", vscp_str_format("%d", evguid.getNicknameID()));
  d.set("srvguid", drvguid.getAsString());
  d.set("ifguid", drvguid.getAsString());
  d.set("driver-guid", drvguid.getAsString());
  for (int i = 0; i < 16; i++) {
    d.set(vscp_str_format("guid[%d]", i), vscp_str_format("%d", evguid.getAt(i)));
    d.set(vscp_str_format("xguid[%d]", i), vscp_str_format("%02X", evguid.getAt(i)));
  }

  d.set("class", vscp_str_format("%d", ev.vscp_class));
  d.set("type", vscp_str_format("%d", ev.vscp_type));
  d.set("xclass", vscp_str_format("%04X", ev.vscp_class));
  d.set("xtype", vscp_str_format("%04X", ev.vscp_type));
  d.set("head", vscp_str_format("%d", ev.head));
  d.set("obid", vscp_str_format("%lu", (unsigned long) ev.obid));
  d.set("timestamp", vscp_str_format("%lu", (unsigned long) ev.timestamp));

  std::string dt;
  vscp_getDateStringFromEvent(dt, &ev);
  d.set("datetime", dt);
  d.set("year", vscp_str_format("%d", ev.year));
  d.set("month", vscp_str_format("%d", ev.month));
  d.set("day", vscp_str_format("%d", ev.day));
  d.set("hour", vscp_str_format("%d", ev.hour));
  d.set("minute", vscp_str_format("%d", ev.minute));
  d.set("second", vscp_str_format("%d", ev.second));

  d.set("sizedata", vscp_str_format("%d", ev.sizeData));
  std::string strData;
  for (int i = 0; (i < ev.sizeData) && (nullptr != ev.pdata); i++) {
    d.set(vscp_str_format("data[%d]", i), vscp_str_format("%d", ev.pdata[i]));
    d.set(vscp_str_format("xdata[%d]", i), vscp_str_format("%02X", ev.pdata[i]));
    strData += vscp_str_format(i ? ",%d" : "%d", ev.pdata[i]);
  }
  d.set("data", strData);

  // Measurements
  bool bMeasurement = vscp_isMeasurement(&ev);
  d.set("is-measurement", bMeasurement ? "true" : "false");
  if (bMeasurement) {
    // The value as a number without trailing zeros ("23.48"), or as the
    // event has it if it is not a number
    std::string strValue;
    double value = 0;
    if (vscp_getMeasurementAsDouble(&value, &ev)) {
      strValue = vscp_str_format("%.15g", value);
    }
    else if (vscp_getMeasurementAsString(strValue, &ev)) {
      vscp_trim(strValue);
    }
    d.set("value", strValue);
    d.set("measurement-value", strValue);
    d.set("measurement-unit", vscp_str_format("%d", vscp_getMeasurementUnit(&ev)));
    d.set("measurement-sensorindex", vscp_str_format("%d", vscp_getMeasurementSensorIndex(&ev)));
    d.set("measurement-zone", vscp_str_format("%d", vscp_getMeasurementZone(&ev)));
    d.set("measurement-subzone", vscp_str_format("%d", vscp_getMeasurementSubZone(&ev)));
  }

  // The whole event
  std::string str;
  if (vscp_convertEventToJSON(str, const_cast<vscpEvent *>(&ev))) {
    d.set("json", str);
  }
  if (vscp_convertEventToString(str, &ev)) {
    d.set("string", str);
  }
}

///////////////////////////////////////////////////////////////////////////////
// publishValues
//

void
CMqttObj::publishValues(const vscpEvent &ev)
{
  if (m_valuePublish.empty()) {
    return;
  }

  data tokens;
  setEventTokens(&tokens, ev, m_guid);
  for (const auto &item : m_userEscapes) {
    tokens.set(item.first, item.second);
  }

  std::lock_guard<std::mutex> lock(m_mutexClient);
  if (!m_client || (nullptr == m_client->getMqttHandle())) {
    return;
  }

  for (const auto &pub : m_valuePublish) {

    if (!vscp_doLevel2Filter(&ev, &pub.m_filter)) {
      continue;
    }

    std::string topic   = render(pub.m_topic, tokens);
    std::string payload = render(pub.m_payload, tokens);

    int rv = mosquitto_publish(m_client->getMqttHandle(),
                               nullptr,
                               topic.c_str(),
                               (int) payload.length(),
                               payload.c_str(),
                               pub.m_qos,
                               pub.m_bRetain);
    if (MOSQ_ERR_SUCCESS != rv) {
      spdlog::error("Failed to publish value on {}: {}", topic, mosquitto_strerror(rv));
    }
    else if (m_bDebug) {
      spdlog::debug("Published value {} on {}", payload, topic);
    }
  }
}

///////////////////////////////////////////////////////////////////////////////
// handleClientEvent
//

void
CMqttObj::handleClientEvent(vscpEvent &ev)
{
  // An event without a GUID gets the driver's
  bool bNull = true;
  for (int i = 0; i < 16; i++) {
    if (ev.GUID[i]) {
      bNull = false;
      break;
    }
  }
  if (bNull) {
    memcpy(ev.GUID, m_guid.getGUID(), 16);
  }

  addEvent2ReceiveQueue(&ev);
}

///////////////////////////////////////////////////////////////////////////////
// handleRawMessage
//
// A message on a value subscription becomes a measurement event.
//

void
CMqttObj::handleRawMessage(const struct mosquitto_message *pmsg)
{
  if ((nullptr == pmsg) || (nullptr == pmsg->topic) || m_valueSubscribe.empty()) {
    return;
  }

  std::string payload;
  if ((nullptr != pmsg->payload) && (pmsg->payloadlen > 0)) {
    payload.assign(static_cast<const char *>(pmsg->payload), pmsg->payloadlen);
  }

  for (const auto &sub : m_valueSubscribe) {

    bool bMatch = false;
    if ((MOSQ_ERR_SUCCESS != mosquitto_topic_matches_sub(sub.m_topic.c_str(), pmsg->topic, &bMatch)) || !bMatch) {
      continue;
    }

    // Tokens: the payload, the topic and its levels, a JSON payload's members
    data tokens;
    tokens.set("payload", payload);
    tokens.set("topic", std::string(pmsg->topic));
    std::vector<std::string> levels = topicLevels(pmsg->topic);
    for (size_t i = 0; i < levels.size(); i++) {
      tokens.set(vscp_str_format("topic[%d]", (int) i), levels[i]);
    }
    tokens.set("driver-guid", m_guid.getAsString());
    for (const auto &item : m_userEscapes) {
      tokens.set(item.first, item.second);
    }
    if (payload.length() && (('{' == payload[0]) || ('[' == payload[0]))) {
      try {
        tokens.set("json", jsonToData(json::parse(payload)));
      }
      catch (...) {
        // Not JSON after all; {{payload}} still works
      }
    }

    // The value
    std::string strValue = render(sub.m_value, tokens);
    vscp_trim(strValue);
    char *pend   = nullptr;
    double value = strtod(strValue.c_str(), &pend);
    if (strValue.empty() || (nullptr == pend) || ('\0' != *pend)) {
      spdlog::warn("Value '{}' from topic {} is not a number. Ignored.", strValue, pmsg->topic);
      continue;
    }

    // The event
    double vclass = 0, vtype = 0, unit = 0, sensorindex = 0, zone = 0, subzone = 0, index = 0;
    getTemplateNumber(sub.m_event, "class", tokens, vclass);
    getTemplateNumber(sub.m_event, "type", tokens, vtype);
    getTemplateNumber(sub.m_event, "unit", tokens, unit);
    getTemplateNumber(sub.m_event, "sensorindex", tokens, sensorindex);
    getTemplateNumber(sub.m_event, "zone", tokens, zone);
    getTemplateNumber(sub.m_event, "subzone", tokens, subzone);
    getTemplateNumber(sub.m_event, "index", tokens, index);

    vscpEvent *pev = newEvent();
    pev->head       = VSCP_PRIORITY_NORMAL;
    pev->vscp_class = (uint16_t) vclass;
    pev->vscp_type  = (uint16_t) vtype;

    bool bOk = false;
    switch (pev->vscp_class) {
      case VSCP_CLASS1_MEASUREMENT:
        // Float coding (4 data bytes + coding byte)
        bOk = vscp_makeFloatMeasurementEvent(pev, (float) value, (uint8_t) unit, (uint8_t) sensorindex);
        break;

      case VSCP_CLASS2_MEASUREMENT_STR:
        bOk = vscp_makeLevel2StringMeasurementEvent(pev,
                                                    pev->vscp_type,
                                                    value,
                                                    (uint8_t) unit,
                                                    (uint8_t) sensorindex,
                                                    (uint8_t) zone,
                                                    (uint8_t) subzone);
        break;

      case VSCP_CLASS2_MEASUREMENT_FLOAT:
        bOk = vscp_makeLevel2FloatMeasurementEvent(pev,
                                                   pev->vscp_type,
                                                   value,
                                                   (uint8_t) unit,
                                                   (uint8_t) sensorindex,
                                                   (uint8_t) zone,
                                                   (uint8_t) subzone);
        break;

      default:
        spdlog::error("Value subscription {}: class {} is not supported (use 10, 1040 or 1060).",
                      sub.m_topic,
                      pev->vscp_class);
        break;
    }

    if (!bOk) {
      deleteEvent(pev);
      continue;
    }

    // The helpers clear some fields
    pev->head       = VSCP_PRIORITY_NORMAL;
    pev->vscp_class = (uint16_t) vclass;
    pev->vscp_type  = (uint16_t) vtype;
    vscp_setEventToNow(pev);
    pev->timestamp = vscp_makeTimeStamp();

    // GUID: the one in the configuration (may be a template) or the driver's
    std::string strGuid;
    if (sub.m_event.contains("guid") && sub.m_event["guid"].is_string()) {
      strGuid = render(sub.m_event["guid"].get<std::string>(), tokens);
      vscp_trim(strGuid);
    }
    cguid guid;
    if (strGuid.length()) {
      guid.getFromString(strGuid);
      memcpy(pev->GUID, guid.getGUID(), 16);
    }
    else {
      memcpy(pev->GUID, m_guid.getGUID(), 16);
    }

    if (m_bDebug) {
      spdlog::debug("Value {} from {} -> class={} type={}", strValue, pmsg->topic, pev->vscp_class, pev->vscp_type);
    }

    addEvent2ReceiveQueue(pev);
    deleteEvent(pev);
  }
}

///////////////////////////////////////////////////////////////////////////////
// addEvent2SendQueue
//

bool
CMqttObj::addEvent2SendQueue(const vscpEvent *pEvent)
{
  if (nullptr == pEvent) {
    return false;
  }

  if (!vscp_doLevel2Filter(pEvent, &m_filterOut)) {
    return true; // Filtered away
  }

  vscpEvent *pev = newEvent();
  if (!vscp_copyEvent(pev, pEvent)) {
    deleteEvent(pev);
    return false;
  }

  {
    std::lock_guard<std::mutex> lock(m_mutexSendQueue);
    if (m_sendQueue.size() >= m_maxOutQueue) {
      deleteEvent(pev);
      spdlog::warn("The send queue is full. Event dropped.");
      return false;
    }
    m_sendQueue.push_back(pev);
  }
  m_cvSendQueue.notify_one();

  return true;
}

///////////////////////////////////////////////////////////////////////////////
// addEvent2ReceiveQueue
//

bool
CMqttObj::addEvent2ReceiveQueue(const vscpEvent *pEvent)
{
  if (nullptr == pEvent) {
    return false;
  }

  if (!vscp_doLevel2Filter(pEvent, &m_filterIn)) {
    return true; // Filtered away
  }

  vscpEvent *pev = newEvent();
  if (!vscp_copyEvent(pev, pEvent)) {
    deleteEvent(pev);
    return false;
  }

  {
    std::lock_guard<std::mutex> lock(m_mutexReceiveQueue);
    if (m_receiveQueue.size() >= m_maxInQueue) {
      deleteEvent(pev);
      spdlog::warn("The receive queue is full. Event dropped.");
      return false;
    }
    m_receiveQueue.push_back(pev);
  }
  m_cvReceiveQueue.notify_one();

  return true;
}

///////////////////////////////////////////////////////////////////////////////
// readEvent
//

int
CMqttObj::readEvent(vscpEvent *pEvent, unsigned long timeout)
{
  vscpEvent *pev = nullptr;
  {
    std::unique_lock<std::mutex> lock(m_mutexReceiveQueue);
    if (m_receiveQueue.empty()) {
      if (0 == timeout) {
        return CANAL_ERROR_FIFO_EMPTY;
      }
      if (!m_cvReceiveQueue.wait_for(lock, std::chrono::milliseconds(timeout), [this] {
            return m_bQuit || !m_receiveQueue.empty();
          }) ||
          m_receiveQueue.empty()) {
        return CANAL_ERROR_TIMEOUT;
      }
    }
    pev = m_receiveQueue.front();
    m_receiveQueue.pop_front();
  }

  bool bOk = vscp_copyEvent(pEvent, pev);
  deleteEvent(pev);

  return bOk ? CANAL_ERROR_SUCCESS : CANAL_ERROR_MEMORY;
}
