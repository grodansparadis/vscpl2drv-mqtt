// test-driver.cpp
//
// Loads vscpl2drv-mqtt and tests it through the Level II driver API.
//
//   test-driver <path to driver> [<mosquitto broker program>]
//
// 1. The API: all functions are exported, a missing or broken configuration
//    is refused, a driver whose broker is not there opens anyway (it keeps
//    trying to connect) and closes quickly.
// 2. With a broker program: starts a private broker on a free port and
//    checks
//      - an event written to the driver is published as JSON on the
//        "publish" topic (with {{guid}} filled in),
//      - a measurement written to the driver is published as a value on a
//        "publish-values" topic and payload template,
//      - a JSON event published on a "subscribe" topic is read from the driver,
//      - a plain value published on a "subscribe-values" topic is read from
//        the driver as a measurement event, with its sensor index taken
//        from the topic ({{topic[1]}}).
//
// Exit code 0 = passed, 1 = failed, 77 = broker part skipped (no broker).
//
// SPDX-License-Identifier: MIT
//

#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <thread>

#include <mosquitto.h>

#include <canal.h>
#include <vscp.h>

typedef long (*fnOpen)(const char *, const char *);
typedef int (*fnClose)(long);
typedef int (*fnWrite)(long, const vscpEvent *, unsigned long);
typedef int (*fnRead)(long, vscpEvent *, unsigned long);
typedef unsigned long (*fnVersion)(void);
typedef const char *(*fnVendor)(void);

static fnOpen pOpen;
static fnClose pClose;
static fnWrite pWrite;
static fnRead pRead;
static fnVersion pVersion;
static fnVendor pVendor;

static int g_failures = 0;

#define CHECK(cond, msg)                                                                                               \
  do {                                                                                                                 \
    if (cond) {                                                                                                        \
      printf("  ok   %s\n", msg);                                                                                      \
    }                                                                                                                  \
    else {                                                                                                             \
      printf("  FAIL %s\n", msg);                                                                                      \
      g_failures++;                                                                                                    \
    }                                                                                                                  \
  } while (0)

static const char GUID[16] = { (char) 0xFF, (char) 0xFF, (char) 0xFF, (char) 0xFF, (char) 0xFF, (char) 0xFF,
                               (char) 0xFF, (char) 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 };
static const char *GUID_STR = "FF:FF:FF:FF:FF:FF:FF:FE:00:11:22:33:44:55:66:77";

// A free TCP port on localhost
static int
freePort(void)
{
  int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family      = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port        = 0;
  bind(s, (struct sockaddr *) &addr, sizeof(addr));
  socklen_t len = sizeof(addr);
  getsockname(s, (struct sockaddr *) &addr, &len);
  int port = ntohs(addr.sin_port);
  close(s);
  return port;
}

static std::string
config(int port)
{
  char buf[4096];
  snprintf(buf,
           sizeof(buf),
           R"({
  "debug": true,
  "connect-retry": 1,
  "logging": { "console-enable-log": true, "console-log-level": "warn" },
  "mqtt": {
    "host": "127.0.0.1",
    "port": %d,
    "clientid": "test-driver-{{rnd}}",
    "keepalive": 10,
    "bescape-pub-topics": true,
    "bjsonmeasurementblock": true,
    "subscribe": [ { "topic": "test/in", "qos": 0, "format": "auto" } ],
    "publish": [ { "topic": "test/out/{{guid}}", "qos": 0, "retain": false, "format": "json" } ]
  },
  "publish-values": [
    { "topic": "value/{{class}}/{{type}}/{{measurement-sensorindex}}",
      "payload": "{{measurement-value}}", "filter": "0,10,0,", "mask": "0,0xffff,0," },
    { "topic": "valuejson/{{nickname}}",
      "payload": "{\"value\":{{value}},\"unit\":{{measurement-unit}},\"event\":{{json}}}", "filter": "0,10,0,", "mask": "0,0xffff,0," }
  ],
  "subscribe-values": [
    { "topic": "sensor/+/temperature",
      "value": "{{payload}}",
      "event": { "class": 1040, "type": 6, "unit": 1, "sensorindex": "{{topic[1]}}", "zone": 3, "subzone": 4 } },
    { "topic": "sensor/json",
      "value": "{{json.room.temp}}",
      "event": { "class": 1060, "type": 6, "unit": 1, "sensorindex": 0, "guid": "FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:09" } }
  ]
})",
           port);
  return buf;
}

// Messages the test client receives, by topic
static std::mutex g_mutex;
static std::map<std::string, std::string> g_messages;
static std::atomic<bool> g_connected(false);

static void
onConnect(struct mosquitto *, void *, int rc)
{
  g_connected = (0 == rc);
}

static void
onMessage(struct mosquitto *, void *, const struct mosquitto_message *msg)
{
  std::lock_guard<std::mutex> lock(g_mutex);
  g_messages[msg->topic] = std::string((const char *) msg->payload, msg->payloadlen);
}

static bool
waitMessage(const std::string &topic, std::string &payload, int ms)
{
  for (int i = 0; i < ms / 50; i++) {
    {
      std::lock_guard<std::mutex> lock(g_mutex);
      auto it = g_messages.find(topic);
      if (g_messages.end() != it) {
        payload = it->second;
        return true;
      }
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  std::lock_guard<std::mutex> lock(g_mutex);
  printf("       (not on %s; received:", topic.c_str());
  for (const auto &m : g_messages) {
    printf(" %s", m.first.c_str());
  }
  printf(")\n");
  return false;
}

// Read events from the driver until one with the class arrives
static bool
readClass(long h, uint16_t vscp_class, vscpEvent &ev, int ms)
{
  auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
  while (std::chrono::steady_clock::now() < end) {
    memset(&ev, 0, sizeof(ev));
    if (CANAL_ERROR_SUCCESS == pRead(h, &ev, 200)) {
      if (ev.vscp_class == vscp_class) {
        return true;
      }
      delete[] ev.pdata;
    }
  }
  return false;
}

static int
brokerTests(const char *brokerProgram)
{
  int port  = freePort();
  pid_t pid = fork();
  if (0 == pid) {
    char strPort[16];
    snprintf(strPort, sizeof(strPort), "%d", port);
    int fd = open("/dev/null", 0);
    dup2(fd, 1);
    dup2(fd, 2);
    execl(brokerProgram, brokerProgram, "-p", strPort, (char *) nullptr);
    _exit(127);
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(700));

  // Test client
  mosquitto_lib_init();
  struct mosquitto *mosq = mosquitto_new("test-driver-client", true, nullptr);
  mosquitto_connect_callback_set(mosq, onConnect);
  mosquitto_message_callback_set(mosq, onMessage);
  bool bClient = (MOSQ_ERR_SUCCESS == mosquitto_connect(mosq, "127.0.0.1", port, 10));
  mosquitto_loop_start(mosq);
  for (int i = 0; (i < 40) && !g_connected; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  CHECK(bClient && g_connected, "test client connects to the private broker");
  mosquitto_subscribe(mosq, nullptr, "test/out/#", 0);
  mosquitto_subscribe(mosq, nullptr, "value/#", 0);
  mosquitto_subscribe(mosq, nullptr, "valuejson/#", 0);
  std::this_thread::sleep_for(std::chrono::milliseconds(200));

  std::string cfg = config(port);
  long h          = pOpen(cfg.c_str(), GUID);
  CHECK(0 != h, "driver opens with a JSON configuration string");
  std::this_thread::sleep_for(std::chrono::milliseconds(1500)); // Connect and subscribe

  // Event -> MQTT (json) and value
  vscpEvent ev;
  memset(&ev, 0, sizeof(ev));
  ev.head       = VSCP_PRIORITY_NORMAL;
  ev.vscp_class = 10; // CLASS1.MEASUREMENT
  ev.vscp_type  = 6;  // TEMPERATURE
  memcpy(ev.GUID, GUID, 16);
  // Normalized integer (0x80) unit 1 (Celsius, 0x08) sensor index 0; exponent -2 (0x82); 0x092C = 2348 -> 23.48
  uint8_t data[] = { 0x88, 0x82, 0x09, 0x2C };
  ev.pdata       = data;
  ev.sizeData    = sizeof(data);
  CHECK(CANAL_ERROR_SUCCESS == pWrite(h, &ev, 100), "VSCPWrite takes a measurement event");

  std::string payload;
  bool bGot = waitMessage(std::string("test/out/") + GUID_STR, payload, 3000);
  CHECK(bGot, "event published on test/out/{{guid}}");
  printf("       event payload: %s\n", payload.c_str());
  CHECK(bGot && (std::string::npos != payload.find("\"class\":10")), "published event is JSON with the class");

  bGot = waitMessage("value/10/6/0", payload, 3000);
  CHECK(bGot, "value published on value/{{class}}/{{type}}/{{measurement-sensorindex}}");
  printf("       value payload: '%s'\n", payload.c_str());
  CHECK(bGot && ("23.48" == payload), "value payload is the measurement value");

  bGot = waitMessage("valuejson/26231", payload, 3000);
  CHECK(bGot, "value published on valuejson/{{nickname}}");
  printf("       json payload: %s\n", payload.c_str());
  CHECK(bGot && (0 == payload.find("{\"value\":23.48,\"unit\":1,\"event\":{")), "payload template is not HTML-escaped");

  // MQTT (json event) -> driver
  const char *jev = R"({"vscpHead":0,"vscpClass":20,"vscpType":3,"vscpGuid":"00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00","vscpData":[1,2,3]})";
  mosquitto_publish(mosq, nullptr, "test/in", (int) strlen(jev), jev, 0, false);
  vscpEvent rev;
  bGot = readClass(h, 20, rev, 3000);
  CHECK(bGot, "JSON event on a subscribe topic is read from the driver");
  CHECK(bGot && (3 == rev.vscp_type) && (3 == rev.sizeData), "event has its type and data");
  CHECK(bGot && (0 == memcmp(rev.GUID, GUID, 16)), "event without a GUID gets the driver's GUID");
  if (bGot) {
    delete[] rev.pdata;
  }

  // MQTT (value) -> driver
  mosquitto_publish(mosq, nullptr, "sensor/5/temperature", 5, "21.75", 0, false);
  bGot = readClass(h, 1040, rev, 3000);
  CHECK(bGot, "value on sensor/+/temperature becomes a CLASS2.MEASUREMENT_STR event");
  if (bGot) {
    std::string str((const char *) rev.pdata + 4, rev.sizeData - 4);
    printf("       event: type=%d sensorindex=%d zone=%d subzone=%d unit=%d value='%s'\n",
           rev.vscp_type,
           rev.pdata[0],
           rev.pdata[1],
           rev.pdata[2],
           rev.pdata[3],
           str.c_str());
    CHECK((6 == rev.vscp_type) && (5 == rev.pdata[0]) && (3 == rev.pdata[1]) && (4 == rev.pdata[2]) &&
            (1 == rev.pdata[3]),
          "type, sensor index from {{topic[1]}}, zone, subzone and unit");
    CHECK(0 == str.find("21.75"), "value");
    delete[] rev.pdata;
  }

  const char *jval = R"({"room":{"temp":19.5}})";
  mosquitto_publish(mosq, nullptr, "sensor/json", (int) strlen(jval), jval, 0, false);
  bGot = readClass(h, 1060, rev, 3000);
  CHECK(bGot, "{{json.room.temp}} from a JSON payload becomes a CLASS2.MEASUREMENT_FLOAT event");
  if (bGot) {
    CHECK(0x09 == (uint8_t) rev.GUID[15], "event has the GUID from the configuration");
    delete[] rev.pdata;
  }

  auto t0 = std::chrono::steady_clock::now();
  CHECK(CANAL_ERROR_SUCCESS == pClose(h), "VSCPClose");
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
  printf("       closed in %ld ms\n", (long) ms);

  mosquitto_loop_stop(mosq, true);
  mosquitto_destroy(mosq);
  mosquitto_lib_cleanup();

  kill(pid, SIGTERM);
  waitpid(pid, nullptr, 0);

  return 0;
}

int
main(int argc, char **argv)
{
  if (argc < 2) {
    fprintf(stderr, "Usage: %s <driver> [<mosquitto broker program>]\n", argv[0]);
    return 1;
  }

  void *hdll = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (nullptr == hdll) {
    fprintf(stderr, "dlopen: %s\n", dlerror());
    return 1;
  }

  printf("Driver API\n");
  pOpen    = (fnOpen) dlsym(hdll, "VSCPOpen");
  pClose   = (fnClose) dlsym(hdll, "VSCPClose");
  pWrite   = (fnWrite) dlsym(hdll, "VSCPWrite");
  pRead    = (fnRead) dlsym(hdll, "VSCPRead");
  pVersion = (fnVersion) dlsym(hdll, "VSCPGetVersion");
  pVendor  = (fnVendor) dlsym(hdll, "VSCPGetVendorString");
  CHECK(pOpen && pClose && pWrite && pRead && pVersion && pVendor, "all six API functions are exported");
  if (g_failures) {
    return 1;
  }
  CHECK(nullptr == dlsym(hdll, "vscp_copyEvent"), "helper code is not exported");

  unsigned long ver = pVersion();
  printf("       version %lu.%lu.%lu, vendor '%s'\n", ver >> 24, (ver >> 16) & 0xff, (ver >> 8) & 0xff, pVendor());

  CHECK(0 == pOpen("/nonexistent/mqtt.json", GUID), "a missing configuration file is refused");
  CHECK(0 == pOpen("{ not json", GUID), "a broken configuration is refused");
  CHECK(0 == pOpen("{\"debug\":false}", GUID), "a configuration without an 'mqtt' block is refused");

  // No broker on this port: open anyway and keep trying
  std::string cfg = config(freePort());
  long h          = pOpen(cfg.c_str(), GUID);
  CHECK(0 != h, "opens while the broker is not there");
  vscpEvent ev;
  memset(&ev, 0, sizeof(ev));
  CHECK(CANAL_ERROR_TIMEOUT == pRead(h, &ev, 100), "VSCPRead times out when there are no events");
  CHECK(CANAL_ERROR_NOT_OPEN == pRead(h + 1, &ev, 0), "VSCPRead with a bad handle");
  std::this_thread::sleep_for(std::chrono::milliseconds(1500));
  auto t0 = std::chrono::steady_clock::now();
  CHECK(CANAL_ERROR_SUCCESS == pClose(h), "VSCPClose while not connected");
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
  CHECK(ms < 3000, "closes within 3 s");

  int rv = 0;
  if ((argc > 2) && strlen(argv[2]) && (0 == access(argv[2], X_OK))) {
    printf("Broker (%s)\n", argv[2]);
    brokerTests(argv[2]);
  }
  else {
    printf("No mosquitto broker program: the broker tests are skipped.\n");
    rv = 77;
  }

  dlclose(hdll);

  if (g_failures) {
    printf("%d test(s) failed\n", g_failures);
    return 1;
  }
  printf("All tests passed\n");
  return rv;
}
