# Security

The driver uses the MQTT client of the VSCP MQTT daemon, and its security settings are the same. The broker can check:

* a user name and password;
* TLS, which encrypts the connection and checks that the broker is the right one;
* a client certificate, so the broker can check the driver;
* a pre-shared key (TLS-PSK), instead of certificates.

They are set in the `mqtt` block. **The configuration file may hold a password or a key.** Make it readable only by root and the daemon:

```bash
sudo chown root:vscp /etc/vscp/mqtt.json
sudo chmod 640 /etc/vscp/mqtt.json
```

## User name and password

```json
"mqtt": {
  "user": "vscp",
  "password": "secret",
  ...
}
```

Without TLS, the password goes over the network as plain text. Use TLS on any network you do not control.

## TLS

```json
"mqtt": {
  "host": "broker.example.com",
  "port": 8883,
  "tls": {
    "cafile": "/etc/vscp/certs/ca.crt",
    "capath": "",
    "certfile": "",
    "keyfile": "",
    "pwkeyfile": "",
    "no-hostname-checking": false,
    "cert-reqs": 1,
    "version": "",
    "ciphers": "",
    "psk": "",
    "psk-identity": ""
  }
}
```

| Setting | |
| --- | --- |
| cafile | The certificate of the CA that signed the broker's certificate (PEM). |
| capath | Or a folder of CA certificates, such as `/etc/ssl/certs` for the CAs of the system. TLS is used when `cafile` or `capath` is set. |
| certfile, keyfile | A client certificate and its key (PEM), for a broker that checks its clients (`require_certificate true` in mosquitto). Both or neither. |
| pwkeyfile | The password of `keyfile`, if the key is encrypted. |
| cert-reqs | 1 (the default in the sample): the broker's certificate must be valid. 0: any certificate is accepted, which only encrypts the connection and does not protect against a fake broker. |
| no-hostname-checking | false: the broker's certificate must be for `host`. Set it to true only for testing. |
| version | The TLS version: `tlsv1.3` or `tlsv1.2`. Empty is the newest that both sides have. |
| ciphers | The OpenSSL cipher list. Empty is OpenSSL's default. |

A broker with a certificate from a public CA (Let's Encrypt and so on) needs only `"capath": "/etc/ssl/certs"`.

## Pre-shared key (TLS-PSK)

Without certificates, the broker and the driver can share a key:

```json
"tls": {
  "cafile": "",
  "capath": "",
  "psk": "0123456789abcdef0123456789abcdef",
  "psk-identity": "vscp-driver-1"
}
```

* `psk` is the key, in hex. `psk-identity` tells the broker which key to use.
* PSK is used only when neither `cafile` nor `capath` is set.
* In mosquitto, the listener needs `psk_hint` and a `psk_file` with a line `vscp-driver-1:0123456789abcdef0123456789abcdef`.

## A test broker with TLS

To try TLS on one machine:

1. Make a CA and a broker certificate for `localhost`:

   ```bash
   openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=test CA" -keyout ca.key -out ca.crt
   openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout server.key -out server.csr
   openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 -out server.crt
   ```

2. Write a mosquitto configuration `test.conf` with a password file:

   ```
   listener 8883 127.0.0.1
   cafile ca.crt
   certfile server.crt
   keyfile server.key
   password_file passwords
   ```

3. Add the user `vscp` with the password `secret`, and start the broker:

   ```bash
   mosquitto_passwd -c -b passwords vscp secret
   mosquitto -c test.conf
   ```

4. In the driver's `mqtt` block, set:
   * `"host": "localhost"`;
   * `"port": 8883`;
   * `"user": "vscp"` and `"password": "secret"`;
   * `"tls": { "cafile": "/path/to/ca.crt", "cert-reqs": 1, "no-hostname-checking": false }`.

## What the driver keeps local

The daemon loads the driver into its own process. The driver keeps everything but its six API functions to itself. That includes its logger, its MQTT client, and its JSON and VSCP helper code. So it cannot replace the daemon's copies, and the daemon cannot replace the driver's.

[filename](./bottom-copyright.md ':include')
