# Syslog ingestion

The optional listener accepts RFC 3164 and RFC 5424 messages over UDP and TCP. Use [authenticated JSON ingestion](api.md) when sender identity cannot be established by a trusted network.

## Before enabling

Start NYXARA once with the default settings. Find the existing active tenant ID in the initialization output or tenant administration. Each sender address maps to exactly one tenant. A relay or NAT gateway appears as a single sender.

Use a trusted, filtered network. These sockets have no TLS or sender authentication. UDP source addresses can be forged. Keep the listener on loopback and use an authenticated local relay for untrusted networks. The web console allowlist does not filter syslog.

## Configure a local sender

Replace the placeholder with the actual tenant ID. In a shell, export the following variables before starting the service. For systemd, put the assignments without `export ` in `/etc/nyx4r4.env` and restart the service.

```sh
export NYX4R4_SYSLOG_ENABLED=1
export NYX4R4_SYSLOG_HOST=127.0.0.1
export NYX4R4_SYSLOG_PORT=5514
export NYX4R4_SYSLOG_QUEUE_LIMIT=1024
export NYX4R4_SYSLOG_SOURCES='{"127.0.0.1":"TENANT_ID"}'
```

Both protocols use the same port. Only one process should own the sockets. Binding a non-loopback IP also requires `NYX4R4_ALLOW_PUBLIC_BIND=1`. Use an explicit IP and firewall rules. Invalid mappings or unavailable ports prevent startup. Changes take effect on restart.

## Verify and monitor

Send a local test message from the mapped host using Linux util-linux.

```sh
logger --udp --server 127.0.0.1 --port 5514 --rfc3164 'NYXARA UDP check'
logger --tcp --server 127.0.0.1 --port 5514 --rfc5424 'NYXARA TCP check'
```

Check Events in the mapped tenant for source `syslog`. Inspect `/api/metrics` for counters beginning with `nyx4r4_syslog_dropped_` and the tenant audit log for `syslog.config`, `syslog.start` and `syslog.stop`. Unknown senders are rejected. A full queue drops new messages. The queue is in memory and has no delivery guarantee.

Messages must be UTF-8 and at most 8,192 bytes. TCP accepts newline or octet-counted frames, with up to 64 active clients and a 30-second frame deadline. RFC 3164 dates use UTC and infer the year. The raw data preserves numeric syslog severity. Higher event severity means greater urgency.

To disable, set `NYX4R4_SYSLOG_ENABLED=0` and restart. Verify that the console remains healthy at `/healthz`.
