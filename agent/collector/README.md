# NYXARA inventory collector

This experimental Go collector sends host inventory alongside the existing Python agent. It does not perform process tracing, quarantine, or remote execution. Use a separate enrollment per collector.

1. Build with Go 1.25 or later. From this directory run `go test ./...` and `go build -trimpath -o nyxara-collector .`.
2. On the server, configure a trusted TLS certificate covering the hostname and issue a one-time token in Agents. Only use endpoints you administer.
3. On Linux or macOS, run the following in Bash as a dedicated unprivileged user. Replace the example hostname and CA path. The state directory must be private. On Windows restrict its ACL to the service identity before use.

```bash
read -rs -p 'One-time token: ' NYXARA_ENROLL_TOKEN
NYXARA_ENROLL_TOKEN="$NYXARA_ENROLL_TOKEN" ./nyxara-collector -server https://soc.example.test:9999 -ca ./ca.pem -state "$HOME/.nyxara" -once
unset NYXARA_ENROLL_TOKEN
```

4. Check the Agents heartbeat and search Events for `endpoint_inventory`. Run the same command without the token assignment and without `-once` for one sample per minute. The TLS client uses system roots unless you supply a private CA. Pass `-cert client.pem -key client.key` for a proxy requiring mTLS. Operators issue and rotate certificates separately.
5. Run one instance per directory. A changed host or server requires a new directory and enrollment. Revoke the old identity in Agents before reassignment.

The state contains an unencrypted token and up to 256 inventory samples. Protect the volume and keep it out of shared backups. Each sample contains host name, agent ID, OS, CPU count and architecture. Replay follows a successful heartbeat. Duplicate delivery is possible after a lost acknowledgement. Full queues log a drop. The 64 MiB Go heap target is advisory. Use service limits for hard quotas. The agent sends no commands and ignores returned action policies.
