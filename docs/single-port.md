# Single-port mode

Single-port mode serves the panel, subscription endpoints and a VLESS proxy on
one TLS port (normally `443`). Xray owns the public port and forwards every
non-VLESS connection to the panel listener, which itself dispatches
subscription requests to the subscription server.

## How it works

When the mode is enabled, the panel creates and maintains one inbound:

* protocol: `VLESS`
* network: `TCP`
* security: `TLS`
* ALPN: `http/1.1` only
* remark: `Single Port (auto)`

The inbound has a single fallback entry that points to the panel port:

```json
"fallbacks": [{ "dest": 2096, "xver": 0 }]
```

Why not one fallback per path? Xray compares the fallback `path` with the
request path **exactly**, it does not do prefix matching. An entry for
`/sub/` therefore never matches `/sub/<subId>`, and the request silently
lands on the default destination. Instead, the panel HTTP handler
(`NewSinglePortHandler`) checks the request path and reverse-proxies
subscription prefixes (`/sub/`, `/json/`, `/clash/` and the subscription
assets) to the subscription listener, which keeps working for arbitrary
subscription ids.

`http/1.1` is the only advertised ALPN: the fallback forwards decrypted bytes,
so the panel would have to speak clear-text HTTP/2 (h2c), which it does not.

To keep the single port really single, the panel and subscription listeners are
bound to `127.0.0.1`. Their previous listen addresses are restored when the
mode is disabled. Panel and subscription TLS certificates are cleared as well
because Xray terminates TLS and forwards decrypted HTTP to the local listeners;
the previous values are restored on disable.

## Requirements

* A domain (or at least a stable IP) and a TLS certificate. When no certificate
  is configured, the panel generates a self-signed certificate in
  `<db folder>/single-port/` (`cert.pem` / `key.pem`, ECDSA P-256).
  Clients must trust it or pin its SHA-256 fingerprint. Current Xray cores
  dropped `allowInsecure`, so pinning or a real certificate is the portable
  option.
* The single port must not be used by another inbound, and must differ from the
  panel/subscription listen ports.
* No `REALITY` on the same port: fallbacks are a TCP+TLS feature.

## Enable

1. Open **Panel Settings → Single Port**.
2. Turn on **Enable single-port mode**.
3. Set the port (usually `443`) and the domain.
4. Optionally leave the certificate fields empty for a self-signed certificate,
   or point them to a full chain and private key (for example from Let's
   Encrypt).
5. Save. Xray restarts automatically. Restart the panel once to apply the
   loopback listen addresses and the cleared panel/subscription TLS settings.

The tab shows the resulting panel and subscription URLs. When the subscription
URI fields are empty they are filled with `https://<domain>:<port>/<path>/` and
restored when the mode is disabled.

## Add clients

The managed inbound is a normal inbound. Open **Inbounds**, edit
`Single Port (auto)` and add clients there. Their links use the TLS settings of
the inbound, so clients connect to `domain:443` with `security=tls` and SNI set
to the configured domain.

## Disable

Turn the switch off and save. The managed inbound is disabled (its clients are
kept, so re-enabling restores them), the previous listen addresses and TLS
settings are restored, and the subscription URIs that were filled automatically
are cleared again.

## Notes for this fork

* The managed inbound is reconciled on every panel start and after every
  settings save, so an interrupted update cannot leave it out of sync.
* The newer upstream fallback subsystem (`InboundFallback` rows) is not used by
  this mode: its per-path entries still cannot match subscription ids. This
  mode stores one raw fallback in the inbound settings and relies on the panel
  handler for routing.
