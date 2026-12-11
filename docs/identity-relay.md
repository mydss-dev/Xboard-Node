# Original-user relay (TCP)

The admin action **转发到节点（保留用户）** is only for explicitly provisioned pairs
of operator-controlled nodes. It does not change existing dedicated-account
routes. Both nodes must use machine mode so readiness and usage are authenticated
against the node's actual machine. Open no new public listener.

## Isolated setup

1. Use the matching Node, XBoard API and admin branches. Apply the API migration
   in the **test** database. Set the API's `XBOARD_IDENTITY_RELAY_LINKS='{"101":[202]}'`
   for the directed node pair (node IDs, not machine IDs). An absent/empty map
   leaves the feature unavailable. It authorizes neither third-party services
   nor unconfigured machines.
2. Use an operator-controlled private network, a relay-only CA, and separate
   leaf certificates and private keys for each node. The caller requires a
   client-auth certificate; the destination must have a server-auth certificate
   for its configured server name. Do not reuse the panel Token, user UUID, or
   the public ingress private key. Transfer keys only to their own machines.
3. Set `kernel.identity_relay_file` to an absolute local JSON path. On each
   machine keep **only its own node entries**, with local file permissions
   allowing only the agent to read private keys. The left hand keys below are
   XBoard node IDs. Example shape (documentation addresses; replace them):

   Source machine:
   ```json
   {"101":{"certificate":"/etc/xboard-relay/client.pem","key":"/etc/xboard-relay/client.key","ca":"/etc/xboard-relay/ca.pem","targets":{"202":{"address":"10.20.0.2:18443","server_name":"relay-202.internal"}}}}
   ```

   Destination machine:
   ```json
   {"202":{"certificate":"/etc/xboard-relay/server.pem","key":"/etc/xboard-relay/server.key","ca":"/etc/xboard-relay/ca.pem","listen":"10.20.0.2:18443","peers":{"<client certificate public-key SHA-256 in hex>":101}}}
   ```

   `peers` maps each verified client-public-key fingerprint to a source node
   ID (not its IP address). Reuse the machine's private network; only allow the
   configured source machines to reach the private listener. On certificate or
   local profile rotation, recycle only the affected lab node and check readiness
   before binding routes. This implementation does not manage a CA.
4. Wait for both machine-authenticated readiness reports. The exit then appears
   in the new action's selection list. Save a route, bind it to source 101, and
   verify a matched request and an unmatched request. Unready assignments are
   rejected; a stale/unavailable route is blocked rather than sent through
   direct or a shared account.

## Semantics to verify

- A session keeps its authenticated XBoard user ID. The destination trusts it
  only over the authenticated link when the panel says that exact source can
  relay that user. This does not add a user to the exit's direct-login list.
  Authorization refreshes every 10s with a bounded request; an unavailable
  snapshot clears relay permissions, revoking existing relay leases.
- The source uses its existing counters, device gate and bandwidth limiter.
  Exit relay bytes enter the separate machine-authorized cumulative stats
  endpoint; normal direct usage keeps the original deduction path.
- Only TCP is implemented. UDP/XUDP matched to this action is rejected, not
  silently sent through another exit. DNS targets are resolved at the exit;
  private/special addresses are rejected and the already-validated address is dialed.
- TCP is not a guarantee of every inbound protocol: VLESS and Trojan have test
  coverage on the pinned sing-box and Xray builds. Other protocols need their
  own checks. Remote machine authorization, actual packet behavior and latency,
  and MySQL billing should be accepted in a dedicated environment before rollout.

## Verified inlet protocols

The private relay forwards TCP payloads independently of the client's
authenticated ingress protocol. The real-client loopback tests cover:

| Core | Ingress protocols exercised with TCP payloads |
| --- | --- |
| sing-box (with `with_quic`) | VLESS, Trojan, VMess, Shadowsocks (AES-128-GCM), SOCKS, HTTP, AnyTLS, Mieru (TCP transport), Hysteria 1/2, TUIC, Naive (TLS HTTP/1.1) |
| Xray | VLESS, Trojan, VMess, Shadowsocks (AES-128-GCM), Hysteria 2 |

Hysteria or TUIC ingress over QUIC in these tests does **not** mean the relay
carries UDP payloads. UDP/XUDP delivery and additional protocol transport or
cipher combinations are not certified by this matrix.
