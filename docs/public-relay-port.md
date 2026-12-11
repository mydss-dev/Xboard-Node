# Public mTLS relay: port and accounting contract

This is a candidate design and lab configuration, not a claim that the
production nodes or the administration UI have been migrated.

- A route references the target node ID. It does not store a listen address,
  a public port, a certificate, or a username.
- In the admin node editor, enter the public TCP port once under 转发端口.
  For example, the exit can listen on its assigned local address at TCP 18443
  while the provider maps TCP 28043 to it. Enter 28043 in the node editor.
  The entry uses that port on the host already determined by its trusted
  `targets[<exit node ID>].address` profile. The certificate identity and host
  do not come from the routing rule. Clearing the field disables selection
  as a relay exit and blocks existing matching relay routes.
- An explicitly bound RFC1918 address works behind NAT and needs no special
  flag. A host with a directly assigned public address must bind that exact
  address and set `public_listener: true` on its relay profile. Wildcard binds
  are rejected. Do not repurpose the user protocol or the health/monitoring
  port. Only the exit needs public inbound reachability. NAT translation does
  not provide authentication; the exit requires a verified client certificate
  and allowed public-key fingerprint, and trusts only permitted subscriber IDs.
- The current runtime owns its listener per logical node. Do not bind two
  logical exit nodes to the same listener on one host. The initial deployment
  design should allocate one relay exit per host, not make a cosmetic setting
  that appears to provide multi-node sharing before it works.
- Configure the provider's source-address filter if the source has a stable
  public egress; it is additional protection, not a replacement for mutual TLS.
- XBoard sends only the intersection of the entry and exit eligibility lists.
  Neither a route nor a server certificate grants subscriber permissions.
  The real entry enforces user device admission. The authenticated
  node-to-node leg has no user device of its own to report.
- Keep the control plane and node agent releases coordinated: the exit reports
  cumulative per-user samples to `relay-user-usage`. The backend applies the
  exit rate to deltas exactly once; normal entry billing is unchanged. The
  old aggregate endpoint is not a substitute for billed per-user samples.

Before a real rollout, check NAT reachability with a verified certificate,
test an unentitled user, check both billed counters in MySQL, and confirm
ordinary traffic, active device limits and provider firewalls. No port map
or rule should be created by inference.
