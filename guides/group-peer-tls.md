# Mutual TLS on the shared Blossom listener

Enable the `peer-tls` Cargo feature to use mutual TLS 1.3 with
`TcpMultiGroupNode` and `TcpServiceClient`. Both still use plain TCP until
you supply a TLS policy. The [loopback integration test](../tests/group_peer_tls.rs)
shows one configuration using AWS-LC, ML-KEM-768 and ML-DSA-65.

## Configure the listener and client

1. Build rustls client and server configurations with the intended trust
   roots, names, local identities and algorithm policy. The server must
   require verified client certificates. Supply both to `PeerTls::new`.
   Each new connection requires a full TLS 1.3 handshake with ALPN
   `blossom-groups/1`. Blossom disables early data and session resumption.
   Use `with_authorizer` for additional checks on the peer, negotiated
   key exchange or certificate chain once per connection.
2. Call `TcpServiceClient::with_peer_tls` on the configured client.
   This creates a new bounded pool. Share clones of this client for the
   listener and its outbound calls. Older clones keep their original pool.
3. On each endpoint, call `replace_peer_group` for each group with a
   positive generation and a complete, nonempty roster. Pair each peer's
   `PubKey` with a `PeerCertificate` containing the SHA-256 digest of its
   DER-encoded leaf certificate and the DNS name or IP address to verify
   when dialing. Keys and digests must be nonzero and unique within the
   group. Include the local peer for calls to self through the listener.
4. Use `client.clone().for_group(id)` for each outbound group, including
   the root. Pass a scoped clone to `NodeRuntime::try_new_with_network_client`
   for that group's broadcasts and prefill. `NodeRuntime::try_new` creates
   a separate plain TCP pool.
5. Pass the shared client to `TcpMultiGroupNode::with_services` or
   `with_services_and_application_handler` when constructing the listener.

The client looks up the destination by `service.public_key` and verifies
the server name and leaf pin. It wraps typed requests automatically. Frames
passed to `request_frame` must already contain exactly one matching
`WireRequest::Group` envelope.

The listener maps the verified client leaf to a peer in the requested group
before decoding the request body. A missing, nested or changed group closes
the connection before dispatch. Applications remain responsible for
authorization and transaction signatures. Consensus keys, signed objects,
frame limits and persistence formats stay unchanged.

## Replace trust or retire a group

Generations are local to each pool and group. Advance the generation on
every call to `replace_peer_group` or `retire_peer_group`. For example, after
installing generation 1 and retiring at 2, restore the roster at 3 or later.
Persist the latest generation and roster or retirement state in the embedding
service and restore them before accepting traffic after a restart.

Both operations evict the group's pooled connections and signal its old
sessions and pending exchanges to stop. Other groups keep their sessions.
Update each affected pool separately. A change on one endpoint does not
publish trust to its peers.

## Migrate an existing listener

Coordinate the switch on both ends. A TLS listener accepts only TLS, so keep
any remaining plain TCP traffic on a separate listener and client. Drain old
connections and drop old client clones when switching transport, local keys,
trust roots or TLS policy. Create a new pool and install the current rosters.
Stopping `serve` cancels its TLS sessions. Callers using `handle_connection`
directly own the shutdown of those connections.

The client's total deadline includes slot wait, connection establishment,
TLS negotiation and the framed exchange. A failed or cancelled request can
have an unknown remote outcome. The authenticated client never retries it
or falls back to plaintext. Check the application's durable outcome before
any further action. Closing a connection cannot undo an effect already
accepted by its handler.
