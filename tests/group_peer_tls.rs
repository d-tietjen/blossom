//! Public multi-group peer authentication on a single loopback listener.

#![cfg(feature = "peer-tls")]

use std::io::ErrorKind;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use blossom::{
    ApplicationRequest, ApplicationResponse, ConsensusGroupId, EncodedFrame, MultiGroupRuntime,
    NodeIdentity, NodeRuntime, PeerCertificate, PeerDirection, PeerSession, PeerTls, PubKey,
    RuntimeConfig, Service, ServiceKind, TcpMultiGroupNode, TcpServiceClient, WireRequest,
    WireResponse, genesis_epoch_for_group, read_wire_response, write_wire_request,
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ML_DSA_65};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group::MLKEM768};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::{TlsConnector, client::TlsStream};

type Authorization = (PeerDirection, ConsensusGroupId, u64, PubKey, [u8; 32]);

struct Peer {
    node: NodeIdentity,
    pin: PeerCertificate,
    services: TcpServiceClient,
    client: ClientConfig,
    server: ServerConfig,
}

fn issuer() -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::new(Vec::new()).expect("issuer parameters");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    CertifiedIssuer::self_signed(params, signing_key()).expect("test issuer")
}

fn signing_key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ML_DSA_65).expect("ML-DSA-65 key")
}

impl Peer {
    fn issue(
        ca: &CertifiedIssuer<'_, KeyPair>,
        name: &'static str,
        port: u16,
        events: mpsc::Sender<Authorization>,
    ) -> Self {
        let key = signing_key();
        let cert = CertificateParams::new(vec![name.to_owned()])
            .expect("DNS subject")
            .signed_by(&key, ca)
            .expect("peer certificate");
        let pin = PeerCertificate {
            sha256: Sha256::digest(cert.der().as_ref()).into(),
            server_name: name.try_into().expect("server name"),
        };
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).expect("test issuer");
        let mut provider = default_provider();
        provider.kx_groups = vec![MLKEM768];
        let provider = Arc::new(provider);
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots.clone()), provider.clone())
                .build()
                .expect("require a client certificate");
        let key = PrivatePkcs8KeyDer::from(key.serialize_der());
        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("client TLS 1.3")
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![cert.der().clone()], key.clone_key().into())
            .expect("client identity");
        let server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("server TLS 1.3")
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![cert.der().clone()], key.into())
            .expect("server identity");
        let tls = PeerTls::new(client.clone(), server.clone())
            .expect("mutual TLS")
            .with_authorizer(move |peer: &PeerSession, session: &rustls::CommonState| {
                assert_eq!(
                    session.alpn_protocol(),
                    Some(b"blossom-groups/1".as_slice())
                );
                assert_eq!(
                    session.negotiated_key_exchange_group().map(|kx| kx.name()),
                    Some(NamedGroup::MLKEM768)
                );
                events
                    .send((
                        peer.direction,
                        peer.group_id,
                        peer.generation,
                        peer.peer,
                        peer.leaf_sha256,
                    ))
                    .expect("authorization observer");
                Ok(())
            });

        // The independent wire client below must negotiate the same protocol.
        client.alpn_protocols = vec![b"blossom-groups/1".to_vec()];
        Self {
            node: NodeIdentity::generate("tcp", "127.0.0.1", port),
            pin,
            services: TcpServiceClient::new().with_peer_tls(tls),
            client,
            server,
        }
    }

    async fn trust(
        &self,
        group: ConsensusGroupId,
        generation: u64,
        peer: &Peer,
    ) -> blossom::Result<()> {
        self.services
            .replace_peer_group(
                group,
                generation,
                [(peer.node.public_key, peer.pin.clone())],
            )
            .await
    }

    fn runtime(&self, group: ConsensusGroupId, member: &Peer) -> NodeRuntime {
        let mut config = RuntimeConfig::for_group(self.node.clone(), group);
        config.genesis = Some(genesis_epoch_for_group(
            group,
            [self.node.public_only(), member.node.public_only()],
        ));
        NodeRuntime::new(config)
    }

    async fn authorized_stream(
        &self,
        server: &Peer,
        service: &Service,
        group: ConsensusGroupId,
    ) -> TlsStream<TcpStream> {
        let socket = TcpStream::connect(service.socket_addr())
            .await
            .expect("connect");
        let mut stream = TlsConnector::from(Arc::new(self.client.clone()))
            .connect(server.pin.server_name.clone(), socket)
            .await
            .expect("TLS handshake");
        write_wire_request(&mut stream, &frame(group))
            .await
            .expect("member frame");
        assert!(matches!(read_wire_response(&mut stream).await,
            Ok(WireResponse::Application(reply)) if reply.payload == group.as_ref()));
        stream
    }
}

fn request() -> ApplicationRequest {
    ApplicationRequest::new("group", b"which group?")
}

fn frame(group_id: ConsensusGroupId) -> WireRequest {
    WireRequest::Group {
        group_id,
        request: Box::new(WireRequest::Application(request())),
    }
}

async fn assert_routed(client: &TcpServiceClient, service: &Service, group: ConsensusGroupId) {
    let reply = client
        .application(service, request())
        .await
        .expect("member request");
    assert_eq!(reply.payload, group.as_ref());
}

#[tokio::test]
async fn shared_listener_binds_each_tls_connection_to_one_group_and_generation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("loopback");
    let port = listener.local_addr().expect("listener address").port();
    let ca = issuer();
    let (events, authorizations) = mpsc::channel();
    let server = Peer::issue(&ca, "listener.test", port, events.clone());
    let alice = Peer::issue(&ca, "alice.test", 0, events.clone());
    let bob = Peer::issue(&ca, "bob.test", 0, events);
    let service = Service::new(
        ServiceKind::Consensus,
        server.node.public_key,
        "tcp",
        "127.0.0.1",
        port,
    );
    let root = ConsensusGroupId::root();
    let other = ConsensusGroupId::named("other");
    for (group, member) in [(root, &alice), (other, &bob)] {
        server.trust(group, 1, member).await.expect("member pin");
        member.trust(group, 1, &server).await.expect("server pin");
    }
    let (delivered, calls) = mpsc::channel();
    let node = TcpMultiGroupNode::with_services_and_application_handler(
        MultiGroupRuntime::with_groups(server.runtime(root, &alice), [server.runtime(other, &bob)]),
        server.services.clone(),
        move |group, req| {
            delivered.send(group).expect("dispatch observer");
            Box::pin(async move { Ok(ApplicationResponse::new(req.kind, group.as_ref())) })
        },
    );
    let exercise = async {
        let root_client = alice.services.clone().for_group(root);
        let other_client = bob.services.clone().for_group(other);
        let nested = WireRequest::Group {
            group_id: root,
            request: Box::new(frame(root)),
        };
        for invalid in [WireRequest::Health, frame(other), nested] {
            let encoded = EncodedFrame::encode(&invalid).expect("wire frame");
            assert!(root_client.request_frame(&service, &encoded).await.is_err());
        }
        assert!(
            alice
                .services
                .application(&service, request())
                .await
                .is_err()
        );
        let wrong_service = Service {
            public_key: bob.node.public_key,
            ..service.clone()
        };
        assert!(
            root_client
                .application(&wrong_service, request())
                .await
                .is_err()
        );
        assert!(authorizations.try_recv().is_err());
        assert_routed(&root_client, &service, root).await;
        assert_routed(&other_client, &service, other).await;
        let expect_peer = |direction, group, generation, peer: &Peer| {
            assert_eq!(
                authorizations.try_recv().expect("authorized session"),
                (
                    direction,
                    group,
                    generation,
                    peer.node.public_key,
                    peer.pin.sha256
                )
            );
        };
        expect_peer(PeerDirection::Outbound, root, 1, &server);
        expect_peer(PeerDirection::Inbound, root, 1, &alice);
        expect_peer(PeerDirection::Outbound, other, 1, &server);
        expect_peer(PeerDirection::Inbound, other, 1, &bob);

        // Bypass client-side scope checks to put both frames on the exact same socket.
        let mut stream = alice.authorized_stream(&server, &service, root).await;
        expect_peer(PeerDirection::Inbound, root, 1, &alice);
        let switched = EncodedFrame::encode(&frame(other)).expect("group switch");
        // Withhold the last byte. Routing must reject the other group without
        // waiting for its application body, even on a valid pooled session.
        stream
            .write_all(&switched.as_bytes()[..switched.as_bytes().len() - 1])
            .await
            .expect("group prefix");
        stream.flush().await.expect("send prefix");
        assert!(matches!(
            read_wire_response(&mut stream).await,
            Err(_) | Ok(WireResponse::Error(_))
        ));
        drop(stream);

        // A new TLS connection with the same valid CA also requires the right group pin.
        alice
            .trust(other, 1, &server)
            .await
            .expect("same destination");
        let wrong_group = alice.services.clone().for_group(other);
        assert!(wrong_group.application(&service, request()).await.is_err());
        expect_peer(PeerDirection::Outbound, other, 1, &server);
        let plaintext = TcpServiceClient::new().for_group(root);
        assert!(plaintext.application(&service, request()).await.is_err());
        assert_eq!(calls.try_iter().collect::<Vec<_>>(), [root, other, root]);
        assert!(
            authorizations
                .try_iter()
                .all(|event| event.0 == PeerDirection::Outbound)
        );

        let mut idle = alice.authorized_stream(&server, &service, root).await;
        expect_peer(PeerDirection::Inbound, root, 1, &alice);
        server
            .services
            .retire_peer_group(root, 2)
            .await
            .expect("retire root");
        // No further request is sent. Retirement itself must close this socket.
        match timeout(Duration::from_secs(3), idle.read(&mut [0]))
            .await
            .expect("idle session closed on retirement")
        {
            Ok(n) => assert_eq!(n, 0),
            Err(err) => assert!(matches!(
                err.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            )),
        }
        for stale in [1, 2] {
            assert!(server.trust(root, stale, &alice).await.is_err());
        }
        assert!(root_client.application(&service, request()).await.is_err());
        assert!(
            authorizations
                .try_iter()
                .all(|event| event.0 == PeerDirection::Outbound)
        );

        // Bob's session survives Alice's retirement without another handshake.
        assert_routed(&other_client, &service, other).await;
        assert!(authorizations.try_recv().is_err());

        server.trust(root, 3, &alice).await.expect("restore root");
        assert_routed(&root_client, &service, root).await;
        expect_peer(PeerDirection::Outbound, root, 1, &server);
        expect_peer(PeerDirection::Inbound, root, 3, &alice);
        assert_eq!(calls.try_iter().collect::<Vec<_>>(), [root, other, root]);

        // Changing only the expected server leaf must fence the pooled outbound socket.
        let mut wrong_pin = server.pin.clone();
        wrong_pin.sha256 = bob.pin.sha256;
        alice
            .services
            .replace_peer_group(root, 2, [(server.node.public_key, wrong_pin)])
            .await
            .expect("rotate server pin");
        assert!(root_client.application(&service, request()).await.is_err());
        assert!(calls.try_recv().is_err());
        assert!(authorizations.try_recv().is_err());
        alice.authorized_stream(&server, &service, root).await
    };
    let mut remaining = tokio::select! {
        result = node.serve(listener) => panic!("listener exited early: {result:?}"),
        result = timeout(Duration::from_secs(15), exercise) => result.expect("bounded loopback exercise"),
    };
    // Dropping the listener task must drain its protected sessions.
    let closed = timeout(Duration::from_secs(3), remaining.read(&mut [0]))
        .await
        .expect("listener shutdown closed authenticated session");
    assert!(!matches!(closed, Ok(n) if n != 0));
}

#[tokio::test]
async fn require_client_certificate_selection_and_never_retry_an_ambiguous_write() {
    use blossom::{read_wire_request, write_wire_response};
    use tokio_rustls::TlsAcceptor;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("loopback");
    let port = listener.local_addr().expect("listener address").port();
    let ca = issuer();
    let (events, observed) = mpsc::channel();
    let server = Peer::issue(&ca, "listener.test", port, events.clone());
    let alice = Peer::issue(&ca, "alice.test", 0, events);
    let service = Service::new(
        ServiceKind::Consensus,
        server.node.public_key,
        "tcp",
        "127.0.0.1",
        port,
    );
    let group = ConsensusGroupId::named("leases");
    let client = alice.services.clone().for_group(group);
    let member = (server.node.public_key, server.pin.clone());
    for invalid in [
        vec![],
        vec![member.clone(), (alice.node.public_key, server.pin.clone())],
        vec![member.clone(), (server.node.public_key, alice.pin.clone())],
    ] {
        assert!(client.replace_peer_group(group, 1, invalid).await.is_err());
    }
    assert!(alice.trust(group, 0, &server).await.is_err());
    alice
        .trust(group, 1, &server)
        .await
        .expect("first valid generation");
    let mut one_way = ServerConfig::builder_with_provider(server.server.crypto_provider().clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_cert_resolver(server.server.cert_resolver.clone());
    let mut mutual = server.server.clone();
    for cfg in [&mut one_way, &mut mutual] {
        cfg.alpn_protocols = vec![b"blossom-groups/1".to_vec()];
    }

    let accept = |config: ServerConfig| async {
        let (socket, _) = listener.accept().await.expect("accepted socket");
        TlsAcceptor::from(Arc::new(config))
            .accept(socket)
            .await
            .expect("TLS")
    };
    let exercise = async {
        // A pinned server that omits CertificateRequest gets no frame.
        let (result, ()) = tokio::join!(client.request(&service, &WireRequest::Health), async {
            let mut stream = accept(one_way).await;
            assert!(read_wire_request(&mut stream).await.is_err());
        });
        assert!(result.is_err());
        assert!(observed.try_recv().is_err());

        // Closing after receiving the request leaves an unknown outcome.
        // No automatic second exchange, even with the same identity.
        let receive = || async {
            let mut stream = accept(mutual.clone()).await;
            assert!(matches!(read_wire_request(&mut stream).await,
                Ok(WireRequest::Group {group_id, request})
                if group_id == group && matches!(*request, WireRequest::Health)));
            stream
        };
        let (result, ()) = tokio::join!(client.request(&service, &WireRequest::Health), async {
            drop(receive().await);
        });
        assert!(result.is_err());
        assert_eq!(observed.try_iter().count(), 1);

        // Withdrawal cancels a blocked response without waiting for a timeout.
        let (result, ()) = tokio::join!(client.request(&service, &WireRequest::Health), async {
            let mut stream = receive().await;
            client
                .retire_peer_group(group, 2)
                .await
                .expect("cancel group");
            assert!(read_wire_request(&mut stream).await.is_err());
        });
        assert!(result.is_err());
        assert_eq!(observed.try_iter().count(), 1);
        alice.trust(group, 3, &server).await.expect("restore group");
        let (result, mut live) =
            tokio::join!(client.request(&service, &WireRequest::Health), async {
                let mut stream = receive().await;
                write_wire_response(&mut stream, &WireResponse::Ok)
                    .await
                    .expect("send result");
                stream
            });
        assert!(matches!(result, Ok(WireResponse::Ok)));
        assert_eq!(observed.try_recv().expect("restored session").2, 3);

        // Same address, key and generation, two authorized groups in one
        // client pool. Observe the actual remote halves during retirement.
        let control = ConsensusGroupId::root();
        alice
            .trust(control, 3, &server)
            .await
            .expect("control roster");
        let other = alice.services.clone().for_group(control);
        let (reply, mut retired) =
            tokio::join!(other.request(&service, &WireRequest::Health), async {
                let mut stream = accept(mutual.clone()).await;
                assert!(matches!(read_wire_request(&mut stream).await,
                Ok(WireRequest::Group {group_id, ..}) if group_id == control));
                write_wire_response(&mut stream, &WireResponse::Ok)
                    .await
                    .expect("control reply");
                stream
            });
        assert!(matches!(reply, Ok(WireResponse::Ok)));
        assert_eq!(observed.try_recv().expect("control session").1, control);
        other
            .retire_peer_group(control, 4)
            .await
            .expect("retire only control");
        let closed = retired.read(&mut [0]).await;
        assert!(!matches!(closed, Ok(n) if n != 0));
        assert!(other.request(&service, &WireRequest::Health).await.is_err());
        let (reply, ()) = tokio::join!(client.request(&service, &WireRequest::Health), async {
            assert!(matches!(read_wire_request(&mut live).await,
                Ok(WireRequest::Group {group_id, ..}) if group_id == group));
            write_wire_response(&mut live, &WireResponse::Ok)
                .await
                .expect("same lease socket");
        });
        assert!(matches!(reply, Ok(WireResponse::Ok)));
        assert!(observed.try_recv().is_err());

        // A stalled handshake is charged against the same RPC deadline.
        alice
            .trust(group, 4, &server)
            .await
            .expect("new connection");
        let short = client
            .with_request_timeout(Duration::from_millis(200))
            .expect("deadline");
        let (result, ()) = tokio::join!(short.request(&service, &WireRequest::Health), async {
            let (mut stream, _) = listener.accept().await.expect("TCP");
            let mut hello = Vec::new();
            stream
                .read_to_end(&mut hello)
                .await
                .expect("deadline closed socket");
            assert!(!hello.is_empty());
        });
        assert!(matches!(result, Err(blossom::BlossomError::Io(msg)) if msg.contains("deadline")));
        assert!(observed.try_recv().is_err());
    };
    timeout(Duration::from_secs(8), exercise)
        .await
        .expect("bounded exchanges");
}
