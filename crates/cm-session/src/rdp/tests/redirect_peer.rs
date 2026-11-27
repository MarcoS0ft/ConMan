//! Native regression test for the reusable active-session redirect peer.

use super::*;
use ironrdp_core::decode;
use ironrdp_pdu::bitmap::BitmapUpdateData;
use ironrdp_pdu::mcs::McsMessage;
use ironrdp_pdu::rdp::headers::{ShareControlHeader, ShareControlPdu, ShareDataPdu};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::time::timeout;

#[path = "redirect_peer_support.rs"]
mod support;
use support::{
    PEER_STEP_TIMEOUT, PeerStep, REDIRECT_CANARY, USER_CHANNEL_ID, decode_mcs,
    initial_bitmap_update_pdu, make_enhanced_redirect_pdu, run_active_peer,
};

#[test]
fn initial_bitmap_update_is_a_bounded_valid_share_data_update() {
    let packet = initial_bitmap_update_pdu();
    assert_eq!(
        u16::from_le_bytes([packet[0], packet[1]]),
        packet.len() as u16
    );
    let declared_update_len = usize::from(u16::from_le_bytes([packet[12], packet[13]]));
    assert_eq!(packet.len(), 18 + declared_update_len);
    assert_eq!(u16::from_le_bytes([packet[2], packet[3]]), 0x0017);
    assert_eq!(u16::from_le_bytes([packet[4], packet[5]]), USER_CHANNEL_ID);
    assert_eq!(
        u32::from_le_bytes(packet[6..10].try_into().unwrap()),
        0x0001_0000
    );
    let decoded = decode::<ShareControlHeader>(&packet).expect("decode initial bitmap update");
    let ShareControlPdu::Data(data) = decoded.share_control_pdu else {
        panic!("initial surface uses Share Data");
    };
    let ShareDataPdu::Update(update) = data.share_data_pdu else {
        panic!("initial surface uses Update PDU");
    };
    assert_eq!(update.len(), declared_update_len);
    let bitmap = decode::<BitmapUpdateData>(&update).expect("decode public bitmap update codec");
    assert_eq!(bitmap.rectangles.len(), 1);
    assert_eq!(bitmap.rectangles[0].width, 1);
    assert_eq!(bitmap.rectangles[0].height, 1);
    assert_eq!(bitmap.rectangles[0].bits_per_pixel, 32);
    assert_eq!(bitmap.rectangles[0].bitmap_data, &[0x22, 0x44, 0x66, 0]);
}

#[test]
fn redirect_fixture_has_valid_tls_mcs_and_server_redirect_lengths() {
    let packet = make_enhanced_redirect_pdu(REDIRECT_CANARY);
    let McsMessage::SendDataIndication(indication) = decode_mcs(&packet) else {
        panic!("server redirect is carried by an MCS SendDataIndication");
    };
    let payload = indication.user_data.as_ref();
    assert!(payload.len() > 8 + 16);
    assert_eq!(
        usize::from(u16::from_le_bytes([payload[0], payload[1]])),
        payload.len(),
        "Share Control totalLength includes its enhanced-security pad"
    );
    assert_eq!(u16::from_le_bytes([payload[2], payload[3]]), 0x001a);
    assert_eq!(
        u16::from_le_bytes([payload[4], payload[5]]),
        USER_CHANNEL_ID
    );
    assert_eq!(&payload[6..8], &[0x5f, 0x59]);

    let redirect = &payload[8..payload.len() - 1];
    assert_eq!(u16::from_le_bytes([redirect[0], redirect[1]]), 0x0400);
    assert_eq!(
        usize::from(u16::from_le_bytes([redirect[2], redirect[3]])),
        redirect.len(),
        "Server Redirection length includes its length field"
    );
    assert_eq!(u32::from_le_bytes(redirect[4..8].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(redirect[8..12].try_into().unwrap()), 1);
    let address_len =
        usize::try_from(u32::from_le_bytes(redirect[12..16].try_into().unwrap())).unwrap();
    let expected_address = REDIRECT_CANARY
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    assert_eq!(address_len, expected_address.len());
    assert_eq!(&redirect[16..], expected_address);
    assert_eq!(payload[payload.len() - 1], 0, "optional pad1");

    let decode_error = decode::<ShareControlHeader>(payload)
        .expect_err("the pinned vendor ShareControl decoder intentionally rejects ServerRedirect");
    assert!(matches!(
        decode_error.kind(),
        ironrdp_core::DecodeErrorKind::InvalidField {
            field: "share_type",
            reason: "unexpected share control PDU type"
        }
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn active_tls_redirect_fails_closed_without_second_dial() {
    install_ring_provider();
    let initial = Arc::new(
        TcpListener::bind("127.0.0.1:0")
            .await
            .expect("initial approved listener"),
    );
    let initial_addr = initial.local_addr().expect("initial listener address");
    let canary_addr = std::net::SocketAddr::new(
        REDIRECT_CANARY.parse().expect("loopback canary address"),
        initial_addr.port(),
    );
    let canary = TcpListener::bind(canary_addr)
        .await
        .expect("bind redirect target canary");
    let initial_accepts = Arc::new(AtomicUsize::new(0));
    let (connected_tx, connected_rx) = oneshot::channel();
    let (progress_tx, progress_rx) = watch::channel(None);
    let peer = tokio::spawn(run_active_peer(
        Arc::clone(&initial),
        Arc::clone(&initial_accepts),
        PEER_STEP_TIMEOUT,
        connected_rx,
        progress_tx,
    ));

    let cfg = cm_core::RdpSettings {
        host: "rdp-redirect-fixture.invalid".to_owned(),
        port: initial_addr.port(),
        domain: None,
        username: Some("fixture-user".to_owned()),
        width: 800,
        height: 600,
        color_depth: 32,
    };
    let session = RdpSession::connect(
        &cfg,
        SessionNetworkTarget::ApprovedAddresses(vec![initial_addr].into_boxed_slice()),
        test_rdp_auth(),
        FixedCertVerifier::new(CertDecision::AcceptAndRemember),
        CertStore::new(),
        cm_core::SessionEndpointId(1),
        None,
        StreamStagingBudget::native_gateway(),
        RdpPointerPolicy::Enabled,
        RdpFramebufferLimits::native_desktop(),
    )
    .expect("spawn bounded RDP driver");

    let connect_deadline = tokio::time::Instant::now() + PEER_STEP_TIMEOUT;
    loop {
        match session.status() {
            SessionStatus::Connected => {
                let surface = session
                    .surface()
                    .as_framebuffer()
                    .expect("RDP session exposes a framebuffer surface");
                let frame_deadline = tokio::time::Instant::now() + PEER_STEP_TIMEOUT;
                let frame = loop {
                    if let Some(frame) = surface
                        .try_recv_latest()
                        .expect("framebuffer surface remains open")
                    {
                        break frame;
                    }
                    if tokio::time::Instant::now() >= frame_deadline {
                        panic!("initial bitmap update did not produce a drawable frame");
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                };
                assert_eq!(frame.width, 800);
                assert_eq!(frame.height, 600);
                assert!(
                    frame
                        .rgba
                        .chunks_exact(4)
                        .any(|pixel| pixel[..3].iter().any(|channel| *channel != 0)),
                    "received bitmap makes the published surface non-zero"
                );
                assert!(matches!(
                    session.try_admit(cm_core::SessionCommand::Input(cm_core::SessionInput::Rdp(
                        vec![cm_core::RdpInputEvent::MouseMove { x: 10, y: 20 }]
                    ),)),
                    cm_core::AdmissionResult::Accepted { .. }
                ));
                connected_tx
                    .send(())
                    .expect("signal peer after active input admission");
                break;
            }
            SessionStatus::Failed(error) => {
                panic!(
                    "scripted peer failed before activation at {:?}: {error}",
                    progress_rx.borrow().as_ref()
                )
            }
            status if tokio::time::Instant::now() < connect_deadline => {
                let _ = status;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            status => panic!(
                "client never reached Connected before redirect after {:?}: {status:?}",
                progress_rx.borrow().as_ref()
            ),
        }
    }

    let failure_deadline = tokio::time::Instant::now() + PEER_STEP_TIMEOUT;
    let failure = loop {
        match session.status() {
            SessionStatus::Failed(reason) => break Some(reason),
            status if tokio::time::Instant::now() < failure_deadline => {
                let _ = status;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            _ => break None,
        }
    };
    session.shutdown();
    let failure = failure.unwrap_or_else(|| {
        panic!(
            "active redirect did not fail closed after {:?}: {:?}",
            progress_rx.borrow().as_ref(),
            session.status()
        )
    });
    assert!(
        failure.contains("Session error: [connector error"),
        "expected a protocol/connector failure after the isolated redirect, not EOF, I/O, or timeout: {failure}"
    );
    let report = timeout(PEER_STEP_TIMEOUT + Duration::from_secs(1), peer)
        .await
        .expect("scripted peer task terminates")
        .expect("scripted peer task does not panic");
    let mut expected_steps = vec![
        PeerStep::X224Negotiation,
        PeerStep::Tls,
        PeerStep::McsConnectInitial,
        PeerStep::ErectDomain,
        PeerStep::AttachUser,
    ];
    expected_steps.push(PeerStep::ChannelJoins(report.channel_joins));
    expected_steps.extend([
        PeerStep::ClientInfo,
        PeerStep::LicenseRequest,
        PeerStep::ClientNewLicenseRequest,
        PeerStep::LicensingComplete,
        PeerStep::ClientConfirmActive,
        PeerStep::ClientFinalization(1),
        PeerStep::ClientFinalization(2),
        PeerStep::ClientFinalization(3),
        PeerStep::ClientFinalization(4),
        PeerStep::Connected,
        PeerStep::ActiveInput,
        PeerStep::RedirectSent,
    ]);
    assert!(
        report.channel_joins >= 2,
        "user and I/O channels were joined"
    );
    assert_eq!(
        report.steps, expected_steps,
        "RDP peer reached every stage in order"
    );

    let (initial_probe, canary_probe) = tokio::join!(
        timeout(Duration::from_millis(250), initial.accept()),
        timeout(Duration::from_millis(250), canary.accept()),
    );
    assert!(
        initial_probe.is_err(),
        "client redialed the original approved endpoint after failure"
    );
    assert!(
        canary_probe.is_err(),
        "client dialed the server-supplied redirect address"
    );
    assert_eq!(
        initial_accepts.load(Ordering::SeqCst),
        1,
        "the initial listener observed exactly one actual accept"
    );
}
