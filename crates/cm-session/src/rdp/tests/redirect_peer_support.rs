//! Scripted TLS/MCS RDP peer for the redirected-destination fail-closed test.
//!
//! Ordinary protocol messages use IronRDP's public PDU types and codecs. The
//! fixture manually wraps the public bitmap codec because the pinned
//! ShareDataPdu encoder does not implement raw Update payloads; Server
//! Redirection is also raw because this version lacks its Share Control PDU.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ironrdp_core::{Encode, decode, encode_vec};
use ironrdp_pdu::bitmap::{BitmapData, BitmapUpdateData, Compression};
use ironrdp_pdu::gcc::{
    RdpVersion, ServerCoreData, ServerCoreOptionalData, ServerGccBlocks, ServerNetworkData,
    ServerSecurityData,
};
use ironrdp_pdu::geometry::InclusiveRectangle;
use ironrdp_pdu::mcs::{self, McsMessage};
use ironrdp_pdu::nego::SecurityProtocol;
use ironrdp_pdu::rdp::capability_sets::{
    Bitmap, BitmapDrawingFlags, CapabilitySet, DemandActive, General, ServerDemandActive,
};
use ironrdp_pdu::rdp::finalization_messages::{ControlAction, ControlPdu, FontPdu, SynchronizePdu};
use ironrdp_pdu::rdp::headers::{
    CompressionFlags, ShareControlHeader, ShareControlPdu, ShareDataHeader, ShareDataPdu,
    StreamPriority,
};
use ironrdp_pdu::rdp::server_license::{
    LicenseHeader, LicensePdu, LicensingErrorMessage, PreambleFlags, PreambleType, PreambleVersion,
    ProductInfo, Scope, ServerCertificate, ServerLicenseRequest,
    cert::{CertificateType, X509CertificateChain},
};
use ironrdp_pdu::x224::{X224, X224Data};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

pub(super) const USER_CHANNEL_ID: u16 = 1002;
const IO_CHANNEL_ID: u16 = 1003;
const SHARE_ID: u32 = 0x0001_0000;
// macOS does not assign the other addresses in the IPv4 loopback range.
#[cfg(target_os = "macos")]
pub(super) const REDIRECT_CANARY: &str = "::1";
#[cfg(not(target_os = "macos"))]
pub(super) const REDIRECT_CANARY: &str = "127.0.0.2";

pub(super) const PEER_STEP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PeerStep {
    X224Negotiation,
    Tls,
    McsConnectInitial,
    ErectDomain,
    AttachUser,
    ChannelJoins(usize),
    ClientInfo,
    LicenseRequest,
    ClientNewLicenseRequest,
    LicensingComplete,
    ClientConfirmActive,
    ClientFinalization(usize),
    Connected,
    ActiveInput,
    RedirectSent,
}

pub(super) struct ActivePeerReport {
    pub(super) steps: Vec<PeerStep>,
    pub(super) channel_joins: usize,
}

async fn accept_initial_connection(
    listener: &TcpListener,
    initial_accept_timeout: Duration,
) -> std::io::Result<(TcpStream, std::net::SocketAddr)> {
    timeout(initial_accept_timeout, listener.accept())
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out waiting for initial approved RDP endpoint",
            )
        })?
}

async fn read_tpkt<R: AsyncRead + Unpin>(stream: &mut R) -> std::io::Result<Vec<u8>> {
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 3 || header[1] != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "expected RDP TPKT header",
        ));
    }
    let packet_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if !(7..=16 * 1024).contains(&packet_len) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid RDP TPKT packet length",
        ));
    }
    let mut packet = Vec::with_capacity(packet_len);
    packet.extend_from_slice(&header);
    packet.resize(packet_len, 0);
    stream.read_exact(&mut packet[4..]).await?;
    Ok(packet)
}

async fn read_tpkt_bounded<R: AsyncRead + Unpin>(stream: &mut R, stage: &'static str) -> Vec<u8> {
    timeout(PEER_STEP_TIMEOUT, read_tpkt(stream))
        .await
        .unwrap_or_else(|_| panic!("scripted peer timed out reading TPKT during {stage}"))
        .unwrap_or_else(|error| panic!("scripted peer failed reading TPKT during {stage}: {error}"))
}

fn record_step(
    steps: &mut Vec<PeerStep>,
    progress: &watch::Sender<Option<PeerStep>>,
    step: PeerStep,
) {
    steps.push(step.clone());
    progress.send_replace(Some(step));
}

async fn send_encoded<W: AsyncWrite + Unpin, T: Encode>(stream: &mut W, value: &T) {
    let packet = encode_vec(value).expect("encode scripted RDP peer PDU");
    timeout(PEER_STEP_TIMEOUT, stream.write_all(&packet))
        .await
        .expect("each scripted peer send is bounded")
        .expect("write scripted RDP peer PDU");
}

pub(super) fn decode_mcs(packet: &[u8]) -> McsMessage<'_> {
    decode::<X224<McsMessage<'_>>>(packet)
        .expect("decode client MCS PDU")
        .0
}

fn decode_send_data_request(packet: &[u8]) -> mcs::SendDataRequest<'_> {
    match decode_mcs(packet) {
        McsMessage::SendDataRequest(request) => request,
        other => panic!("expected MCS SendDataRequest, received {other:?}"),
    }
}

async fn send_license_request<T: AsyncWrite + Unpin>(tls: &mut T) {
    let mut request = ServerLicenseRequest {
        license_header: LicenseHeader {
            security_header: ironrdp_pdu::rdp::headers::BasicSecurityHeader {
                flags: ironrdp_pdu::rdp::headers::BasicSecurityHeaderFlags::LICENSE_PKT,
            },
            preamble_message_type: PreambleType::LicenseRequest,
            preamble_flags: PreambleFlags::empty(),
            preamble_version: PreambleVersion::V3,
            preamble_message_size: 0,
        },
        server_random: vec![0x43; 32],
        product_info: ProductInfo {
            version: 0x0006_0000,
            company_name: "ConMan test peer".to_owned().into(),
            product_id: "RDP-REDIRECT-TEST".to_owned().into(),
        },
        server_certificate: Some(ServerCertificate {
            issued_permanently: true,
            certificate: CertificateType::X509(X509CertificateChain {
                certificate_array: vec![
                    include_bytes!("redirect_peer/server-cert.der").to_vec(),
                    include_bytes!("redirect_peer/server-cert.der").to_vec(),
                ],
            }),
        }),
        scope_list: vec![Scope("conman-test.invalid".to_owned())],
    };
    request.license_header.preamble_message_size =
        u16::try_from(request.size()).expect("small license request");
    let payload = encode_vec(&LicensePdu::ServerLicenseRequest(request))
        .expect("encode server license request");
    send_data_indication(tls, payload).await;
}

async fn send_valid_client_license<T: AsyncWrite + Unpin>(tls: &mut T) {
    let payload = encode_vec(&LicensePdu::LicensingErrorMessage(
        LicensingErrorMessage::new_valid_client().expect("valid-client license response"),
    ))
    .expect("encode licensing completion");
    send_data_indication(tls, payload).await;
}

async fn send_data_indication<T: AsyncWrite + Unpin>(tls: &mut T, user_data: Vec<u8>) {
    send_encoded(
        tls,
        &X224(mcs::SendDataIndication {
            initiator_id: USER_CHANNEL_ID,
            channel_id: IO_CHANNEL_ID,
            user_data: Cow::Owned(user_data),
        }),
    )
    .await;
}

async fn send_share_control<T: AsyncWrite + Unpin>(tls: &mut T, pdu: ShareControlPdu) {
    let payload = encode_vec(&ShareControlHeader {
        share_control_pdu: pdu,
        pdu_source: USER_CHANNEL_ID,
        share_id: SHARE_ID,
    })
    .expect("encode server share-control response");
    send_data_indication(tls, payload).await;
}

async fn send_share_data<T: AsyncWrite + Unpin>(tls: &mut T, pdu: ShareDataPdu) {
    send_share_control(
        tls,
        ShareControlPdu::Data(ShareDataHeader {
            share_data_pdu: pdu,
            stream_priority: StreamPriority::Medium,
            compression_flags: CompressionFlags::empty(),
            compression_type: ironrdp_pdu::rdp::client_info::CompressionType::K8,
        }),
    )
    .await;
}

/// A single non-zero 32-bit pixel gives the browser a valid drawable surface
/// before the fixture advertises its active-input gate. The pinned
/// ShareData encoder has no wrapper for raw Update payloads, so only the
/// Share Control and Share Data headers are framed here; the bitmap itself
/// uses IronRDP's public bitmap codec.
pub(super) fn initial_bitmap_update_pdu() -> Vec<u8> {
    let bitmap = encode_vec(&BitmapUpdateData {
        rectangles: vec![BitmapData {
            rectangle: InclusiveRectangle {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            },
            width: 1,
            height: 1,
            bits_per_pixel: 32,
            compression_flags: Compression::empty(),
            compressed_data_header: None,
            bitmap_data: &[0x22, 0x44, 0x66, 0],
        }],
    })
    .expect("encode one-pixel bitmap update");
    // The public codec owns the complete TS_UPDATE_PDU_DATA representation,
    // including any fields/padding emitted by this IronRDP version.
    let update_len = bitmap.len();
    let total_len = 18 + update_len;
    let mut payload = Vec::with_capacity(total_len);
    // Share Control header: DATA PDU, source user channel, share id.
    payload.extend_from_slice(
        &u16::try_from(total_len)
            .expect("small initial bitmap")
            .to_le_bytes(),
    );
    payload.extend_from_slice(&0x0017_u16.to_le_bytes());
    payload.extend_from_slice(&USER_CHANNEL_ID.to_le_bytes());
    payload.extend_from_slice(&SHARE_ID.to_le_bytes());
    // Share Data header: medium priority, uncompressed bitmap update.
    payload.extend_from_slice(&[0, 2]);
    payload.extend_from_slice(
        &u16::try_from(update_len)
            .expect("small bitmap update")
            .to_le_bytes(),
    );
    payload.extend_from_slice(&[2, 0]); // Update PDU, no compression flags/type.
    payload.extend_from_slice(&0_u16.to_le_bytes());
    payload.extend_from_slice(&bitmap);
    payload
}

async fn send_initial_bitmap_update<T: AsyncWrite + Unpin>(tls: &mut T) {
    send_data_indication(tls, initial_bitmap_update_pdu()).await;
}

pub(super) fn make_enhanced_redirect_pdu(target: &str) -> Vec<u8> {
    let mut address = Vec::new();
    for unit in target.encode_utf16().chain(std::iter::once(0)) {
        address.extend_from_slice(&unit.to_le_bytes());
    }

    let mut redirect = Vec::with_capacity(16 + address.len());
    redirect.extend_from_slice(&0x0400_u16.to_le_bytes()); // SEC_REDIRECTION_PKT
    redirect.extend_from_slice(&0_u16.to_le_bytes()); // patched length
    redirect.extend_from_slice(&1_u32.to_le_bytes()); // session ID
    redirect.extend_from_slice(&0x0000_0001_u32.to_le_bytes()); // LB_TARGET_NET_ADDRESS
    redirect.extend_from_slice(&(address.len() as u32).to_le_bytes());
    redirect.extend_from_slice(&address);
    let redirect_len = u16::try_from(redirect.len()).expect("small redirect fixture");
    redirect[2..4].copy_from_slice(&redirect_len.to_le_bytes());

    let mut share = Vec::with_capacity(6 + redirect.len() + 3);
    share.extend_from_slice(&0_u16.to_le_bytes()); // patched ShareControl totalLength
    share.extend_from_slice(&0x001a_u16.to_le_bytes()); // version 1 | PDUTYPE_SERVER_REDIR_PKT
    share.extend_from_slice(&USER_CHANNEL_ID.to_le_bytes());
    share.extend_from_slice(&[0x5f, 0x59]); // ignored enhanced-security pad2
    share.extend_from_slice(&redirect);
    share.push(0); // optional pad1
    let share_len = u16::try_from(share.len()).expect("small share-control fixture");
    share[..2].copy_from_slice(&share_len.to_le_bytes());

    encode_vec(&X224(mcs::SendDataIndication {
        initiator_id: USER_CHANNEL_ID,
        channel_id: IO_CHANNEL_ID,
        user_data: Cow::Owned(share),
    }))
    .expect("encode TLS-protected MCS Server Redirection PDU")
}

pub(super) async fn run_active_peer(
    listener: Arc<TcpListener>,
    initial_accepts: Arc<AtomicUsize>,
    initial_accept_timeout: Duration,
    inject_redirect: oneshot::Receiver<()>,
    progress: watch::Sender<Option<PeerStep>>,
) -> ActivePeerReport {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let mut steps = Vec::new();
    let (mut tcp, initial_peer) = accept_initial_connection(&listener, initial_accept_timeout)
        .await
        .expect("accept initial approved RDP endpoint");
    initial_accepts.fetch_add(1, Ordering::SeqCst);
    assert!(
        initial_peer.ip().is_loopback(),
        "client uses local test fixture"
    );
    let connection_request = read_tpkt_bounded(&mut tcp, "X.224 Connection Request").await;
    assert_eq!(connection_request[5], 0xe0, "X.224 Connection Request");
    record_step(&mut steps, &progress, PeerStep::X224Negotiation);
    // X.224 ConnectionConfirm selecting PROTOCOL_SSL.
    timeout(
        PEER_STEP_TIMEOUT,
        tcp.write_all(&[
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x08,
            0x00, 0x01, 0x00, 0x00, 0x00,
        ]),
    )
    .await
    .expect("X.224 response is bounded")
    .expect("send X.224 TLS selection");

    let certificate =
        CertificateDer::from(include_bytes!("redirect_peer/server-cert.der").to_vec());
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("redirect_peer/server-key.pk8.der").to_vec(),
    ));
    let tls_config = rustls::ServerConfig::builder_with_provider(Arc::new(super::ring_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports default TLS protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![certificate], private_key)
        .expect("load disposable test TLS identity");
    let mut tls = timeout(
        PEER_STEP_TIMEOUT,
        TlsAcceptor::from(Arc::new(tls_config)).accept(tcp),
    )
    .await
    .expect("TLS handshake is bounded")
    .expect("complete TLS handshake");
    record_step(&mut steps, &progress, PeerStep::Tls);

    let initial_packet = read_tpkt_bounded(&mut tls, "MCS Connect Initial").await;
    let x224_payload = decode::<X224<X224Data<'_>>>(&initial_packet)
        .expect("decode X.224 MCS Connect Initial wrapper")
        .0;
    let connect_initial = decode::<mcs::ConnectInitial>(x224_payload.data.as_ref())
        .expect("decode client's MCS Connect Initial");
    record_step(&mut steps, &progress, PeerStep::McsConnectInitial);
    let client_channels = connect_initial
        .conference_create_request
        .gcc_blocks()
        .channel_names()
        .unwrap_or_default();
    let static_channel_ids = (0..client_channels.len())
        .map(|index| IO_CHANNEL_ID + 1 + u16::try_from(index).expect("bounded channel index"))
        .collect::<Vec<_>>();

    let response_gcc = ServerGccBlocks {
        core: ServerCoreData {
            version: RdpVersion::V5_PLUS,
            optional_data: ServerCoreOptionalData {
                client_requested_protocols: Some(SecurityProtocol::SSL),
                early_capability_flags: None,
            },
        },
        network: ServerNetworkData {
            channel_ids: static_channel_ids.clone(),
            io_channel: IO_CHANNEL_ID,
        },
        security: ServerSecurityData::no_security(),
        message_channel: None,
        multi_transport_channel: None,
    };
    let response_gcc =
        ironrdp_pdu::gcc::ConferenceCreateResponse::new(USER_CHANNEL_ID, response_gcc)
            .expect("valid GCC Conference Create Response");
    let connect_response = mcs::ConnectResponse {
        conference_create_response: response_gcc,
        called_connect_id: 0,
        domain_parameters: mcs::DomainParameters::target(),
    };
    let connect_response =
        encode_vec(&connect_response).expect("encode MCS Connect Response BER body");
    send_encoded(
        &mut tls,
        &X224(X224Data {
            data: Cow::Owned(connect_response),
        }),
    )
    .await;

    let erect = read_tpkt_bounded(&mut tls, "Erect Domain Request").await;
    assert!(matches!(
        decode_mcs(&erect),
        McsMessage::ErectDomainRequest(_)
    ));
    record_step(&mut steps, &progress, PeerStep::ErectDomain);
    let attach = read_tpkt_bounded(&mut tls, "Attach User Request").await;
    assert!(matches!(
        decode_mcs(&attach),
        McsMessage::AttachUserRequest(_)
    ));
    record_step(&mut steps, &progress, PeerStep::AttachUser);
    send_encoded(
        &mut tls,
        &X224(mcs::AttachUserConfirm {
            result: 0,
            initiator_id: USER_CHANNEL_ID,
        }),
    )
    .await;

    let expected_join_count = static_channel_ids.len() + 2; // user + I/O + static channels
    let mut joined = std::collections::BTreeSet::new();
    while joined.len() < expected_join_count {
        let join_packet = read_tpkt_bounded(&mut tls, "Channel Join Request").await;
        let join = match decode_mcs(&join_packet) {
            McsMessage::ChannelJoinRequest(join) => join,
            other => panic!("expected MCS ChannelJoinRequest, got {other:?}"),
        };
        assert_eq!(join.initiator_id, USER_CHANNEL_ID);
        assert!(
            joined.insert(join.channel_id),
            "client requested a channel twice"
        );
        assert!(
            join.channel_id == USER_CHANNEL_ID
                || join.channel_id == IO_CHANNEL_ID
                || static_channel_ids.contains(&join.channel_id),
            "client requested an unadvertised channel {}",
            join.channel_id
        );
        send_encoded(
            &mut tls,
            &X224(mcs::ChannelJoinConfirm {
                result: 0,
                initiator_id: USER_CHANNEL_ID,
                requested_channel_id: join.channel_id,
                channel_id: join.channel_id,
            }),
        )
        .await;
    }
    record_step(&mut steps, &progress, PeerStep::ChannelJoins(joined.len()));

    let client_info = read_tpkt_bounded(&mut tls, "Client Info SendDataRequest").await;
    let client_info = decode_send_data_request(&client_info);
    assert_eq!(client_info.initiator_id, USER_CHANNEL_ID);
    assert_eq!(client_info.channel_id, IO_CHANNEL_ID);
    record_step(&mut steps, &progress, PeerStep::ClientInfo);

    send_license_request(&mut tls).await;
    record_step(&mut steps, &progress, PeerStep::LicenseRequest);
    let new_license = read_tpkt_bounded(&mut tls, "Client New License Request").await;
    let new_license = decode_send_data_request(&new_license);
    assert_eq!(new_license.initiator_id, USER_CHANNEL_ID);
    assert_eq!(new_license.channel_id, IO_CHANNEL_ID);
    let decoded_license = decode::<LicensePdu>(new_license.user_data.as_ref())
        .expect("decode client's New License Request");
    assert!(matches!(
        decoded_license,
        LicensePdu::ClientNewLicenseRequest(_)
    ));
    record_step(&mut steps, &progress, PeerStep::ClientNewLicenseRequest);
    send_valid_client_license(&mut tls).await;
    record_step(&mut steps, &progress, PeerStep::LicensingComplete);

    let capabilities = vec![
        CapabilitySet::General(General::default()),
        CapabilitySet::Bitmap(Bitmap {
            pref_bits_per_pix: 32,
            desktop_width: 800,
            desktop_height: 600,
            desktop_resize_flag: true,
            drawing_flags: BitmapDrawingFlags::empty(),
        }),
    ];
    send_share_control(
        &mut tls,
        ShareControlPdu::ServerDemandActive(ServerDemandActive {
            pdu: DemandActive {
                source_descriptor: "ConMan test peer".to_owned(),
                capability_sets: capabilities,
            },
        }),
    )
    .await;

    let confirm_active = read_tpkt_bounded(&mut tls, "Client Confirm Active").await;
    let confirm_active = decode_send_data_request(&confirm_active);
    let confirm_active = decode::<ShareControlHeader>(confirm_active.user_data.as_ref())
        .expect("decode Client Confirm Active")
        .share_control_pdu;
    assert!(matches!(
        confirm_active,
        ShareControlPdu::ClientConfirmActive(_)
    ));
    record_step(&mut steps, &progress, PeerStep::ClientConfirmActive);

    // IronRDP sends the four finalization requests in order before waiting for
    // the matching server responses. Check each request's decoded PDU type.
    for (index, expected) in [
        ironrdp_pdu::rdp::headers::ShareDataPduType::Synchronize,
        ironrdp_pdu::rdp::headers::ShareDataPduType::Control,
        ironrdp_pdu::rdp::headers::ShareDataPduType::Control,
        ironrdp_pdu::rdp::headers::ShareDataPduType::FontList,
    ]
    .into_iter()
    .enumerate()
    {
        let packet = read_tpkt_bounded(&mut tls, "Client finalization request").await;
        let request = decode_send_data_request(&packet);
        let control = decode::<ShareControlHeader>(request.user_data.as_ref())
            .expect("decode client finalization Share Control header");
        let ShareControlPdu::Data(data) = control.share_control_pdu else {
            panic!("expected Share Data finalization PDU");
        };
        assert_eq!(data.share_data_pdu.share_header_type(), expected);
        record_step(
            &mut steps,
            &progress,
            PeerStep::ClientFinalization(index + 1),
        );
    }

    send_share_data(
        &mut tls,
        ShareDataPdu::Synchronize(SynchronizePdu {
            target_user_id: USER_CHANNEL_ID,
        }),
    )
    .await;
    send_share_data(
        &mut tls,
        ShareDataPdu::Control(ControlPdu {
            action: ControlAction::Cooperate,
            grant_id: 0,
            control_id: 0,
        }),
    )
    .await;
    send_share_data(
        &mut tls,
        ShareDataPdu::Control(ControlPdu {
            action: ControlAction::GrantedControl,
            grant_id: USER_CHANNEL_ID,
            control_id: ironrdp_pdu::rdp::capability_sets::SERVER_CHANNEL_ID.into(),
        }),
    )
    .await;
    send_share_data(&mut tls, ShareDataPdu::FontMap(FontPdu::default())).await;

    // A status-only Connected session has no drawable surface yet, so the
    // browser correctly suppresses pointer input. Publish one bounded,
    // valid pixel before the fixture waits for that input.
    send_initial_bitmap_update(&mut tls).await;

    // Notify the supervisor after activation. The client must still admit and
    // send a real mouse event before the peer can send the redirect.
    record_step(&mut steps, &progress, PeerStep::Connected);
    timeout(PEER_STEP_TIMEOUT, inject_redirect)
        .await
        .expect("test must observe the connected status and submit active input")
        .expect("connected-status signal");

    let mut fast_path_prefix = [0_u8; 2];
    timeout(PEER_STEP_TIMEOUT, tls.read_exact(&mut fast_path_prefix))
        .await
        .expect("active input read is bounded")
        .expect("read Fast-Path input after Connected");
    let mut extended_length = None;
    let packet_len = if fast_path_prefix[1] & 0x80 == 0 {
        usize::from(fast_path_prefix[1])
    } else {
        let mut length_tail = [0_u8; 1];
        timeout(PEER_STEP_TIMEOUT, tls.read_exact(&mut length_tail))
            .await
            .expect("extended active input length read is bounded")
            .expect("read extended Fast-Path length");
        extended_length = Some(length_tail[0]);
        (usize::from(fast_path_prefix[1] & 0x7f) << 8) | usize::from(length_tail[0])
    };
    assert!(
        (3..=256).contains(&packet_len),
        "bounded Fast-Path input packet"
    );
    let mut active_input = Vec::with_capacity(packet_len);
    active_input.extend_from_slice(&fast_path_prefix);
    if packet_len > 2 {
        active_input.resize(packet_len, 0);
        let offset = if fast_path_prefix[1] & 0x80 == 0 {
            2
        } else {
            3
        };
        if let Some(length_tail) = extended_length {
            active_input[2] = length_tail;
        }
        timeout(
            PEER_STEP_TIMEOUT,
            tls.read_exact(&mut active_input[offset..]),
        )
        .await
        .expect("active input body read is bounded")
        .expect("read Fast-Path event body");
    }
    let decoded_input = decode::<ironrdp_pdu::input::fast_path::FastPathInput>(&active_input)
        .expect("decode active Fast-Path input");
    assert!(
        decoded_input.input_events().iter().any(|event| matches!(
            event,
            ironrdp_pdu::input::fast_path::FastPathInputEvent::MouseEvent(_)
        )),
        "active input contains the admitted mouse event"
    );
    record_step(&mut steps, &progress, PeerStep::ActiveInput);

    timeout(
        PEER_STEP_TIMEOUT,
        tls.write_all(&make_enhanced_redirect_pdu(REDIRECT_CANARY)),
    )
    .await
    .expect("redirect delivery is bounded")
    .expect("send valid TLS-protected active-session redirect");
    record_step(&mut steps, &progress, PeerStep::RedirectSent);

    let mut client_closed = [0_u8; 256];
    timeout(PEER_STEP_TIMEOUT, async {
        tokio::select! {
            accepted = listener.accept() => {
                let _ = accepted.expect("original listener remains healthy");
                initial_accepts.fetch_add(1, Ordering::SeqCst);
                panic!("client dialed the original approved endpoint more than once");
            }
            result = tls.read(&mut client_closed) => match result {
                Ok(0) => (),
                Ok(_) => panic!("client sent unexpected application data after redirect"),
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => (),
                Err(error) => panic!("client TLS close failed after redirect: {error}"),
            }
        }
    })
    .await
    .expect("client must close after rejecting redirect, without redialing original endpoint");
    ActivePeerReport {
        steps,
        channel_joins: joined.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn delayed_initial_connection_is_accepted_within_custom_deadline() {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let address = listener.local_addr().unwrap();
        let waiting_listener = Arc::clone(&listener);
        let waiting = tokio::spawn(async move {
            accept_initial_connection(&waiting_listener, Duration::from_millis(250)).await
        });

        tokio::time::sleep(Duration::from_millis(60)).await;
        let client = TcpStream::connect(address).await.unwrap();
        let (accepted, peer_address) = waiting.await.unwrap().unwrap();
        assert_eq!(peer_address, client.local_addr().unwrap());
        drop((accepted, client));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn initial_accept_deadline_remains_bounded() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let result = timeout(
            Duration::from_secs(1),
            accept_initial_connection(&listener, Duration::from_millis(20)),
        )
        .await
        .expect("short initial accept deadline terminates the wait");
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }
}
