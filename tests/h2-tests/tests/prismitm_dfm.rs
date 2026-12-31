// PRISMITM-DFM: offline regression suite for W3A #18 (P08):
// 1. Connection-level WINDOW_UPDATE lower-bound removal (<32,767) and 16 MiB OOM hard cap.
// 2. Full-stream `ext::OrderedHeaders` RX/TX codec (interleaved duplicates, CONTINUATION,
//    sensitive/never-indexed values, response symmetry, empty/fallback contracts, RFC 9113 checks).
// 3. Independent two-case `ENABLE_PUSH` wire fixture (omitted vs explicit false).

use h2::ext::OrderedHeaders;
use h2::frame::{PseudoId, PseudoOrder};
use h2_support::prelude::*;
use http::header::{HeaderName, HeaderValue};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const DEFAULT_CONN_WINDOW: u32 = 65_535;
const MAX_CONN_WINDOW: u32 = 16 * 1024 * 1024;
const MAX_INITIAL_CONN_DELTA: u32 = MAX_CONN_WINDOW - DEFAULT_CONN_WINDOW; // 16,711,681
const RFC_MAX_WINDOW: u32 = (1 << 31) - 1;

const FRAME_HEADERS: u8 = 0x01;
const FRAME_SETTINGS: u8 = 0x04;
const FRAME_WINDOW_UPDATE: u8 = 0x08;
const FRAME_CONTINUATION: u8 = 0x09;

#[derive(Debug, Clone)]
struct RawFrame {
    kind: u8,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

/// Transparent AsyncRead/AsyncWrite wrapper that records every written wire byte.
struct TapIo {
    inner: DuplexStream,
    written: Arc<Mutex<Vec<u8>>>,
}

impl TapIo {
    fn new(inner: DuplexStream) -> (Self, Arc<Mutex<Vec<u8>>>) {
        let written = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner,
                written: written.clone(),
            },
            written,
        )
    }
}

impl AsyncRead for TapIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TapIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            self.written.lock().unwrap().extend_from_slice(&buf[..*n]);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn parse_client_frames(wire: &[u8]) -> Vec<RawFrame> {
    assert!(
        wire.starts_with(H2_PREFACE),
        "client wire missing HTTP/2 preface"
    );
    parse_frames(&wire[H2_PREFACE.len()..])
}

fn parse_frames(mut bytes: &[u8]) -> Vec<RawFrame> {
    let mut frames = Vec::new();
    while bytes.len() >= 9 {
        let len = ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize);
        let kind = bytes[3];
        let flags = bytes[4];
        let stream_id = u32::from_be_bytes([bytes[5] & 0x7f, bytes[6], bytes[7], bytes[8]]);
        assert!(
            bytes.len() >= 9 + len,
            "truncated frame: need {}, have {}",
            9 + len,
            bytes.len()
        );
        let payload = bytes[9..9 + len].to_vec();
        frames.push(RawFrame {
            kind,
            flags,
            stream_id,
            payload,
        });
        bytes = &bytes[9 + len..];
    }
    assert!(bytes.is_empty(), "trailing partial frame header bytes");
    frames
}

fn conn_window_updates(frames: &[RawFrame]) -> Vec<u32> {
    frames
        .iter()
        .filter(|f| f.kind == FRAME_WINDOW_UPDATE && f.stream_id == 0)
        .map(|f| {
            assert_eq!(f.payload.len(), 4);
            u32::from_be_bytes([
                f.payload[0] & 0x7f,
                f.payload[1],
                f.payload[2],
                f.payload[3],
            ])
        })
        .collect()
}

fn hdr(name: &'static str, value: &str) -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_static(name),
        HeaderValue::from_str(value).unwrap(),
    )
}

fn sensitive_hdr(name: &'static str, value: &str) -> (HeaderName, HeaderValue) {
    let mut val = HeaderValue::from_str(value).unwrap();
    val.set_sensitive(true);
    (HeaderName::from_static(name), val)
}

fn header_pairs_as_strings(ordered: &OrderedHeaders) -> Vec<(String, String, bool)> {
    ordered
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                v.to_str().unwrap().to_string(),
                v.is_sensitive(),
            )
        })
        .collect()
}

// ============================================================================
// 1. Connection-level WINDOW_UPDATE lower-bound removal & 16 MiB OOM hard cap
// ============================================================================

#[tokio::test]
async fn client_initial_connection_window_boundaries_and_16mib_cap() {
    h2_support::trace_init!();

    // (target_window, expected_initial_window_update_delta)
    let cases: &[(u32, Option<u32>)] = &[
        (32_768, None),
        (DEFAULT_CONN_WINDOW, None),                  // delta = 0
        (DEFAULT_CONN_WINDOW + 1, Some(1)),           // delta = 1 (< 32,767)
        (DEFAULT_CONN_WINDOW + 100, Some(100)),       // delta = 100 (< 32,767)
        (DEFAULT_CONN_WINDOW + 32_766, Some(32_766)), // just below old 50% floor
        (DEFAULT_CONN_WINDOW + 32_767, Some(32_767)), // old 50% floor
        (DEFAULT_CONN_WINDOW + 32_768, Some(32_768)), // just above old 50% floor
        (MAX_CONN_WINDOW - 1, Some(MAX_INITIAL_CONN_DELTA - 1)), // 16 MiB - 1
        (MAX_CONN_WINDOW, Some(MAX_INITIAL_CONN_DELTA)), // exact 16 MiB
        (MAX_CONN_WINDOW + 1, Some(MAX_INITIAL_CONN_DELTA)), // 16 MiB + 1 -> clamped
        (RFC_MAX_WINDOW, Some(MAX_INITIAL_CONN_DELTA)), // 2^31 - 1 -> clamped
        (u32::MAX, Some(MAX_INITIAL_CONN_DELTA)),     // u32::MAX -> clamped
    ];

    for &(target, expected_delta) in cases {
        let (client_duplex, server_duplex) = tokio::io::duplex(64 * 1024);
        let (client_io, client_wire) = TapIo::new(client_duplex);

        let server_task = tokio::spawn(async move {
            let mut conn = server::handshake(server_duplex).await.unwrap();
            {
                let (req, mut respond) = conn.accept().await.unwrap().unwrap();
                assert_eq!(req.uri().path(), "/win-check");
                let resp = Response::builder().status(200).body(()).unwrap();
                respond.send_response(resp, true).unwrap();
            }
            assert!(conn.accept().await.is_none());
        });

        let (mut send_req, conn) = client::Builder::new()
            .initial_connection_window_size(target)
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move { conn.await.unwrap() });

        let req = Request::get("https://example.com/win-check")
            .body(())
            .unwrap();
        let (resp_fut, send_stream) = send_req.send_request(req, true).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), 200);
        drop(resp);
        drop(send_stream);
        drop(send_req);

        conn_task.await.unwrap();
        server_task.await.unwrap();

        let frames = parse_client_frames(&client_wire.lock().unwrap());
        let updates = conn_window_updates(&frames);
        match expected_delta {
            None => assert!(
                updates.is_empty(),
                "target={}: expected no conn WINDOW_UPDATE, got {:?}",
                target,
                updates
            ),
            Some(delta) => assert_eq!(
                updates,
                vec![delta],
                "target={}: expected exact conn WINDOW_UPDATE({}), got {:?}",
                target,
                delta,
                updates
            ),
        }
    }
}

#[tokio::test]
async fn runtime_set_target_window_size_emits_sub_threshold_and_enforces_16mib_cap() {
    h2_support::trace_init!();

    // Client runtime increments separated by real per-stream request/response progress barriers:
    // +1, +32,765 (total +32,766), +over-cap (clamped to 16 MiB), +u32::MAX (no-op).
    let (io, mut srv) = mock::new();
    let srv_task = async move {
        let settings = srv.assert_client_handshake().await;
        assert_default_settings!(settings);

        srv.recv_frame(frames::window_update(0, 1)).await;
        srv.recv_frame(
            frames::headers(1)
                .request("GET", "https://example.com/runtime-step-1")
                .eos(),
        )
        .await;
        srv.send_frame(frames::headers(1).response(200).eos()).await;

        srv.recv_frame(frames::window_update(0, 32_765)).await;
        srv.recv_frame(
            frames::headers(3)
                .request("GET", "https://example.com/runtime-step-2")
                .eos(),
        )
        .await;
        srv.send_frame(frames::headers(3).response(200).eos()).await;

        srv.recv_frame(frames::window_update(
            0,
            MAX_CONN_WINDOW - (DEFAULT_CONN_WINDOW + 32_766),
        ))
        .await;
        srv.recv_frame(
            frames::headers(5)
                .request("GET", "https://example.com/runtime-step-3")
                .eos(),
        )
        .await;
        srv.send_frame(frames::headers(5).response(200).eos()).await;

        // Already at 16 MiB ceiling: stream 7 must arrive directly with NO preceding WINDOW_UPDATE.
        srv.recv_frame(
            frames::headers(7)
                .request("GET", "https://example.com/runtime-step-4")
                .eos(),
        )
        .await;
        srv.send_frame(frames::headers(7).response(200).eos()).await;
    };

    let client_task = async move {
        let (mut client, mut conn) = client::handshake(io).await.unwrap();

        let steps = [
            (
                DEFAULT_CONN_WINDOW + 1,
                "https://example.com/runtime-step-1",
            ),
            (
                DEFAULT_CONN_WINDOW + 32_766,
                "https://example.com/runtime-step-2",
            ),
            (MAX_CONN_WINDOW + 999, "https://example.com/runtime-step-3"),
            (u32::MAX, "https://example.com/runtime-step-4"),
        ];

        for (target, uri) in steps {
            conn.set_target_window_size(target);
            let req = Request::get(uri).body(()).unwrap();
            let (resp, send_stream) = client.send_request(req, true).unwrap();
            let resp = conn.drive(resp).await.unwrap();
            assert_eq!(resp.status(), 200);
            drop(resp);
            drop(send_stream);
        }

        drop(client);
        conn.await.unwrap();
    };

    join(srv_task, client_task).await;

    // Server initial & runtime increments: initial delta = 100 (< 32,767), runtime clamp at 16 MiB,
    // followed by a no-op u32::MAX update verified by a second barrier stream.
    let (io, mut cli) = mock::new();
    let cli_task = async move {
        let settings = cli.assert_server_handshake().await;
        assert_default_settings!(settings);
        cli.recv_frame(frames::window_update(0, 100)).await;
        cli.send_frame(
            frames::headers(1)
                .request("GET", "https://example.com/srv-win-1")
                .eos(),
        )
        .await;
        cli.recv_frame(frames::window_update(
            0,
            MAX_CONN_WINDOW - (DEFAULT_CONN_WINDOW + 100),
        ))
        .await;
        cli.recv_frame(frames::headers(1).response(200).eos()).await;

        cli.send_frame(
            frames::headers(3)
                .request("GET", "https://example.com/srv-win-2")
                .eos(),
        )
        .await;
        // Already at 16 MiB ceiling: response on stream 3 must arrive with NO extra WINDOW_UPDATE.
        cli.recv_frame(frames::headers(3).response(200).eos()).await;
    };

    let srv_task = async move {
        let mut srv = server::Builder::new()
            .initial_connection_window_size(DEFAULT_CONN_WINDOW + 100)
            .handshake::<_, Bytes>(io)
            .await
            .unwrap();
        {
            let (_req, mut respond) = srv.accept().await.unwrap().unwrap();
            srv.set_target_window_size(RFC_MAX_WINDOW);
            respond
                .send_response(Response::builder().status(200).body(()).unwrap(), true)
                .unwrap();
        }
        {
            let (_req, mut respond) = srv.accept().await.unwrap().unwrap();
            srv.set_target_window_size(u32::MAX);
            respond
                .send_response(Response::builder().status(200).body(()).unwrap(), true)
                .unwrap();
        }
        assert!(srv.accept().await.is_none());
    };

    join(cli_task, srv_task).await;
}

#[tokio::test]
async fn steady_state_data_flow_control_coalescing_preserved_after_small_target_update() {
    h2_support::trace_init!();

    let payload = vec![0x42u8; 16_384];
    let (io, mut srv) = mock::new();

    let srv_task = async move {
        let settings = srv.assert_client_handshake().await;
        assert_default_settings!(settings);
        // Small explicit target delta = 1 must emit immediately (total conn window = 65,536).
        srv.recv_frame(frames::window_update(0, 1)).await;
        srv.recv_frame(
            frames::headers(1)
                .request("GET", "https://example.com/coalesce")
                .eos(),
        )
        .await;
        srv.send_frame(frames::headers(1).response(200)).await;
        // 3 * 16,384 = 49,152 bytes received -> peer-visible conn window = 16,384 (50% threshold = 8,192),
        // stream 1 peer-visible window = 16,383 (50% threshold = 8,191).
        srv.send_frame(frames::data(1, &payload[..])).await;
        srv.send_frame(frames::data(1, &payload[..])).await;
        srv.send_frame(frames::data(1, &payload[..])).await;

        // Barrier 1: after first release_capacity(4,096) (< 8,192 conn threshold and < 8,191 stream threshold),
        // stream 3 HEADERS MUST arrive directly with NO preceding connection or stream WINDOW_UPDATE.
        // Because `recv.buffer_pending` runs strictly before `send.buffer_pending` in `Streams::poll_complete`,
        // any leaked `force_conn_window_update = true` would emit WINDOW_UPDATE(0, 4_096) before HEADERS(3).
        srv.recv_frame(
            frames::headers(3)
                .request("GET", "https://example.com/barrier-1")
                .eos(),
        )
        .await;
        srv.send_frame(frames::headers(3).response(200).eos()).await;

        // Barrier 2: after second release_capacity(4,096) (cumulative 8,192 >= 8,192 conn & >= 8,191 stream),
        // exactly one WINDOW_UPDATE(0, 8_192) and one WINDOW_UPDATE(1, 8_192) precede stream 5 HEADERS.
        srv.recv_frame(frames::window_update(0, 8_192)).await;
        srv.recv_frame(frames::window_update(1, 8_192)).await;
        srv.recv_frame(
            frames::headers(5)
                .request("GET", "https://example.com/barrier-2")
                .eos(),
        )
        .await;
        srv.send_frame(frames::headers(5).response(200).eos()).await;

        srv.send_frame(frames::data(1, &payload[..]).eos()).await;
    };

    let client_task = async move {
        let (mut client, conn) = client::Builder::new()
            .initial_connection_window_size(DEFAULT_CONN_WINDOW + 1)
            .handshake::<_, Bytes>(io)
            .await
            .unwrap();
        let req = Request::get("https://example.com/coalesce")
            .body(())
            .unwrap();
        let (resp_fut, _send_stream_1) = client.send_request(req, true).unwrap();

        let drive_req = async move {
            let resp = resp_fut.await.unwrap();
            let mut body = resp.into_body();
            let c1 = body.data().await.unwrap().unwrap();
            let c2 = body.data().await.unwrap().unwrap();
            let c3 = body.data().await.unwrap().unwrap();
            assert_eq!(c1.len() + c2.len() + c3.len(), 16_384 * 3);

            // Step 1: release strictly below current 50% threshold (4,096 < 8,192) and cross real stream barrier.
            body.flow_control().release_capacity(4_096).unwrap();
            let mut client = client.ready().await.unwrap();
            let (b1_fut, b1_stream) = client
                .send_request(
                    Request::get("https://example.com/barrier-1")
                        .body(())
                        .unwrap(),
                    true,
                )
                .unwrap();
            let b1_resp = b1_fut.await.unwrap();
            assert_eq!(b1_resp.status(), 200);
            drop((b1_resp, b1_stream));

            // Step 2: release another 4,096 (cumulative 8,192 >= 8,192) and cross real stream barrier.
            body.flow_control().release_capacity(4_096).unwrap();
            let mut client = client.ready().await.unwrap();
            let (b2_fut, b2_stream) = client
                .send_request(
                    Request::get("https://example.com/barrier-2")
                        .body(())
                        .unwrap(),
                    true,
                )
                .unwrap();
            let b2_resp = b2_fut.await.unwrap();
            assert_eq!(b2_resp.status(), 200);
            drop((b2_resp, b2_stream));

            let c4 = body.data().await.unwrap().unwrap();
            assert_eq!(c4.len(), 16_384);
            assert!(body.data().await.is_none());
            drop(client);
        };

        join(async move { conn.await.unwrap() }, drive_req).await;
    };

    join(srv_task, client_task).await;
}

#[tokio::test]
async fn same_connection_window_clamp_oversized_headers_431_and_control_streams_succeed() {
    h2_support::trace_init!();

    let (client_duplex, server_duplex) = tokio::io::duplex(256 * 1024);
    let (client_io, client_wire) = TapIo::new(client_duplex);

    // Stream 1: oversized EOS request (> server max_header_list_size = 1024) -> 431 protection.
    let oversized_req_headers = vec![
        hdr("x-oversized-1", &"A".repeat(400)),
        hdr("x-oversized-2", &"B".repeat(400)),
        hdr("x-oversized-3", &"C".repeat(400)),
    ];

    // Stream 3: concurrent in-budget control stream with interleaved duplicate & sensitive headers -> 200.
    let s3_req_headers = vec![
        hdr("x-a", "s3-1"),
        hdr("x-b", "s3-mid"),
        hdr("x-a", "s3-2"),
        sensitive_hdr("authorization", "Bearer secret-s3"),
        hdr("x-z", "s3-tail"),
    ];

    // Stream 5: subsequent reused stream after 431 protection -> 200.
    let s5_req_headers = vec![
        hdr("x-reused", "s5-head"),
        hdr("x-k", "s5-1"),
        hdr("x-m", "s5-mid"),
        hdr("x-k", "s5-2"),
    ];

    let resp_headers_for = |tag: &str| {
        vec![
            hdr("x-resp-a", &format!("{tag}-1")),
            hdr("x-resp-b", &format!("{tag}-mid")),
            hdr("x-resp-a", &format!("{tag}-2")),
            sensitive_hdr("set-cookie", &format!("sid={tag}; HttpOnly")),
        ]
    };

    let expected_s3_req = header_pairs_as_strings(&OrderedHeaders::new(s3_req_headers.clone()));
    let expected_s5_req = header_pairs_as_strings(&OrderedHeaders::new(s5_req_headers.clone()));

    let server_task = tokio::spawn(async move {
        let mut conn = server::Builder::new()
            .max_header_list_size(1024)
            .handshake::<_, Bytes>(server_duplex)
            .await
            .unwrap();
        let mut seen = Vec::new();
        while let Some(res) = conn.accept().await {
            let (req, mut respond) = res.unwrap();
            let stream_id = respond.stream_id().as_u32();
            let path = req.uri().path().to_string();
            let rx_ordered = req
                .extensions()
                .get::<OrderedHeaders>()
                .expect("server RX must attach OrderedHeaders on surviving control streams")
                .clone();
            seen.push((
                stream_id,
                path.clone(),
                header_pairs_as_strings(&rx_ordered),
            ));

            let mut resp = Response::builder().status(200).body(()).unwrap();
            resp.extensions_mut()
                .insert(OrderedHeaders::new(resp_headers_for(&path)));
            respond.send_response(resp, true).unwrap();
        }
        seen
    });

    // Exceed 16 MiB connection target on the exact same connection to verify 16,711,681 clamp jointly.
    let (mut client, conn) = client::Builder::new()
        .initial_connection_window_size(u32::MAX)
        .handshake::<_, Bytes>(client_io)
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move { conn.await.unwrap() });

    let build_req = |path: &str, ordered: Vec<(HeaderName, HeaderValue)>| {
        let mut req = Request::get(format!("https://example.com{path}"))
            .body(())
            .unwrap();
        req.extensions_mut().insert(OrderedHeaders::new(ordered));
        req
    };

    // Submit stream 1 (oversized EOS -> 431) and stream 3 (in-budget -> 200) concurrently on same conn.
    let (f1, s1) = client
        .send_request(build_req("/oversized", oversized_req_headers), true)
        .unwrap();
    let (f3, s3) = client
        .send_request(build_req("/control-3", s3_req_headers), true)
        .unwrap();
    assert_eq!(s1.stream_id().as_u32(), 1);
    assert_eq!(s3.stream_id().as_u32(), 3);
    drop((s1, s3));

    let (r1, r3) = tokio::join!(f1, f3);
    let r1 = r1.unwrap();
    assert_eq!(
        r1.status(),
        431,
        "stream 1 exceeding server max_header_list_size must receive 431"
    );
    drop(r1);

    let r3 = r3.unwrap();
    assert_eq!(r3.status(), 200);
    assert_eq!(
        header_pairs_as_strings(r3.extensions().get::<OrderedHeaders>().unwrap()),
        header_pairs_as_strings(&OrderedHeaders::new(resp_headers_for("/control-3")))
    );
    drop(r3);

    // Subsequent reused stream 5 on the same connection after 431 protection must also succeed.
    let (f5, s5) = client
        .send_request(build_req("/control-5", s5_req_headers), true)
        .unwrap();
    assert_eq!(s5.stream_id().as_u32(), 5);
    drop(s5);

    let r5 = f5.await.unwrap();
    assert_eq!(r5.status(), 200);
    assert_eq!(
        header_pairs_as_strings(r5.extensions().get::<OrderedHeaders>().unwrap()),
        header_pairs_as_strings(&OrderedHeaders::new(resp_headers_for("/control-5")))
    );
    drop(r5);

    drop(client);
    conn_task.await.unwrap();
    let seen = server_task.await.unwrap();

    // Stream 1 was intercepted by 431 protection; only streams 3 and 5 reached server accept().
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0], (3, "/control-3".to_string(), expected_s3_req));
    assert_eq!(seen[1], (5, "/control-5".to_string(), expected_s5_req));

    // Verify wire frames on this exact connection: clamped WINDOW_UPDATE(0, 16_711_681) and streams [1, 3, 5].
    let frames = parse_client_frames(&client_wire.lock().unwrap());
    assert_eq!(
        conn_window_updates(&frames),
        vec![MAX_INITIAL_CONN_DELTA],
        "over-16 MiB connection target must emit exact clamped WINDOW_UPDATE(0, 16_711_681)"
    );
    let header_streams: Vec<u32> = frames
        .iter()
        .filter(|f| f.kind == FRAME_HEADERS)
        .map(|f| f.stream_id)
        .collect();
    assert_eq!(header_streams, vec![1, 3, 5]);
}

// ============================================================================
// 2. Full-stream OrderedHeaders RX/TX codec & RFC 9113 security invariants
// ============================================================================

#[tokio::test]
async fn ordered_headers_full_stream_concurrent_reused_interleaved_and_response_symmetry() {
    h2_support::trace_init!();

    let (client_duplex, server_duplex) = tokio::io::duplex(256 * 1024);
    let (client_io, client_wire) = TapIo::new(client_duplex);

    let s1_req_headers = vec![
        hdr("x-a", "s1-1"),
        hdr("x-b", "s1-mid"),
        hdr("x-a", "s1-2"),
        hdr("x-dup", "adj-1"),
        hdr("x-dup", "adj-2"),
        sensitive_hdr("authorization", "Bearer secret-s1"),
        hdr("x-z", "tail-1"),
    ];
    let s3_req_headers = vec![
        hdr("x-z", "s3-head"),
        hdr("x-a", "s3-1"),
        hdr("x-c", "s3-mid"),
        hdr("x-a", "s3-2"),
        hdr("x-a", "s3-3"),
    ];
    let s5_req_headers = vec![
        hdr("x-only-5", "first"),
        hdr("x-b", "s5-b1"),
        hdr("x-a", "s5-a"),
        hdr("x-b", "s5-b2"),
    ];
    let s7_req_headers = vec![
        hdr("x-reused", "stream-7"),
        hdr("x-a", "s7-1"),
        hdr("x-b", "s7-2"),
        hdr("x-a", "s7-3"),
    ];

    let expected_req_by_path: Vec<(&str, Vec<(String, String, bool)>)> = vec![
        (
            "/s1",
            header_pairs_as_strings(&OrderedHeaders::new(s1_req_headers.clone())),
        ),
        (
            "/s3",
            header_pairs_as_strings(&OrderedHeaders::new(s3_req_headers.clone())),
        ),
        (
            "/s5",
            header_pairs_as_strings(&OrderedHeaders::new(s5_req_headers.clone())),
        ),
        (
            "/s7",
            header_pairs_as_strings(&OrderedHeaders::new(s7_req_headers.clone())),
        ),
    ];

    let info_headers = vec![
        hdr("link", "</style.css>; rel=preload"),
        hdr("x-hint", "mid"),
        hdr("link", "</app.js>; rel=preload"),
    ];
    let resp_headers_template = |tag: &str| {
        vec![
            hdr("x-resp-a", &format!("{tag}-1")),
            hdr("x-resp-b", &format!("{tag}-mid")),
            hdr("x-resp-a", &format!("{tag}-2")),
            sensitive_hdr("set-cookie", &format!("sid={tag}; HttpOnly")),
        ]
    };

    let expected_info = header_pairs_as_strings(&OrderedHeaders::new(info_headers.clone()));

    let server_task = tokio::spawn(async move {
        let mut conn = server::handshake(server_duplex).await.unwrap();
        let mut seen = Vec::new();
        while let Some(res) = conn.accept().await {
            let (req, mut respond) = res.unwrap();
            let path = req.uri().path().to_string();
            let stream_id = respond.stream_id();
            let rx_ordered = req
                .extensions()
                .get::<OrderedHeaders>()
                .expect("server RX must attach OrderedHeaders")
                .clone();
            seen.push((
                stream_id,
                path.clone(),
                header_pairs_as_strings(&rx_ordered),
            ));

            if path == "/s1" {
                let mut info = Response::builder().status(103).body(()).unwrap();
                info.extensions_mut()
                    .insert(OrderedHeaders::new(info_headers.clone()));
                respond.send_informational(info).unwrap();
            }

            let mut resp = Response::builder().status(200).body(()).unwrap();
            // Insert a decoy header into HeaderMap to prove OrderedHeaders is sole wire source.
            resp.headers_mut()
                .insert("x-decoy-resp", HeaderValue::from_static("must-not-send"));
            resp.extensions_mut()
                .insert(OrderedHeaders::new(resp_headers_template(&path)));
            respond.send_response(resp, true).unwrap();
        }
        seen
    });

    let pseudo_order = PseudoOrder::builder()
        .extend([
            PseudoId::Method,
            PseudoId::Authority,
            PseudoId::Scheme,
            PseudoId::Path,
        ])
        .build();

    let (mut client, conn) = client::Builder::new()
        .headers_pseudo_order(pseudo_order)
        .handshake::<_, Bytes>(client_io)
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move { conn.await.unwrap() });

    let build_req = |path: &str, ordered: Vec<(HeaderName, HeaderValue)>| {
        let mut req = Request::builder()
            .method("GET")
            .uri(format!("https://example.com{path}"))
            // Decoy HeaderMap entry must NOT appear on wire when OrderedHeaders is present.
            .header("x-decoy-req", "must-not-send")
            .body(())
            .unwrap();
        req.extensions_mut().insert(OrderedHeaders::new(ordered));
        req
    };

    // Streams 1, 3, 5 concurrently
    let (mut f1, s1) = client
        .send_request(build_req("/s1", s1_req_headers), true)
        .unwrap();
    let (f3, s3) = client
        .send_request(build_req("/s3", s3_req_headers), true)
        .unwrap();
    let (f5, s5) = client
        .send_request(build_req("/s5", s5_req_headers), true)
        .unwrap();
    assert_eq!(s1.stream_id().as_u32(), 1);
    assert_eq!(s3.stream_id().as_u32(), 3);
    assert_eq!(s5.stream_id().as_u32(), 5);
    drop((s1, s3, s5));

    // Poll 103 Early Hints on stream 1 and verify OrderedHeaders symmetry on informational response
    let info_resp = futures::future::poll_fn(|cx| f1.poll_informational(cx))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(info_resp.status(), 103);
    let rx_info = info_resp
        .extensions()
        .get::<OrderedHeaders>()
        .expect("client RX must attach OrderedHeaders on 1xx response");
    assert_eq!(header_pairs_as_strings(rx_info), expected_info);

    let (r1, r3, r5) = tokio::join!(f1, f3, f5);
    for (tag, resp) in [
        ("/s1", r1.unwrap()),
        ("/s3", r3.unwrap()),
        ("/s5", r5.unwrap()),
    ] {
        assert_eq!(resp.status(), 200);
        assert!(resp.headers().get("x-decoy-resp").is_none());
        let rx_ordered = resp
            .extensions()
            .get::<OrderedHeaders>()
            .expect("client RX must attach OrderedHeaders on response");
        assert_eq!(
            header_pairs_as_strings(rx_ordered),
            header_pairs_as_strings(&OrderedHeaders::new(resp_headers_template(tag)))
        );
    }

    // Subsequent reused stream 7
    let (f7, s7) = client
        .send_request(build_req("/s7", s7_req_headers), true)
        .unwrap();
    assert_eq!(s7.stream_id().as_u32(), 7);
    drop(s7);
    let r7 = f7.await.unwrap();
    assert_eq!(r7.status(), 200);
    let rx_r7 = r7
        .extensions()
        .get::<OrderedHeaders>()
        .expect("client RX must attach OrderedHeaders on stream 7 response");
    assert_eq!(
        header_pairs_as_strings(rx_r7),
        header_pairs_as_strings(&OrderedHeaders::new(resp_headers_template("/s7")))
    );
    drop(r7);

    drop(client);
    conn_task.await.unwrap();
    let seen = server_task.await.unwrap();

    assert_eq!(seen.len(), 4);
    for (idx, (expected_stream_id, (expected_path, expected_hdrs))) in [1u32, 3, 5, 7]
        .iter()
        .copied()
        .zip(expected_req_by_path.into_iter())
        .enumerate()
    {
        assert_eq!(seen[idx].0.as_u32(), expected_stream_id);
        assert_eq!(seen[idx].1, expected_path);
        assert_eq!(seen[idx].2, expected_hdrs);
    }

    // Verify wire frames exist for streams 1, 3, 5, 7 and stream 1's HPACK block
    // starts with the configured pseudo order [:method=GET (0x82), :authority (0x41/0x01), :scheme=https (0x87), :path]
    // and encodes `authorization` with the never-indexed HPACK prefix (0x10..=0x1f).
    let frames = parse_client_frames(&client_wire.lock().unwrap());
    let header_frames: Vec<&RawFrame> = frames.iter().filter(|f| f.kind == FRAME_HEADERS).collect();
    let header_streams: Vec<u32> = header_frames.iter().map(|f| f.stream_id).collect();
    assert_eq!(header_streams, vec![1, 3, 5, 7]);
    // Stream 1 HPACK begins with indexed `:method: GET` (static index 2 -> 0x82).
    assert_eq!(
        header_frames[0].payload[0], 0x82,
        "stream 1 must start with :method=GET (0x82) per headers_pseudo_order"
    );
    // Static index 23 = `authorization` encoded never-indexed (4-bit prefix 0001 -> 0x1f, 0x08).
    assert!(
        header_frames[0]
            .payload
            .windows(2)
            .any(|w| w == [0x1f, 0x08]),
        "sensitive `authorization` must be encoded as HPACK never-indexed (0x1f 0x08) on wire"
    );
}

#[test]
fn ordered_headers_public_api_contract() {
    let pairs = vec![hdr("x-b", "1"), hdr("x-a", "2"), hdr("x-b", "3")];
    let oh = OrderedHeaders::new(pairs.clone());
    assert_eq!(oh.len(), 3);
    assert!(!oh.is_empty());
    assert_eq!(oh.as_slice(), pairs.as_slice());
    assert_eq!(oh.as_ref(), pairs.as_slice());
    assert_eq!(oh.iter().count(), 3);
    assert_eq!((&oh).into_iter().count(), 3);
    assert_eq!(OrderedHeaders::from(pairs.clone()), oh);
    assert_eq!(Vec::from(oh.clone()), pairs);
    assert_eq!(oh.clone().into_inner(), pairs);
    assert_eq!(oh.into_iter().collect::<Vec<_>>(), pairs);
    assert!(OrderedHeaders::default().is_empty());
}

#[tokio::test]
async fn ordered_headers_empty_override_and_absent_headermap_fallback() {
    h2_support::trace_init!();

    let (client_duplex, server_duplex) = tokio::io::duplex(64 * 1024);

    let server_task = tokio::spawn(async move {
        let mut conn = server::handshake(server_duplex).await.unwrap();

        // Stream 1: empty OrderedHeaders overrides non-empty Request::headers()
        {
            let (req1, mut resp1) = conn.accept().await.unwrap().unwrap();
            assert!(req1.headers().is_empty());
            let ord1 = req1.extensions().get::<OrderedHeaders>().unwrap();
            assert!(ord1.is_empty());
            let mut r1 = Response::builder()
                .status(200)
                .header("x-ignored-resp", "nope")
                .body(())
                .unwrap();
            r1.extensions_mut().insert(OrderedHeaders::default());
            resp1.send_response(r1, true).unwrap();
        }

        // Stream 3: absent OrderedHeaders falls back to HeaderMap
        {
            let (req3, mut resp3) = conn.accept().await.unwrap().unwrap();
            assert_eq!(req3.headers().get("x-fallback").unwrap(), "yes");
            let ord3 = req3.extensions().get::<OrderedHeaders>().unwrap();
            assert_eq!(
                header_pairs_as_strings(ord3),
                vec![("x-fallback".to_string(), "yes".to_string(), false)]
            );
            let r3 = Response::builder()
                .status(200)
                .header("x-resp-fallback", "ok")
                .body(())
                .unwrap();
            resp3.send_response(r3, true).unwrap();
        }
        assert!(conn.accept().await.is_none());
    });

    let (mut client, conn) = client::handshake(client_duplex).await.unwrap();
    let conn_task = tokio::spawn(async move { conn.await.unwrap() });

    {
        let mut req1 = Request::builder()
            .uri("https://example.com/empty")
            .header("x-ignored-req", "nope")
            .body(())
            .unwrap();
        req1.extensions_mut().insert(OrderedHeaders::default());
        let r1 = client.send_request(req1, true).unwrap().0.await.unwrap();
        assert!(r1.headers().is_empty());
        assert!(r1.extensions().get::<OrderedHeaders>().unwrap().is_empty());
    }

    {
        let req3 = Request::builder()
            .uri("https://example.com/fallback")
            .header("x-fallback", "yes")
            .body(())
            .unwrap();
        let r3 = client.send_request(req3, true).unwrap().0.await.unwrap();
        assert_eq!(r3.headers().get("x-resp-fallback").unwrap(), "ok");
        assert_eq!(
            header_pairs_as_strings(r3.extensions().get::<OrderedHeaders>().unwrap()),
            vec![("x-resp-fallback".to_string(), "ok".to_string(), false)]
        );
    }

    drop(client);
    conn_task.await.unwrap();
    server_task.await.unwrap();
}

#[tokio::test]
async fn ordered_headers_continuation_and_sensitive_never_indexed() {
    h2_support::trace_init!();

    let (client_duplex, server_duplex) = tokio::io::duplex(256 * 1024);
    let (client_io, client_wire) = TapIo::new(client_duplex);

    // Build > 24 KiB of Huffman-encoded regular headers (exceeds 16,384 max frame size -> forces
    // CONTINUATION) with interleaved duplicate names and sensitive values across frame boundaries.
    let mut big_headers = Vec::new();
    for i in 0..70 {
        let pad = format!("val-{:02}-{}", i, "Z".repeat(520));
        if i % 3 == 0 {
            big_headers.push(hdr("x-interleave", &pad));
        } else if i % 3 == 1 {
            big_headers.push(sensitive_hdr("x-secret", &pad));
        } else {
            big_headers.push(hdr("x-other", &pad));
        }
    }
    let expected = header_pairs_as_strings(&OrderedHeaders::new(big_headers.clone()));

    let server_task = tokio::spawn(async move {
        let mut conn = server::Builder::new()
            .max_header_list_size(256 * 1024)
            .handshake::<_, Bytes>(server_duplex)
            .await
            .unwrap();
        let rx_ordered = {
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let rx_ordered = req
                .extensions()
                .get::<OrderedHeaders>()
                .expect("CONTINUATION block must preserve OrderedHeaders")
                .clone();
            respond
                .send_response(Response::builder().status(200).body(()).unwrap(), true)
                .unwrap();
            rx_ordered
        };
        assert!(conn.accept().await.is_none());
        header_pairs_as_strings(&rx_ordered)
    });

    let (mut client, conn) = client::Builder::new()
        .max_frame_size(16_384)
        .handshake::<_, Bytes>(client_io)
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move { conn.await.unwrap() });

    {
        let mut req = Request::get("https://example.com/continuation")
            .body(())
            .unwrap();
        req.extensions_mut()
            .insert(OrderedHeaders::new(big_headers));
        let resp = client.send_request(req, true).unwrap().0.await.unwrap();
        assert_eq!(resp.status(), 200);
    }

    drop(client);
    conn_task.await.unwrap();
    let got = server_task.await.unwrap();
    assert_eq!(got, expected);

    // Prove CONTINUATION frames were actually emitted on the wire
    let frames = parse_client_frames(&client_wire.lock().unwrap());
    let continuation_count = frames
        .iter()
        .filter(|f| f.kind == FRAME_CONTINUATION && f.stream_id == 1)
        .count();
    assert!(
        continuation_count >= 1,
        "expected >= 1 CONTINUATION frame on stream 1, got {}",
        continuation_count
    );
}

#[tokio::test]
async fn ordered_headers_rejects_illegal_rfc9113_headers_without_polluting_other_streams() {
    h2_support::trace_init!();

    let (client_duplex, server_duplex) = tokio::io::duplex(64 * 1024);

    let server_task = tokio::spawn(async move {
        let mut conn = server::handshake(server_duplex).await.unwrap();
        let rx_ordered = {
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            assert_eq!(req.uri().path(), "/clean-after-reject");
            let rx_ordered = req.extensions().get::<OrderedHeaders>().unwrap().clone();

            // Server TX must also reject illegal headers in OrderedHeaders (e.g. duplicate invalid TE).
            let mut bad_info = Response::builder().status(103).body(()).unwrap();
            bad_info.extensions_mut().insert(OrderedHeaders::new(vec![
                hdr("te", "trailers"),
                hdr("te", "gzip"),
            ]));
            let err = respond.send_informational(bad_info).unwrap_err();
            assert_eq!(err.to_string(), "user error: malformed headers");

            let mut bad_resp = Response::builder().status(200).body(()).unwrap();
            bad_resp.extensions_mut().insert(OrderedHeaders::new(vec![
                hdr("x-ok", "1"),
                hdr("connection", "close"),
            ]));
            let err = respond.send_response(bad_resp, true).unwrap_err();
            assert_eq!(err.to_string(), "user error: malformed headers");

            // Valid response after rejected attempts must succeed cleanly with legal regular headers.
            let mut ok_resp = Response::builder().status(200).body(()).unwrap();
            ok_resp.extensions_mut().insert(OrderedHeaders::new(vec![
                hdr("x-ok", "after-reject"),
                hdr("x-resp-b", "mid"),
                hdr("x-ok", "after-reject-2"),
            ]));
            respond.send_response(ok_resp, true).unwrap();
            rx_ordered
        };
        assert!(conn.accept().await.is_none());
        header_pairs_as_strings(&rx_ordered)
    });

    let (mut client, conn) = client::handshake(client_duplex).await.unwrap();
    let conn_task = tokio::spawn(async move { conn.await.unwrap() });

    let invalid_cases: Vec<(&str, Vec<(HeaderName, HeaderValue)>)> = vec![
        ("connection", vec![hdr("connection", "keep-alive")]),
        ("keep-alive", vec![hdr("keep-alive", "timeout=5")]),
        (
            "proxy-connection",
            vec![hdr("proxy-connection", "keep-alive")],
        ),
        (
            "transfer-encoding",
            vec![hdr("transfer-encoding", "chunked")],
        ),
        ("upgrade", vec![hdr("upgrade", "h2c")]),
        ("te-bad", vec![hdr("te", "gzip")]),
        (
            "te-duplicate-second-bad",
            vec![hdr("te", "trailers"), hdr("x-mid", "1"), hdr("te", "gzip")],
        ),
    ];

    for (label, bad_list) in invalid_cases {
        let mut req = Request::get("https://example.com/bad").body(()).unwrap();
        req.extensions_mut().insert(OrderedHeaders::new(bad_list));
        let err = client.send_request(req, true).expect_err(label);
        assert_eq!(
            err.to_string(),
            "user error: malformed headers",
            "case={label}"
        );
    }

    // Valid request with valid TE=trailers after rejections must succeed with exact order.
    let valid_headers = vec![
        hdr("te", "trailers"),
        hdr("x-a", "1"),
        hdr("x-b", "2"),
        hdr("x-a", "3"),
    ];
    let expected = header_pairs_as_strings(&OrderedHeaders::new(valid_headers.clone()));
    {
        let mut clean_req = Request::get("https://example.com/clean-after-reject")
            .body(())
            .unwrap();
        clean_req
            .extensions_mut()
            .insert(OrderedHeaders::new(valid_headers));
        let resp = client
            .send_request(clean_req, true)
            .unwrap()
            .0
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            header_pairs_as_strings(resp.extensions().get::<OrderedHeaders>().unwrap()),
            vec![
                ("x-ok".to_string(), "after-reject".to_string(), false),
                ("x-resp-b".to_string(), "mid".to_string(), false),
                ("x-ok".to_string(), "after-reject-2".to_string(), false),
            ]
        );
    }

    drop(client);
    conn_task.await.unwrap();
    let got_req = server_task.await.unwrap();
    assert_eq!(got_req, expected);
}

// ============================================================================
// 3. ENABLE_PUSH independent two-case wire fixture (AC3)
// ============================================================================

async fn capture_initial_settings_payload(explicit_disable_push: bool) -> Vec<u8> {
    let (client_duplex, server_duplex) = tokio::io::duplex(64 * 1024);
    let (client_io, client_wire) = TapIo::new(client_duplex);

    let server_task = tokio::spawn(async move {
        let mut conn = server::handshake(server_duplex).await.unwrap();
        {
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            assert_eq!(req.uri().path(), "/enable-push-fixture");
            respond
                .send_response(Response::builder().status(200).body(()).unwrap(), true)
                .unwrap();
        }
        assert!(conn.accept().await.is_none());
    });

    let mut builder = client::Builder::new();
    if explicit_disable_push {
        builder.enable_push(false);
    }

    let (mut client, conn) = builder.handshake::<_, Bytes>(client_io).await.unwrap();
    let conn_task = tokio::spawn(async move { conn.await.unwrap() });

    {
        let req = Request::get("https://example.com/enable-push-fixture")
            .body(())
            .unwrap();
        let resp = client.send_request(req, true).unwrap().0.await.unwrap();
        assert_eq!(resp.status(), 200);
    }

    drop(client);
    conn_task.await.unwrap();
    server_task.await.unwrap();

    let frames = parse_client_frames(&client_wire.lock().unwrap());
    let initial_settings = frames
        .iter()
        .find(|f| f.kind == FRAME_SETTINGS && f.flags == 0 && f.stream_id == 0)
        .expect("client must emit initial non-ACK SETTINGS frame");
    initial_settings.payload.clone()
}

#[tokio::test]
async fn enable_push_two_case_wire_fixture_omitted_vs_explicit_false() {
    h2_support::trace_init!();

    // Case 1: omit ENABLE_PUSH (default client::Builder)
    let omitted_payload = capture_initial_settings_payload(false).await;
    assert!(
        omitted_payload.is_empty(),
        "default client SETTINGS must omit ENABLE_PUSH (0x0002), got {:02x?}",
        omitted_payload
    );
    assert!(
        !omitted_payload
            .chunks_exact(6)
            .any(|kv| u16::from_be_bytes([kv[0], kv[1]]) == 0x0002),
        "default client SETTINGS must not contain ID 0x0002"
    );

    // Case 2: explicitly disable push (.enable_push(false))
    let explicit_false_payload = capture_initial_settings_payload(true).await;
    assert_eq!(
        explicit_false_payload,
        vec![0x00, 0x02, 0x00, 0x00, 0x00, 0x00],
        "explicit enable_push(false) must encode exact 6-byte 00 02 00 00 00 00 SETTINGS entry"
    );

    // Explicit wire-diff assertion between the two independent fixtures
    assert_ne!(omitted_payload, explicit_false_payload);
    assert_eq!(explicit_false_payload.len() - omitted_payload.len(), 6);
}
