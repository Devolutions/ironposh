//! Serial session loop — single-connection mode for Devolutions Gateway.
//!
//! Split into two layers:
//! - [`core::SessionCore`] — pure synchronous protocol decisions (queues, promotion, routing)
//! - [`start_serial_session_loop`] — thin async I/O shell (HTTP, channels, `select!`)

mod core;
mod scheduler;

use anyhow::Context;
use futures::channel::mpsc;
use futures::future::Either;
use futures::{FutureExt, SinkExt, StreamExt};
use futures_timer::Delay;
use ironposh_client_core::connector::active_session::{ActiveSession, UserEvent};
use ironposh_client_core::connector::connection_pool::TrySend;
use ironposh_client_core::host::HostCall;
use std::time::Duration;
use tracing::{info, instrument, trace, warn};

use ironposh_client_core::connector::UserOperation;

use self::core::SessionCore;
use crate::clock::Instant;
use crate::{HostResponse, HttpClient};

/// Console diagnostic logging for WASM debugging.
#[cfg(all(feature = "wasm-diag", target_arch = "wasm32"))]
macro_rules! diag {
    ($($arg:tt)*) => {
        web_sys::console::error_1(&format!($($arg)*).into());
    };
}
#[cfg(not(all(feature = "wasm-diag", target_arch = "wasm32")))]
macro_rules! diag {
    ($($arg:tt)*) => {};
}
pub(in crate::session_serial) use diag;

/// Serial active session loop using a flat `select!`-based event loop.
///
/// **Core invariant:** At most one HTTP request is in flight at any time.
/// All protocol decisions (promotion priority, HostCall blocking, speculative
/// vs demanded Receives) are handled by [`SessionCore`].
#[expect(clippy::too_many_arguments)]
#[instrument(skip_all)]
pub async fn start_serial_session_loop(
    first_receive: TrySend,
    active_session: ActiveSession,
    client: impl HttpClient,
    mut user_input_rx: mpsc::Receiver<UserOperation>,
    mut user_output_tx: mpsc::Sender<UserEvent>,
    host_call_tx: mpsc::UnboundedSender<HostCall>,
    mut host_resp_rx: mpsc::UnboundedReceiver<HostResponse>,
    lifecycle_tx: mpsc::UnboundedSender<crate::PoolLifecycleEvent>,
    session_event_tx: mpsc::UnboundedSender<crate::SessionEvent>,
    availability_waiters: crate::connection::AvailabilityWaiters,
    close_acks: crate::connection::CloseAcks,
) -> anyhow::Result<()> {
    let mut core = SessionCore::new(first_receive, active_session);
    let mut pool_state = core.runspace_pool_state();

    info!("Starting serial session loop (flat event loop, single-connection mode)");
    diag!("DIAG serial loop: started (flat event loop)");

    loop {
        // Dispatch accumulated effects from the previous iteration.
        dispatch_effects(
            &mut core,
            &mut user_output_tx,
            &host_call_tx,
            &session_event_tx,
            &availability_waiters,
        )
        .await?;
        if core.is_closed() {
            info!(target: "serial", "remote shell closed; exiting serial session loop");
            let outcome = core.take_close_error().map_or(Ok(()), Err);
            for tx in close_acks.lock().await.drain(..) {
                let _ = tx.send(outcome.clone());
            }
            return Ok(());
        }

        // Process one buffered user op if connection is idle.
        core.process_one_buffered_op()?;
        crate::session::emit_pool_lifecycle_transition_parts(
            &mut pool_state,
            core.runspace_pool_state(),
            core.shell_id(),
            &lifecycle_tx,
        );
        if core.is_closed() {
            info!(target: "serial", "remote shell already closed; exiting serial session loop");
            let outcome = core.take_close_error().map_or(Ok(()), Err);
            for tx in close_acks.lock().await.drain(..) {
                let _ = tx.send(outcome.clone());
            }
            return Ok(());
        }

        let has_pending_pool_waiters = !availability_waiters
            .lock()
            .expect("availability_waiters poisoned")
            .is_empty();

        if let Some(req) = core.promote_next_request_with_pool_poll(has_pending_pool_waiters)? {
            let conn_id = req.get_connection_id();
            let was_receive = core.is_in_flight_receive();
            // HTTP in-flight: send request and buffer incoming ops until response.
            match send_and_buffer(
                &client,
                req,
                &mut core,
                &mut user_input_rx,
                &mut host_resp_rx,
                &host_call_tx,
            )
            .await
            {
                Ok(resp) => {
                    core.accept_response(resp)?;
                    crate::session::emit_pool_lifecycle_transition_parts(
                        &mut pool_state,
                        core.runspace_pool_state(),
                        core.shell_id(),
                        &lifecycle_tx,
                    );
                }
                Err(e) => {
                    // A Receive is an idempotent long-poll: tolerate a transient
                    // transport drop and re-arm. A Send's server-side effect is
                    // unknown, so it stays fatal — unless it was Close/Disconnect/Reconnect.
                    if was_receive {
                        warn!(
                            target: "serial",
                            conn_id = conn_id.inner(),
                            error = %e,
                            "transport error on in-flight Receive; attempting to tolerate"
                        );
                        core.tolerate_receive_transport_error(conn_id)?;
                    } else {
                        use ironposh_client_core::connector::active_session::TransportErrorDisposition;
                        match core.handle_send_transport_error(conn_id)? {
                            TransportErrorDisposition::CloseFailed => {
                                warn!(
                                    target: "serial",
                                    conn_id = conn_id.inner(),
                                    error = %e,
                                    "transport error during shell close (Delete); exiting serial session loop"
                                );
                                let msg = format!("WS-Man Delete transport error: {e:#}");
                                for tx in close_acks.lock().await.drain(..) {
                                    let _ = tx.send(Err(msg.clone()));
                                }
                                return Ok(());
                            }
                            TransportErrorDisposition::DisconnectAborted
                            | TransportErrorDisposition::ReconnectAborted => {
                                warn!(
                                    target: "serial",
                                    conn_id = conn_id.inner(),
                                    error = %e,
                                    "transport error aborted disconnect/reconnect in serial mode"
                                );
                                crate::session::emit_pool_lifecycle_transition_parts(
                                    &mut pool_state,
                                    core.runspace_pool_state(),
                                    core.shell_id(),
                                    &lifecycle_tx,
                                );
                            }
                            TransportErrorDisposition::Tolerated => {
                                warn!(
                                    target: "serial",
                                    conn_id = conn_id.inner(),
                                    error = %e,
                                    "tolerating transport error on retired/dying connection"
                                );
                            }
                            TransportErrorDisposition::Fatal => {
                                return Err(e);
                            }
                        }
                    }
                }
            }

            if core.is_closed() {
                info!(target: "serial", "remote shell closed; exiting serial session loop");
                let outcome = core.take_close_error().map_or(Ok(()), Err);
                for tx in close_acks.lock().await.drain(..) {
                    let _ = tx.send(outcome.clone());
                }
                return Ok(());
            }

            // Drain any user ops that arrived while HTTP was in flight.
            if drain_channel(&mut core, &mut user_input_rx) {
                return Ok(()); // channel closed
            }
        } else if core.has_pending_buffered_ops() || core.has_pending_effects() {
            // A buffered op produced no promotable HTTP work this iteration
            // (e.g. SubmitHostResponse or PoolControlRejected while disconnected),
            // or effects are waiting to be flushed to their channels. Loop again
            // immediately instead of blocking in idle wait.
            trace!(target: "serial", "buffered ops or effects pending; re-looping without idle wait");
        } else {
            // Idle — wait for user op or host response.
            trace!(target: "serial", "idle: no pending work, waiting for user input or host response");
            diag!("DIAG idle: waiting for user input or host response");

            let now_ms = core.now_ms();
            #[allow(clippy::option_if_let_else)] // match is clearer than map_or_else here
            let mut wake_guard = match core.next_wakeup_in_ms(now_ms) {
                Some(ms) => Either::Left(Delay::new(Duration::from_millis(ms)).fuse()),
                None => Either::Right(futures::future::pending::<()>()),
            };

            let mut host_guard = if core.is_host_call_active() {
                Either::Left(host_resp_rx.next())
            } else {
                Either::Right(futures::future::pending::<Option<HostResponse>>())
            };

            futures::select! {
                () = wake_guard => {
                    // Timer wake-up (receive backoff window or host-call gate
                    // grace elapsed) — loop again to promote work.
                }
                op = user_input_rx.next() => {
                    if let Some(op) = op {
                        core.accept_user_op(op)?;
                        crate::session::emit_pool_lifecycle_transition_parts(
                            &mut pool_state,
                            core.runspace_pool_state(),
                            core.shell_id(),
                            &lifecycle_tx,
                        );
                    } else {
                        info!("User input channel closed (idle), ending serial session loop");
                        return Ok(());
                    }
                }
                hr = host_guard => {
                    if let Some(hr) = hr {
                        core.accept_host_response(hr)?;
                    } else {
                        return Err(anyhow::anyhow!("Host-response channel closed (idle)"));
                    }
                }
            }
        }
    }
}

/// Send an HTTP request and buffer incoming user ops / host responses until
/// the response arrives.
async fn send_and_buffer(
    client: &impl HttpClient,
    req: TrySend,
    core: &mut SessionCore,
    user_input_rx: &mut mpsc::Receiver<UserOperation>,
    host_resp_rx: &mut mpsc::UnboundedReceiver<HostResponse>,
    host_call_tx: &mpsc::UnboundedSender<HostCall>,
) -> anyhow::Result<crate::HttpResponseTargeted> {
    let send_started_at = Instant::now();
    let desc = describe_try_send(&req);
    info!(
        target: "serial",
        conn_id = desc.conn_id,
        kind = %desc.kind,
        body_len = desc.body_len,
        "serial: HTTP send start"
    );

    let http_future = client.send_request(req).fuse();
    futures::pin_mut!(http_future);

    loop {
        let mut host_guard = if core.is_host_call_active() {
            Either::Left(host_resp_rx.next())
        } else {
            Either::Right(futures::future::pending::<Option<HostResponse>>())
        };

        futures::select! {
            resp = http_future => {
                let elapsed_ms = send_started_at.elapsed().as_millis() as u64;
                diag!("DIAG select: HTTP response received");
                trace!(target: "serial", "HTTP response received");
                match resp {
                    Ok(resp) => {
                        let status_code = resp.response().status_code;
                        let resp_body_len = resp.response().body.len();
                        info!(
                            target: "serial",
                            conn_id = desc.conn_id,
                            kind = %desc.kind,
                            elapsed_ms,
                            status_code,
                            resp_body_len,
                            "serial: HTTP send completed"
                        );
                        return Ok(resp);
                    }
                    Err(e) => {
                        info!(
                            target: "serial",
                            conn_id = desc.conn_id,
                            kind = %desc.kind,
                            elapsed_ms,
                            error = %e,
                            "serial: HTTP send failed"
                        );
                        return Err(e).context("Serial HTTP request failed");
                    }
                }
            }
            op = user_input_rx.next() => {
                if let Some(op) = op {
                    core.buffer_user_op(op);
                } else {
                    info!("User input channel closed, ending serial session loop");
                    return Err(anyhow::anyhow!("User input channel closed during HTTP wait"));
                }
            }
            hr = host_guard => {
                match hr {
                    Some(hr) => {
                        core.buffer_host_response(hr);
                        // Dispatch next HostCall immediately (just a channel send, no HTTP).
                        while let Some(hc) = core.poll_host_call() {
                            if host_call_tx.unbounded_send(hc).is_err() {
                                return Err(anyhow::anyhow!("Host-call channel closed"));
                            }
                        }
                    }
                    None => return Err(anyhow::anyhow!("Host-response channel closed")),
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct TrySendDesc {
    conn_id: u32,
    kind: &'static str,
    body_len: usize,
}

fn describe_try_send(req: &TrySend) -> TrySendDesc {
    let conn_id = req.get_connection_id().inner();

    match req {
        TrySend::AuthNeeded { .. } => TrySendDesc {
            conn_id,
            kind: "auth_needed",
            body_len: 0,
        },
        TrySend::JustSend { request, .. } => {
            let (kind, body_len) = describe_http_request(request);
            TrySendDesc {
                conn_id,
                kind,
                body_len,
            }
        }
    }
}

fn describe_http_request(
    req: &ironposh_client_core::connector::http::HttpRequest,
) -> (&'static str, usize) {
    let Some(body) = &req.body else {
        return ("no_body", 0);
    };

    let body_len = body.len();
    let Ok(s) = body.as_str() else {
        // Most commonly: encrypted multipart body.
        return ("opaque_body", body_len);
    };

    // Best-effort classification. Avoid logging content; only detect the broad type.
    let kind = if s.contains(":Signal") || s.contains("<rsp:Signal") || s.contains("<Signal") {
        "signal"
    } else if s.contains(":Receive") || s.contains("<rsp:Receive") || s.contains("<Receive") {
        "receive"
    } else if s.contains(":Command") || s.contains("<rsp:Command") || s.contains("<Command") {
        "command"
    } else if s.contains(":Create") || s.contains("<rsp:Shell") || s.contains("CreateShell") {
        "create_or_shell"
    } else if s.contains(":Delete") || s.contains("DeleteShell") {
        "delete"
    } else {
        "other"
    };

    (kind, body_len)
}

/// Drain buffered user ops from the channel (after HTTP response).
/// Returns `true` if the channel is closed.
fn drain_channel(
    core: &mut SessionCore,
    user_input_rx: &mut mpsc::Receiver<UserOperation>,
) -> bool {
    loop {
        match user_input_rx.try_next() {
            Ok(Some(op)) => {
                diag!("DIAG drain: collected {}", op.operation_type());
                core.buffer_user_op(op);
            }
            Ok(None) => {
                info!("User input channel closed during drain");
                return true;
            }
            Err(_) => return false,
        }
    }
}

/// Dispatch accumulated user events, host calls, and pool control responses.
async fn dispatch_effects(
    core: &mut SessionCore,
    user_output_tx: &mut mpsc::Sender<UserEvent>,
    host_call_tx: &mpsc::UnboundedSender<HostCall>,
    session_event_tx: &mpsc::UnboundedSender<crate::SessionEvent>,
    availability_waiters: &crate::connection::AvailabilityWaiters,
) -> anyhow::Result<()> {
    for event in core.drain_user_events() {
        diag!("DIAG dispatch: UserEvent");
        if user_output_tx.send(event).await.is_err() {
            return Err(anyhow::anyhow!("User output channel disconnected"));
        }
    }
    for (call_id, outcome) in core.drain_availability_responses() {
        let waiter = availability_waiters
            .lock()
            .expect("availability_waiters poisoned")
            .remove(&call_id);
        if let Some(tx) = waiter {
            let _ = tx.send(outcome);
        }
    }
    for ev in core.drain_psrp_user_events() {
        let _ = session_event_tx.unbounded_send(crate::SessionEvent::PsrpUserEvent(Box::new(ev)));
    }
    while let Some(hc) = core.poll_host_call() {
        if host_call_tx.unbounded_send(hc).is_err() {
            return Err(anyhow::anyhow!("Host-call channel closed"));
        }
    }
    Ok(())
}
