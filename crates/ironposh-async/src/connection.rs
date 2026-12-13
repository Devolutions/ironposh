use std::collections::HashMap;
use std::sync::{
    Arc, Mutex as StdMutex,
    atomic::{AtomicI64, Ordering},
};

use anyhow::Context;
use futures::{
    SinkExt, StreamExt,
    channel::{mpsc, oneshot},
    try_join,
};
use ironposh_client_core::{
    connector::{
        Connector, ConnectorStepResult, RemoteShellInfo, ShellEnumerator, ShellEnumeratorStep,
        UserOperation, WinRmConfig, active_session::UserEvent,
    },
    pipeline::PipelineSpec,
    powershell::PipelineHandle,
};
use tracing::{Instrument, Level, debug, info, info_span, span, trace, warn};

use crate::clock::Instant;
use crate::{HostIo, HostSubmitter, HttpClient, session, session_serial};

pub type AvailabilityWaiters = Arc<
    StdMutex<HashMap<i64, oneshot::Sender<Result<ironposh_psrp::RunspaceAvailability, String>>>>,
>;
pub type CloseAcks = Arc<futures::lock::Mutex<Vec<oneshot::Sender<Result<(), String>>>>>;

/// Enumerate active and disconnected WinRM shells on the server via WS-Man
/// `Enumerate` / `Pull` (MS-WSMV §3.1.4.2).
pub async fn enumerate_shells(
    config: WinRmConfig,
    client: impl HttpClient,
) -> anyhow::Result<Vec<RemoteShellInfo>> {
    let mut enumerator = ShellEnumerator::new(config);
    let mut response = None;
    loop {
        match enumerator
            .step(response.take())
            .context("Failed to step ShellEnumerator")?
        {
            ShellEnumeratorStep::SendBack(try_send) => {
                response = Some(
                    client
                        .send_request(try_send)
                        .await
                        .context("HTTP request failed during shell enumeration")?,
                );
            }
            ShellEnumeratorStep::Done(shells) => return Ok(shells),
        }
    }
}

/// Run the connector handshake loop: step through authentication until Connected.
/// When `connect_shell_id` is set, the connector attaches to that existing
/// disconnected shell (WSMan Connect) instead of creating a new one.
async fn run_handshake<C: HttpClient>(
    config: WinRmConfig,
    connect_shell_id: Option<uuid::Uuid>,
    client: &C,
    session_event_tx: &mpsc::UnboundedSender<crate::SessionEvent>,
) -> anyhow::Result<(
    Box<ironposh_client_core::connector::active_session::ActiveSession>,
    ironposh_client_core::connector::connection_pool::TrySend,
)> {
    let handshake_started_at = Instant::now();
    let mut step_idx: u64 = 0;

    let mut connector = match connect_shell_id {
        Some(shell_id) => {
            info!(shell_id = %shell_id, "Created connector in connect (reattach) mode");
            Connector::new_connect(config, shell_id)
        }
        None => Connector::new(config),
    };
    info!("Created connector, starting connection handshake...");

    let mut response = None;

    loop {
        step_idx += 1;
        let step_result = connector
            .step(response.take())
            .context("Failed to step through connector");

        let step_result = match step_result {
            Ok(result) => result,
            Err(e) => {
                let _ = session_event_tx.unbounded_send(crate::SessionEvent::Error(e.to_string()));
                return Err(e);
            }
        };

        debug!(step_idx, step_result = ?step_result.name(), "Processing step result");

        match step_result {
            ConnectorStepResult::SendBack { try_send } => {
                let send_started_at = Instant::now();
                let conn_id = try_send.get_connection_id().inner();
                info!(
                    target: "serial",
                    step_idx,
                    conn_id,
                    "handshake: sending HTTP request"
                );

                match client.send_request(try_send).await {
                    Ok(resp) => response = Some(resp),
                    Err(e) => {
                        let elapsed_ms = send_started_at.elapsed().as_millis() as u64;
                        warn!(
                            target: "serial",
                            step_idx,
                            conn_id,
                            elapsed_ms,
                            error = %e,
                            "handshake: HTTP request failed"
                        );
                        let _ = session_event_tx
                            .unbounded_send(crate::SessionEvent::Error(e.to_string()));
                        return Err(e);
                    }
                }

                let elapsed_ms = send_started_at.elapsed().as_millis() as u64;
                info!(
                    target: "serial",
                    step_idx,
                    conn_id,
                    elapsed_ms,
                    "handshake: HTTP request completed"
                );
            }
            ConnectorStepResult::Connected {
                active_session,
                send_this_one_async_or_you_stuck: next_receive_request,
            } => {
                let elapsed_ms = handshake_started_at.elapsed().as_millis() as u64;
                info!(
                    target: "serial",
                    step_idx,
                    elapsed_ms,
                    "handshake: connected"
                );
                return Ok((active_session, next_receive_request));
            }
        }
    }
}

/// Build the pipeline multiplexer task that routes events between user input and server output.
fn build_pipeline_multiplexer(
    mut user_input_tx: mpsc::Sender<UserOperation>,
    mut server_output_rx: mpsc::Receiver<UserEvent>,
    mut pipeline_input_rx: mpsc::Receiver<PipelineInput>,
    close_acks: CloseAcks,
    availability_waiters: AvailabilityWaiters,
    span_prefix: &'static str,
) -> impl std::future::Future<Output = anyhow::Result<()>> {
    let pipeline_map = Arc::new(futures::lock::Mutex::new(std::collections::HashMap::<
        uuid::Uuid,
        mpsc::Sender<UserEvent>,
    >::new()));

    let pipeline_map_clone = Arc::clone(&pipeline_map);

    let server_span_name = if span_prefix == "Serial" {
        "SerialPipelineServerHandlerLoop"
    } else {
        "PipelineServerHandlerLoop"
    };
    let user_span_name = if span_prefix == "Serial" {
        "SerialPipelineInputHandlerLoop"
    } else {
        "PipelineInputHandlerLoop"
    };

    async move {
        let from_server = async move {
            while let Some(server_output_event) = server_output_rx.next().await {
                trace!(?server_output_event, "Received server output event");
                let uuid = server_output_event.pipeline_id();
                let mut map = pipeline_map.lock().await;
                if let Some(sender) = map.get_mut(&uuid) {
                    let close = matches!(server_output_event, UserEvent::PipelineFinished { .. });

                    if let Err(e) = sender.clone().send(server_output_event).await {
                        warn!(%e, pipeline_id = %uuid, "Failed to forward event to pipeline stream");
                    }

                    if close {
                        debug!(pipeline_id = %uuid, "Closing stream for finished pipeline");
                        sender.close_channel();
                    }
                } else {
                    warn!(pipeline_id = %uuid, "No stream found for pipeline event");
                }
            }

            Ok::<(), anyhow::Error>(())
        }
        .instrument(span!(Level::INFO, "PipelineServerLoop", prefix = server_span_name));

        let pipeline_map = pipeline_map_clone;
        let from_user = async move {
            while let Some(input) = pipeline_input_rx.next().await {
                // Never debug-format PipelineInput/UserOperation here: specs and streamed
                // inputs may carry plaintext SecureString bytes prior to PSRP encryption.
                match input {
                    PipelineInput::Invoke {
                        uuid,
                        spec,
                        response_tx,
                    } => {
                        let op = UserOperation::InvokeWithSpec { uuid, spec };
                        debug!(pipeline_id = %uuid, operation = op.operation_type(), "forwarding pipeline operation");

                        let mut map = pipeline_map.lock().await;
                        map.insert(uuid, response_tx);

                        user_input_tx
                            .send(op)
                            .await
                            .context("Failed to forward pipeline operation")?;
                    }
                    PipelineInput::Kill { pipeline_handle } => {
                        let op = UserOperation::KillPipeline {
                            pipeline: pipeline_handle,
                        };
                        debug!(?op, "Received pipeline kill operation");

                        user_input_tx
                            .send(op)
                            .await
                            .context("Failed to forward KillPipeline operation")?;
                    }
                    PipelineInput::Disconnect => {
                        debug!("Received disconnect operation");
                        user_input_tx
                            .send(UserOperation::Disconnect)
                            .await
                            .context("Failed to forward Disconnect operation")?;
                    }
                    PipelineInput::Reconnect => {
                        debug!("Received reconnect operation");
                        user_input_tx
                            .send(UserOperation::Reconnect)
                            .await
                            .context("Failed to forward Reconnect operation")?;
                    }
                    PipelineInput::Close { ack } => {
                        debug!("Received close operation");
                        close_acks.lock().await.push(ack);
                        if user_input_tx.send(UserOperation::Close).await.is_err() {
                            // Session loop already exited; notify waiters immediately.
                            for tx in close_acks.lock().await.drain(..) {
                                let _ = tx.send(Ok(()));
                            }
                            break;
                        }
                    }
                    PipelineInput::SendInput {
                        pipeline_handle,
                        value,
                    } => {
                        debug!(pipeline_id = %pipeline_handle.id(), "Received pipeline input item");
                        user_input_tx
                            .send(UserOperation::SendPipelineInput {
                                pipeline: pipeline_handle,
                                value,
                            })
                            .await
                            .context("Failed to forward SendPipelineInput operation")?;
                    }
                    PipelineInput::EndInput { pipeline_handle } => {
                        debug!(pipeline_id = %pipeline_handle.id(), "Received end-of-pipeline-input");
                        user_input_tx
                            .send(UserOperation::EndPipelineInput {
                                pipeline: pipeline_handle,
                            })
                            .await
                            .context("Failed to forward EndPipelineInput operation")?;
                    }
                    PipelineInput::SetMaxRunspaces {
                        max_runspaces,
                        call_id,
                        reply,
                    } => {
                        availability_waiters
                            .lock()
                            .expect("availability_waiters poisoned")
                            .insert(call_id, reply);
                        user_input_tx
                            .send(UserOperation::SetMaxRunspaces {
                                max_runspaces,
                                call_id,
                            })
                            .await
                            .context("Failed to forward SetMaxRunspaces operation")?;
                    }
                    PipelineInput::SetMinRunspaces {
                        min_runspaces,
                        call_id,
                        reply,
                    } => {
                        availability_waiters
                            .lock()
                            .expect("availability_waiters poisoned")
                            .insert(call_id, reply);
                        user_input_tx
                            .send(UserOperation::SetMinRunspaces {
                                min_runspaces,
                                call_id,
                            })
                            .await
                            .context("Failed to forward SetMinRunspaces operation")?;
                    }
                    PipelineInput::GetAvailableRunspaces { call_id, reply } => {
                        availability_waiters
                            .lock()
                            .expect("availability_waiters poisoned")
                            .insert(call_id, reply);
                        user_input_tx
                            .send(UserOperation::GetAvailableRunspaces { call_id })
                            .await
                            .context("Failed to forward GetAvailableRunspaces operation")?;
                    }
                    PipelineInput::ResetRunspaceState { call_id, reply } => {
                        availability_waiters
                            .lock()
                            .expect("availability_waiters poisoned")
                            .insert(call_id, reply);
                        user_input_tx
                            .send(UserOperation::ResetRunspaceState { call_id })
                            .await
                            .context("Failed to forward ResetRunspaceState operation")?;
                    }
                    PipelineInput::GetCommandMetadata {
                        uuid,
                        request,
                        response_tx,
                    } => {
                        let mut map = pipeline_map.lock().await;
                        map.insert(uuid, response_tx);
                        user_input_tx
                            .send(UserOperation::GetCommandMetadata { uuid, request })
                            .await
                            .context("Failed to forward GetCommandMetadata operation")?;
                    }
                }
            }

            Ok::<(), anyhow::Error>(())
        }
        .instrument(span!(
            Level::INFO,
            "PipelineInputLoop",
            prefix = user_span_name
        ));

        futures::pin_mut!(from_server);
        futures::pin_mut!(from_user);
        match futures::future::select(from_server, from_user).await {
            futures::future::Either::Left((server_res, _from_user)) => {
                // Active session ended and dropped server_output_tx; stop waiting for more user ops.
                server_res
            }
            futures::future::Either::Right((user_res, remaining_server)) => {
                // User handles dropped (user_input_tx dropped); drain remaining server events.
                let server_res = remaining_server.await;
                user_res.and(server_res)
            }
        }
    }
}

/// Establish connection and return client handle with background task (parallel mode).
/// `connect_shell_id` switches the handshake into reattach mode (WSMan Connect
/// to an existing disconnected shell).
pub fn establish_connection<C>(
    config: WinRmConfig,
    connect_shell_id: Option<uuid::Uuid>,
    client: C,
) -> (
    ConnectionHandle,
    HostIo,
    mpsc::UnboundedReceiver<crate::SessionEvent>,
    mpsc::UnboundedReceiver<crate::PoolLifecycleEvent>,
    impl std::future::Future<Output = anyhow::Result<()>>,
)
where
    C: HttpClient + 'static,
{
    let (user_input_tx, user_input_rx) = mpsc::channel(10);
    let (server_output_tx, server_output_rx) = mpsc::channel(10);
    let (host_call_tx, host_call_rx) = mpsc::unbounded();
    let (host_resp_tx, host_resp_rx) = mpsc::unbounded();
    let (session_event_tx, session_event_rx) = mpsc::unbounded();
    let session_event_tx_2 = session_event_tx.clone();
    let (lifecycle_tx, lifecycle_rx) = mpsc::unbounded();
    let close_acks: CloseAcks = Arc::new(futures::lock::Mutex::new(Vec::new()));
    let close_acks_session = Arc::clone(&close_acks);
    let availability_waiters: AvailabilityWaiters = Arc::new(StdMutex::new(HashMap::new()));
    let availability_waiters_session = Arc::clone(&availability_waiters);
    let availability_waiters_cleanup = Arc::clone(&availability_waiters);
    let next_call_id = Arc::new(AtomicI64::new(1));

    let host_io = HostIo {
        host_call_rx,
        submitter: HostSubmitter(host_resp_tx),
    };

    let user_input_tx_clone = user_input_tx.clone();
    let active_session_task = async move {
        let _ = session_event_tx.unbounded_send(crate::SessionEvent::ConnectionStarted);

        let (active_session, next_request) =
            run_handshake(config, connect_shell_id, &client, &session_event_tx).await?;

        let _ = session_event_tx.unbounded_send(crate::SessionEvent::ConnectionEstablished);
        let _ = session_event_tx.unbounded_send(crate::SessionEvent::ActiveSessionStarted);
        info!("Connection established, entering parallel session loop");

        let result = session::start_active_session_loop(
            next_request,
            *active_session,
            client,
            user_input_rx,
            server_output_tx,
            user_input_tx_clone,
            host_call_tx,
            host_resp_rx,
            lifecycle_tx,
            session_event_tx.clone(),
            availability_waiters_session,
            Arc::clone(&close_acks_session),
        )
        .instrument(info_span!("ActiveSession"))
        .await;

        let close_outcome = match &result {
            Ok(()) => Ok(()),
            Err(e) => Err(format!("{e:#}")),
        };
        for tx in close_acks_session.lock().await.drain(..) {
            let _ = tx.send(close_outcome.clone());
        }
        for (_, tx) in availability_waiters_cleanup
            .lock()
            .expect("availability_waiters poisoned")
            .drain()
        {
            let _ = tx.send(Err(
                "session ended before RunspaceAvailability response".to_owned()
            ));
        }

        match result {
            Ok(()) => {
                info!("Active session loop ended");
                let _ = session_event_tx.unbounded_send(crate::SessionEvent::ActiveSessionEnded);
                Ok(())
            }
            Err(e) => {
                let _ = session_event_tx.unbounded_send(crate::SessionEvent::Error(e.to_string()));
                Err(e)
            }
        }
    }
    .instrument(info_span!("MainTask"));

    let (pipeline_input_tx, pipeline_input_rx) = mpsc::channel(100);
    let multiplex_pipeline_task = build_pipeline_multiplexer(
        user_input_tx,
        server_output_rx,
        pipeline_input_rx,
        close_acks,
        availability_waiters,
        "Parallel",
    );

    let joined_task = async move {
        // try_join! short-circuits the moment either task errors (e.g. a failed
        // handshake in the active session) instead of waiting for the multiplexer,
        // which would otherwise block forever on its channels and hang the whole
        // connection task — and with it any caller awaiting this future.
        let res = try_join!(active_session_task, multiplex_pipeline_task);
        let _ = session_event_tx_2.unbounded_send(crate::SessionEvent::Closed);
        res.map(|_| ())
    };

    (
        ConnectionHandle {
            pipeline_input_tx,
            next_call_id,
        },
        host_io,
        session_event_rx,
        lifecycle_rx,
        joined_task,
    )
}

/// Establish connection using the serial (single-connection) session loop.
///
/// All WinRM operations are serialized through a single HTTP connection,
/// required when the transport (e.g. Devolutions Gateway) only allows a
/// single WebSocket per token. Supports `connect_shell_id` reattach and
/// `Disconnect`/`Reconnect` lifecycle transitions.
pub fn establish_connection_serial<C>(
    mut config: WinRmConfig,
    connect_shell_id: Option<uuid::Uuid>,
    client: C,
) -> (
    ConnectionHandle,
    HostIo,
    mpsc::UnboundedReceiver<crate::SessionEvent>,
    mpsc::UnboundedReceiver<crate::PoolLifecycleEvent>,
    impl std::future::Future<Output = anyhow::Result<()>>,
)
where
    C: HttpClient + 'static,
{
    // Cap the initial serial Receive OperationTimeout when the caller left it
    // unset (otherwise the 180s WS-Man default can delay Close/Disconnect).
    if config.operation_timeout_secs.is_none() {
        config.operation_timeout_secs = Some(1.0);
    }
    let (user_input_tx, user_input_rx) = mpsc::channel(10);
    let (server_output_tx, server_output_rx) = mpsc::channel(10);
    let (host_call_tx, host_call_rx) = mpsc::unbounded();
    let (host_resp_tx, host_resp_rx) = mpsc::unbounded();
    let (session_event_tx, session_event_rx) = mpsc::unbounded();
    let session_event_tx_2 = session_event_tx.clone();
    let (lifecycle_tx, lifecycle_rx) = mpsc::unbounded();
    let close_acks: CloseAcks = Arc::new(futures::lock::Mutex::new(Vec::new()));
    let close_acks_session = Arc::clone(&close_acks);
    let availability_waiters: AvailabilityWaiters = Arc::new(StdMutex::new(HashMap::new()));
    let availability_waiters_session = Arc::clone(&availability_waiters);
    let availability_waiters_cleanup = Arc::clone(&availability_waiters);
    let next_call_id = Arc::new(AtomicI64::new(1));

    let host_io = HostIo {
        host_call_rx,
        submitter: HostSubmitter(host_resp_tx),
    };

    let active_session_task = async move {
        let _ = session_event_tx.unbounded_send(crate::SessionEvent::ConnectionStarted);

        let (active_session, next_request) =
            run_handshake(config, connect_shell_id, &client, &session_event_tx).await?;

        let _ = session_event_tx.unbounded_send(crate::SessionEvent::ConnectionEstablished);
        let _ = session_event_tx.unbounded_send(crate::SessionEvent::ActiveSessionStarted);
        info!("Serial connection established, entering serial session loop");

        let result = session_serial::start_serial_session_loop(
            next_request,
            *active_session,
            client,
            user_input_rx,
            server_output_tx,
            host_call_tx,
            host_resp_rx,
            lifecycle_tx,
            session_event_tx.clone(),
            availability_waiters_session,
            Arc::clone(&close_acks_session),
        )
        .instrument(info_span!("SerialActiveSession"))
        .await;

        let close_outcome = match &result {
            Ok(()) => Ok(()),
            Err(e) => Err(format!("{e:#}")),
        };
        for tx in close_acks_session.lock().await.drain(..) {
            let _ = tx.send(close_outcome.clone());
        }
        for (_, tx) in availability_waiters_cleanup
            .lock()
            .expect("availability_waiters poisoned")
            .drain()
        {
            let _ = tx.send(Err(
                "session ended before RunspaceAvailability response".to_owned()
            ));
        }

        match result {
            Ok(()) => {
                info!("Serial session loop ended");
                let _ = session_event_tx.unbounded_send(crate::SessionEvent::ActiveSessionEnded);
                Ok(())
            }
            Err(e) => {
                let _ = session_event_tx.unbounded_send(crate::SessionEvent::Error(e.to_string()));
                Err(e)
            }
        }
    }
    .instrument(info_span!("SerialMainTask"));

    let (pipeline_input_tx, pipeline_input_rx) = mpsc::channel(100);
    let multiplex_pipeline_task = build_pipeline_multiplexer(
        user_input_tx,
        server_output_rx,
        pipeline_input_rx,
        close_acks,
        availability_waiters,
        "Serial",
    );

    let joined_task = async move {
        // try_join! short-circuits the moment either task errors (e.g. a failed
        // handshake in the active session) instead of waiting for the multiplexer,
        // which would otherwise block forever on its channels and hang the whole
        // connection task — and with it any caller awaiting this future.
        let res = try_join!(active_session_task, multiplex_pipeline_task);
        let _ = session_event_tx_2.unbounded_send(crate::SessionEvent::Closed);
        res.map(|_| ())
    };

    (
        ConnectionHandle {
            pipeline_input_tx,
            next_call_id,
        },
        host_io,
        session_event_rx,
        lifecycle_rx,
        joined_task,
    )
}

/// Handle for communicating with the established connection
#[derive(Clone)]
pub struct ConnectionHandle {
    pub pipeline_input_tx: mpsc::Sender<PipelineInput>,
    pub next_call_id: Arc<AtomicI64>,
}

impl ConnectionHandle {
    pub fn alloc_call_id(&self) -> i64 {
        self.next_call_id.fetch_add(1, Ordering::Relaxed)
    }
}

#[derive(Debug)]
pub enum PipelineInput {
    Invoke {
        uuid: uuid::Uuid,
        spec: PipelineSpec,
        response_tx: mpsc::Sender<UserEvent>,
    },
    Kill {
        pipeline_handle: PipelineHandle,
    },
    /// Disconnect the runspace pool shell (parallel session loop only).
    Disconnect,
    /// Reconnect a previously disconnected runspace pool shell.
    Reconnect,
    /// Gracefully close and delete the remote runspace pool shell (WS-Transfer Delete).
    Close {
        ack: oneshot::Sender<Result<(), String>>,
    },
    /// Stream a single input object (`PIPELINE_INPUT`) to a running pipeline.
    SendInput {
        pipeline_handle: PipelineHandle,
        value: ironposh_psrp::PsValue,
    },
    /// Close the input stream (`END_OF_PIPELINE_INPUT`) of a running pipeline.
    EndInput {
        pipeline_handle: PipelineHandle,
    },
    SetMaxRunspaces {
        max_runspaces: i32,
        call_id: i64,
        reply: oneshot::Sender<Result<ironposh_psrp::RunspaceAvailability, String>>,
    },
    SetMinRunspaces {
        min_runspaces: i32,
        call_id: i64,
        reply: oneshot::Sender<Result<ironposh_psrp::RunspaceAvailability, String>>,
    },
    GetAvailableRunspaces {
        call_id: i64,
        reply: oneshot::Sender<Result<ironposh_psrp::RunspaceAvailability, String>>,
    },
    ResetRunspaceState {
        call_id: i64,
        reply: oneshot::Sender<Result<ironposh_psrp::RunspaceAvailability, String>>,
    },
    GetCommandMetadata {
        uuid: uuid::Uuid,
        request: ironposh_psrp::GetCommandMetadata,
        response_tx: mpsc::Sender<UserEvent>,
    },
}
