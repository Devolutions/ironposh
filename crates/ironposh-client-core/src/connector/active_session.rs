use crate::{
    PwshCoreError,
    connector::{
        connection_pool::{ConnectionId, ConnectionPool, ConnectionPoolAccept, TrySend},
        http::HttpResponseTargeted,
    },
    host::{HostCall, HostCallScope, Submission},
    pipeline::PipelineSpec,
    powershell::PipelineHandle,
    runspace_pool::{DesiredStream, RunspacePool, pool::AcceptResponsResult},
};
use ironposh_psrp::{ErrorRecord, PipelineOutput, PsPrimitiveValue, PsValue};
use tracing::{error, info, instrument, warn};

#[allow(clippy::large_enum_variant)]
#[derive(Debug, PartialEq, Eq)]
pub enum UserEvent {
    PipelineCreated {
        pipeline: PipelineHandle,
    },
    PipelineFinished {
        pipeline: PipelineHandle,
    },
    PipelineOutput {
        pipeline: PipelineHandle,
        output: PipelineOutput,
    },
    ErrorRecord {
        error_record: ErrorRecord,
        handle: PipelineHandle,
    },
    PipelineRecord {
        pipeline: PipelineHandle,
        record: crate::psrp_record::PsrpRecord,
    },
}

impl UserEvent {
    pub fn pipeline_id(&self) -> uuid::Uuid {
        match self {
            Self::PipelineCreated {
                pipeline: powershell,
            }
            | Self::PipelineFinished {
                pipeline: powershell,
            }
            | Self::PipelineOutput {
                pipeline: powershell,
                ..
            } => powershell.id(),
            Self::ErrorRecord { handle, .. } => handle.id(),
            Self::PipelineRecord { pipeline, .. } => pipeline.id(),
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum ActiveSessionOutput {
    SendBack(Vec<TrySend>),
    SendBackError(crate::PwshCoreError),
    UserEvent(UserEvent),
    HostCall(HostCall),
    /// Sequential: send the request first, wait for response,
    /// THEN issue a Receive for the given streams.
    /// Used when send+receive must be serialized (single-connection mode).
    SendAndThenReceive {
        send_request: TrySend,
        then_receive_streams: Vec<DesiredStream>,
    },
    /// Indicates a Receive is needed for these streams, but does NOT allocate
    /// a connection. The session loop calls `fire_receive()` when ready to send.
    PendingReceive {
        desired_streams: Vec<DesiredStream>,
    },
    /// The remote shell has been closed (WS-Transfer Delete completed or finalized).
    /// `error` is `Some` when the remote Delete returned a non-benign SOAP fault or
    /// unexpected response; `None` when the shell was cleanly deleted (or already absent).
    SessionClosed {
        error: Option<String>,
    },
    /// Server response to `SetMaxRunspaces`, `SetMinRunspaces`, `GetAvailableRunspaces`, or `ResetRunspaceState`.
    RunspaceAvailability(ironposh_psrp::RunspaceAvailability),
    /// A pool-management request could not be sent (e.g. pool not Opened); callers awaiting
    /// `call_id` must be failed immediately rather than hanging.
    PoolControlRejected {
        call_id: i64,
        reason: String,
    },
    /// Server-forwarded PowerShell `USER_EVENT` (MS-PSRP §2.2.2.9).
    PsrpUserEvent(Box<ironposh_psrp::PsrpUserEvent>),
    OperationSuccess,
    Ignore,
}

impl ActiveSessionOutput {
    pub fn priority(&self) -> u8 {
        match self {
            Self::HostCall { .. } => 1,
            Self::SendBack(_) | Self::SendAndThenReceive { .. } | Self::PendingReceive { .. } => 2,
            Self::SendBackError(_) => 3,
            Self::UserEvent(_)
            | Self::RunspaceAvailability(_)
            | Self::PoolControlRejected { .. }
            | Self::PsrpUserEvent(_) => 4,
            Self::OperationSuccess | Self::SessionClosed { .. } => 5,
            Self::Ignore => 6,
        }
    }
}
impl PartialEq for ActiveSessionOutput {
    fn eq(&self, other: &Self) -> bool {
        self.priority() == other.priority()
    }
}
impl Eq for ActiveSessionOutput {}
impl PartialOrd for ActiveSessionOutput {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for ActiveSessionOutput {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.priority().cmp(&other.priority())
    }
}

#[derive(Debug)]
pub enum UserOperation {
    InvokeWithSpec {
        uuid: uuid::Uuid,
        spec: PipelineSpec,
    },
    KillPipeline {
        pipeline: PipelineHandle,
    },
    /// reply to a server-initiated host call
    SubmitHostResponse {
        submission: Submission,
        scope: HostCallScope,
        call_id: i64,
    },
    /// cancel a pending host call (timeout / user cancelled)
    CancelHostCall {
        scope: HostCallScope,
        call_id: i64,
        /// The host method being cancelled (echoed back as `mi`).
        method: ironposh_psrp::RemoteHostMethodId,
        reason: Option<String>,
    },
    /// disconnect the runspace pool shell (MS-WSMV Disconnect)
    Disconnect,
    /// reconnect a previously disconnected runspace pool shell (MS-WSMV Reconnect)
    Reconnect,
    /// close and delete the remote runspace pool shell (WS-Transfer Delete)
    Close,
    /// stream an input object (`PIPELINE_INPUT`) to a running pipeline
    SendPipelineInput {
        pipeline: PipelineHandle,
        value: PsValue,
    },
    /// close the input stream (`END_OF_PIPELINE_INPUT`) of a running pipeline
    EndPipelineInput {
        pipeline: PipelineHandle,
    },
    /// update the maximum runspace count on the server pool (`SET_MAX_RUNSPACES`)
    SetMaxRunspaces {
        max_runspaces: i32,
        call_id: i64,
    },
    /// update the minimum runspace count on the server pool (`SET_MIN_RUNSPACES`)
    SetMinRunspaces {
        min_runspaces: i32,
        call_id: i64,
    },
    /// query available runspaces on the server pool (`GET_AVAILABLE_RUNSPACES`)
    GetAvailableRunspaces {
        call_id: i64,
    },
    /// reset the remote runspace state (`RESET_RUNSPACE_STATE`)
    ResetRunspaceState {
        call_id: i64,
    },
    /// invoke `GET_COMMAND_METADATA` discovery pipeline
    GetCommandMetadata {
        uuid: uuid::Uuid,
        request: ironposh_psrp::GetCommandMetadata,
    },
}

impl UserOperation {
    pub fn operation_type(&self) -> &str {
        match self {
            Self::InvokeWithSpec { .. } => "InvokeWithSpec",
            Self::KillPipeline { .. } => "KillPipeline",
            Self::SubmitHostResponse { .. } => "SubmitHostResponse",
            Self::CancelHostCall { .. } => "CancelHostCall",
            Self::Disconnect => "Disconnect",
            Self::Reconnect => "Reconnect",
            Self::Close => "Close",
            Self::SendPipelineInput { .. } => "SendPipelineInput",
            Self::EndPipelineInput { .. } => "EndPipelineInput",
            Self::SetMaxRunspaces { .. } => "SetMaxRunspaces",
            Self::SetMinRunspaces { .. } => "SetMinRunspaces",
            Self::GetAvailableRunspaces { .. } => "GetAvailableRunspaces",
            Self::ResetRunspaceState { .. } => "ResetRunspaceState",
            Self::GetCommandMetadata { .. } => "GetCommandMetadata",
        }
    }
}

/// Outcome of a transport-level failure on an in-flight connection,
/// correlated against the disconnect/reconnect/close bookkeeping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportErrorDisposition {
    /// Unexpected failure; the session cannot continue.
    Fatal,
    /// Failure on a dying/stale connection during disconnect or close; ignore it.
    Tolerated,
    /// The Disconnect request itself failed; the pool reverted to Opened.
    DisconnectAborted,
    /// The Reconnect request itself failed; the pool reverted to Disconnected.
    ReconnectAborted,
    /// The Close (Delete) request failed at the transport layer; the pool is marked Closed.
    CloseFailed,
}

/// Ordered sequence of WS-Man `Send` SOAP envelopes belonging to one fragmented PSRP
/// message, plus the optional Receive streams to schedule once the final envelope lands.
#[derive(Debug)]
struct OrderedSendBatch {
    envelopes: std::collections::VecDeque<String>,
    then_receive: Option<Vec<DesiredStream>>,
}

/// Manages post-connect PSRP operations. Produces `TrySend` for the caller to send.
#[derive(Debug)]
pub struct ActiveSession {
    runspace_pool: RunspacePool,
    connection_pool: ConnectionPool,
    /// Connection carrying an in-flight Disconnect request, so a fault answering
    /// it can be told apart from the dying in-flight Receive.
    disconnect_conn_id: Option<ConnectionId>,
    /// Connection carrying an in-flight Reconnect request, so late responses from
    /// pre-disconnect traffic are not mistaken for the ReconnectResponse.
    reconnect_conn_id: Option<ConnectionId>,
    /// Connection carrying an in-flight Close (WS-Transfer Delete) request.
    close_conn_id: Option<ConnectionId>,
    /// Set when `UserOperation::Close` arrived while a Disconnect or Reconnect
    /// was in flight; once that transition settles, Close is fired immediately.
    close_requested_after_transition: bool,
    /// Set when `UserOperation::Disconnect` arrived while ordered `Send` envelopes
    /// were still in flight; fired once all queued sends are acknowledged (MS-PSRP §3.1.4.9).
    disconnect_requested_after_sends: bool,
    /// Connection carrying the current envelope of a multi-envelope ordered WS-Man `Send`
    /// sequence (used when a PSRP message spans multiple `MaxEnvelopeSize`-bounded envelopes).
    ordered_send_conn_id: Option<ConnectionId>,
    /// Remaining SOAP XML envelopes and optional trailing Receive streams for in-flight
    /// ordered `Send` sequences.
    pending_ordered_sends: std::collections::VecDeque<OrderedSendBatch>,
    /// Connections carrying an in-flight WS-Man `Command` (`CreatePipeline` /
    /// `GetCommandMetadata`) so `Disconnect` waits for them to settle first.
    outstanding_command_conns: std::collections::HashSet<ConnectionId>,
    /// Connections carrying an in-flight Receive. Only these are retired on Disconnect/Close
    /// (the long-poll Receive is the doomed straggler); in-flight Command/Send/Signal
    /// responses must NOT be discarded.
    outstanding_receive_conns: std::collections::HashSet<ConnectionId>,
    /// Subset of `outstanding_receive_conns` carrying a runspace-pool-only Receive, so
    /// parallel mode can avoid launching duplicate concurrent pool Receives.
    outstanding_pool_receive_conns: std::collections::HashSet<ConnectionId>,
    /// Connections retired at Disconnect/Close time (the dying Receive). Their one straggler
    /// completion/error is ignored regardless of the current pool state — including after a
    /// reconnect returns the pool to Opened — so a late stale response cannot kill the
    /// session.
    retired_conn_ids: std::collections::HashSet<ConnectionId>,
}

impl ActiveSession {
    pub(crate) fn new(runspace_pool: RunspacePool, connection_pool: ConnectionPool) -> Self {
        info!("ActiveSession: created new session");
        Self {
            runspace_pool,
            connection_pool,
            disconnect_conn_id: None,
            reconnect_conn_id: None,
            close_conn_id: None,
            close_requested_after_transition: false,
            disconnect_requested_after_sends: false,
            ordered_send_conn_id: None,
            pending_ordered_sends: std::collections::VecDeque::new(),
            outstanding_command_conns: std::collections::HashSet::new(),
            outstanding_receive_conns: std::collections::HashSet::new(),
            outstanding_pool_receive_conns: std::collections::HashSet::new(),
            retired_conn_ids: std::collections::HashSet::new(),
        }
    }

    /// Record that a Receive was dispatched on `conn`. Used to track which connections
    /// carry the long-poll Receive so that, on Disconnect, only those are retired (a
    /// concurrent Command/Send/Signal response must not be discarded). The session loop
    /// calls this for the initial poll (which is always a pool-stream Receive);
    /// [`Self::fire_receive`] records the rest.
    pub fn note_receive_sent(&mut self, conn: ConnectionId) {
        self.outstanding_receive_conns.insert(conn);
        self.outstanding_pool_receive_conns.insert(conn);
    }

    /// `true` when at least one runspace-pool-only `Receive` is currently in flight.
    pub fn has_outstanding_pool_receive(&self) -> bool {
        !self.outstanding_pool_receive_conns.is_empty()
    }

    /// Mark connections as retired: their next completion or transport error is a doomed
    /// straggler and must be ignored in any state. Retained as a direct entry point for
    /// tests; normal operation retires Receive connections via the Disconnect handler.
    pub fn retire_connections(&mut self, conns: impl IntoIterator<Item = ConnectionId>) {
        self.retired_conn_ids.extend(conns);
    }

    /// Current runspace pool state (used by session loops to observe
    /// disconnect/reconnect transitions).
    pub fn runspace_pool_state(&self) -> crate::runspace_pool::RunspacePoolState {
        self.runspace_pool.state
    }

    /// Server-assigned shell id of the runspace pool, if the shell was created.
    pub fn shell_id(&self) -> Option<String> {
        self.runspace_pool.shell_id().map(ToOwned::to_owned)
    }

    /// Server-supplied ApplicationPrivateData, if delivered during open/connect.
    pub fn application_private_data(&self) -> Option<&ironposh_psrp::ApplicationPrivateData> {
        self.runspace_pool.application_private_data()
    }

    /// Generate a Receive TrySend for the given streams.
    /// Used by the serial session loop to issue Receives after processing sends.
    /// `hold_secs` sets the server-side Receive OperationTimeout — how long the
    /// server parks the poll waiting for output. `None` uses the configured
    /// default. The serial loop passes an adaptive value so a Receive is always
    /// parked while a pipeline runs, instead of the old client-side backoff.
    pub fn fire_receive(
        &mut self,
        desired_streams: Vec<DesiredStream>,
        hold_secs: Option<f64>,
    ) -> Result<TrySend, PwshCoreError> {
        let is_pool_only = desired_streams.iter().all(|s| s.command_id().is_none());
        let recv_xml = self
            .runspace_pool
            .fire_receive(desired_streams, hold_secs)?;
        let ts_send = self.connection_pool.send(&recv_xml)?;
        let conn_id = ts_send.get_connection_id();
        self.outstanding_receive_conns.insert(conn_id);
        if is_pool_only {
            self.outstanding_pool_receive_conns.insert(conn_id);
        }
        Ok(ts_send)
    }

    /// Fire a Receive covering the currently-active streams (the pool stream when no
    /// pipelines are running). Used to resume polling after a failed Disconnect reverts
    /// the pool to Opened, since the pre-disconnect Receive was retired.
    pub fn fire_active_receive(&mut self) -> Result<TrySend, PwshCoreError> {
        let desired = self.runspace_pool.compute_active_desired_streams();
        self.fire_receive(desired, None)
    }

    /// Desired streams for the currently-active work (running pipelines, else the
    /// runspace-pool stream). The serial loop re-arms polling with these after
    /// tolerating a transport error on an in-flight Receive.
    pub fn active_desired_streams(&self) -> Vec<DesiredStream> {
        self.runspace_pool.compute_active_desired_streams()
    }

    /// `true` while a runspace-pool-level exchange (e.g. PSRP key exchange) is
    /// awaiting a server response on the runspace-pool stream.
    pub fn has_pending_pool_work(&self) -> bool {
        self.runspace_pool.has_pending_pool_work()
    }

    /// Client-initiated operation → produce network work (`TrySend`) or a user-level event.
    #[instrument(skip_all, fields(operation_type = operation.operation_type()))]
    pub fn accept_client_operation(
        &mut self,
        operation: UserOperation,
    ) -> Result<ActiveSessionOutput, crate::PwshCoreError> {
        info!("ActiveSession: processing client operation");
        match operation {
            UserOperation::InvokeWithSpec { uuid, spec } => {
                // A pipeline can only run against an Opened pool. While the pool is
                // disconnected or in a disconnect/reconnect transition, invoking would
                // enqueue a command against an unusable shell whose response the routing
                // then drops. Reject it without sending anything, but emit a terminal
                // PipelineFinished for this id so the caller's result stream closes
                // instead of hanging forever (the consumer registered it on send).
                if self.runspace_pool.state != crate::runspace_pool::RunspacePoolState::Opened {
                    warn!(
                        pipeline_uuid = %uuid,
                        state = ?self.runspace_pool.state,
                        "rejecting pipeline invocation while the runspace pool is not Opened"
                    );
                    return Ok(ActiveSessionOutput::UserEvent(
                        UserEvent::PipelineFinished {
                            pipeline: PipelineHandle::new(uuid),
                        },
                    ));
                }
                info!(pipeline_uuid = %uuid, "invoking pipeline with spec");

                if self.runspace_pool.spec_needs_key_exchange(&spec) {
                    info!(
                        pipeline_uuid = %uuid,
                        "deferring pipeline invoke carrying SecureString until PSRP session key is established"
                    );
                    if let Some(send_xmls) = self
                        .runspace_pool
                        .defer_invoke_for_key_exchange(uuid, spec)?
                    {
                        return self.enqueue_send_sequence(
                            send_xmls,
                            Some(DesiredStream::runspace_pool_streams()),
                        );
                    }
                    return Ok(ActiveSessionOutput::OperationSuccess);
                }

                // Single operation: create, populate, and invoke pipeline
                let invoke_xml = self.runspace_pool.invoke_spec(uuid, spec)?;
                info!(xml_length = invoke_xml.len(), "built invoke XML request");
                info!(unencrypted_invoke_xml = %invoke_xml, "outgoing unencrypted invoke SOAP");

                // Send the invoke request
                let send_invoke = self.connection_pool.send(&invoke_xml)?;
                if self.runspace_pool.pipeline_has_pending_sends(uuid) {
                    self.outstanding_command_conns
                        .insert(send_invoke.get_connection_id());
                }
                info!(invoke_request = ?send_invoke, "queued invoke request");

                Ok(ActiveSessionOutput::SendBack(vec![send_invoke]))
            }

            UserOperation::KillPipeline { pipeline } => {
                info!(pipeline_id = %pipeline.id(), "killing pipeline");

                // If the pipeline was deferred waiting on PSRP key exchange, cancel it
                // before it is ever created on the server and emit PipelineFinished immediately.
                if self.runspace_pool.cancel_deferred_invoke(pipeline.id()) {
                    info!(
                        pipeline_id = %pipeline.id(),
                        "cancelled deferred secure-string pipeline before Command creation"
                    );
                    return Ok(ActiveSessionOutput::UserEvent(
                        UserEvent::PipelineFinished { pipeline },
                    ));
                }

                // 1) Build the Signal request
                let kill_xml = self.runspace_pool.kill_pipeline(&pipeline);
                let kill_xml = match kill_xml {
                    Ok(kill_xml) => kill_xml,
                    Err(e) => {
                        error!(error = ?e, "failed to build kill XML");
                        return Ok(ActiveSessionOutput::Ignore);
                    }
                };

                info!(xml_length = kill_xml.len(), "built kill XML request");

                // 2) Send signal
                let ts_send = self.connection_pool.send(&kill_xml)?;
                info!(signal_request = ?ts_send, "queued signal request");

                Ok(ActiveSessionOutput::SendBack(vec![ts_send]))
            }
            UserOperation::SubmitHostResponse {
                submission, scope, ..
            } => {
                match submission {
                    Submission::Send(response) => match scope {
                        HostCallScope::Pipeline { command_id } => self.send_pipeline_host_response(
                            command_id,
                            response.call_id,
                            response.method,
                            response.method_result,
                            response.method_exception,
                        ),
                        HostCallScope::RunspacePool => self.send_runspace_pool_host_response(
                            response.call_id,
                            response.method,
                            response.method_result,
                            response.method_exception,
                        ),
                    },
                    Submission::NoSend => {
                        // Void method - no response needed
                        Ok(ActiveSessionOutput::OperationSuccess)
                    }
                }
            }

            UserOperation::CancelHostCall {
                scope,
                call_id,
                method,
                reason: _,
            } => {
                // send an error response back
                let err = Some(PsValue::Primitive(PsPrimitiveValue::Str(format!(
                    "Host call {call_id} was cancelled"
                ))));
                match scope {
                    HostCallScope::Pipeline { command_id } => {
                        self.send_pipeline_host_response(command_id, call_id, method, None, err)
                    }
                    HostCallScope::RunspacePool => {
                        self.send_runspace_pool_host_response(call_id, method, None, err)
                    }
                }
            }

            UserOperation::Disconnect => {
                info!("disconnecting runspace pool");
                if self.runspace_pool.state == crate::runspace_pool::RunspacePoolState::Opened
                    && (self.ordered_send_conn_id.is_some()
                        || !self.pending_ordered_sends.is_empty()
                        || !self.outstanding_command_conns.is_empty())
                {
                    info!(
                        "deferring Disconnect until in-flight Commands and ordered Sends settle (MS-PSRP §3.1.4.9)"
                    );
                    self.disconnect_requested_after_sends = true;
                    return Ok(ActiveSessionOutput::OperationSuccess);
                }
                self.begin_disconnect()
            }

            UserOperation::Reconnect => {
                info!("reconnecting runspace pool");
                let reconnect_xml = match self.runspace_pool.fire_reconnect() {
                    Ok(xml) => xml,
                    Err(e @ PwshCoreError::InvalidState(_)) => {
                        // Mistimed operation (e.g. still connected) — non-fatal.
                        warn!(error = %e, "ignoring mistimed Reconnect operation");
                        return Ok(ActiveSessionOutput::Ignore);
                    }
                    Err(e) => return Err(e),
                };
                let ts_send = self.connection_pool.send(&reconnect_xml)?;
                self.reconnect_conn_id = Some(ts_send.get_connection_id());
                Ok(ActiveSessionOutput::SendBack(vec![ts_send]))
            }

            UserOperation::Close => {
                info!("closing runspace pool shell (WS-Man Delete)");
                match self.runspace_pool.state {
                    crate::runspace_pool::RunspacePoolState::Closed => {
                        Ok(ActiveSessionOutput::SessionClosed { error: None })
                    }
                    crate::runspace_pool::RunspacePoolState::Closing => {
                        Ok(ActiveSessionOutput::OperationSuccess)
                    }
                    crate::runspace_pool::RunspacePoolState::Disconnecting
                    | crate::runspace_pool::RunspacePoolState::Connecting => {
                        info!(
                            state = ?self.runspace_pool.state,
                            "deferring Close until in-flight disconnect/reconnect settles"
                        );
                        self.close_requested_after_transition = true;
                        Ok(ActiveSessionOutput::OperationSuccess)
                    }
                    _ => self.begin_close(),
                }
            }

            UserOperation::SendPipelineInput { pipeline, value } => {
                if self.runspace_pool.state != crate::runspace_pool::RunspacePoolState::Opened {
                    warn!(
                        pipeline_id = %pipeline.id(),
                        state = ?self.runspace_pool.state,
                        "ignoring SendPipelineInput while runspace pool is not Opened"
                    );
                    return Ok(ActiveSessionOutput::Ignore);
                }
                let batches = match self.runspace_pool.enqueue_or_send_pipeline_input(
                    &pipeline,
                    crate::runspace_pool::pool::PendingPipelineInputOp::Input(value),
                ) {
                    Ok(batches) => batches,
                    Err(e @ PwshCoreError::InvalidState(_)) => {
                        // Pipeline finished or was cancelled before this input reached the loop;
                        // drop locally so unrelated pipelines and the session stay alive.
                        warn!(
                            pipeline_id = %pipeline.id(),
                            error = %e,
                            "ignoring late SendPipelineInput for finished/unknown pipeline"
                        );
                        return Ok(ActiveSessionOutput::Ignore);
                    }
                    Err(e) => return Err(e),
                };
                self.enqueue_many_send_sequences(batches)
            }

            UserOperation::EndPipelineInput { pipeline } => {
                if self.runspace_pool.state != crate::runspace_pool::RunspacePoolState::Opened {
                    warn!(
                        pipeline_id = %pipeline.id(),
                        state = ?self.runspace_pool.state,
                        "ignoring EndPipelineInput while runspace pool is not Opened"
                    );
                    return Ok(ActiveSessionOutput::Ignore);
                }
                let batches = match self.runspace_pool.enqueue_or_send_pipeline_input(
                    &pipeline,
                    crate::runspace_pool::pool::PendingPipelineInputOp::EndOfInput,
                ) {
                    Ok(batches) => batches,
                    Err(e @ PwshCoreError::InvalidState(_)) => {
                        warn!(
                            pipeline_id = %pipeline.id(),
                            error = %e,
                            "ignoring late EndPipelineInput for finished/unknown pipeline"
                        );
                        return Ok(ActiveSessionOutput::Ignore);
                    }
                    Err(e) => return Err(e),
                };
                self.enqueue_many_send_sequences(batches)
            }

            UserOperation::SetMaxRunspaces {
                max_runspaces,
                call_id,
            } => {
                if self.runspace_pool.state != crate::runspace_pool::RunspacePoolState::Opened {
                    return Ok(ActiveSessionOutput::PoolControlRejected {
                        call_id,
                        reason: format!(
                            "cannot run SetMaxRunspaces while runspace pool is {:?}",
                            self.runspace_pool.state
                        ),
                    });
                }
                let send_xmls = self
                    .runspace_pool
                    .send_set_max_runspaces(max_runspaces, call_id)?;
                self.enqueue_send_sequence(send_xmls, Some(DesiredStream::runspace_pool_streams()))
            }

            UserOperation::SetMinRunspaces {
                min_runspaces,
                call_id,
            } => {
                if self.runspace_pool.state != crate::runspace_pool::RunspacePoolState::Opened {
                    return Ok(ActiveSessionOutput::PoolControlRejected {
                        call_id,
                        reason: format!(
                            "cannot run SetMinRunspaces while runspace pool is {:?}",
                            self.runspace_pool.state
                        ),
                    });
                }
                let send_xmls = self
                    .runspace_pool
                    .send_set_min_runspaces(min_runspaces, call_id)?;
                self.enqueue_send_sequence(send_xmls, Some(DesiredStream::runspace_pool_streams()))
            }

            UserOperation::GetAvailableRunspaces { call_id } => {
                if self.runspace_pool.state != crate::runspace_pool::RunspacePoolState::Opened {
                    return Ok(ActiveSessionOutput::PoolControlRejected {
                        call_id,
                        reason: format!(
                            "cannot run GetAvailableRunspaces while runspace pool is {:?}",
                            self.runspace_pool.state
                        ),
                    });
                }
                let send_xmls = self.runspace_pool.send_get_available_runspaces(call_id)?;
                self.enqueue_send_sequence(send_xmls, Some(DesiredStream::runspace_pool_streams()))
            }

            UserOperation::ResetRunspaceState { call_id } => {
                if self.runspace_pool.state != crate::runspace_pool::RunspacePoolState::Opened {
                    return Ok(ActiveSessionOutput::PoolControlRejected {
                        call_id,
                        reason: format!(
                            "cannot run ResetRunspaceState while runspace pool is {:?}",
                            self.runspace_pool.state
                        ),
                    });
                }
                let send_xmls = self.runspace_pool.send_reset_runspace_state(call_id)?;
                self.enqueue_send_sequence(send_xmls, Some(DesiredStream::runspace_pool_streams()))
            }

            UserOperation::GetCommandMetadata { uuid, request } => {
                if self.runspace_pool.state != crate::runspace_pool::RunspacePoolState::Opened {
                    return Ok(ActiveSessionOutput::UserEvent(
                        UserEvent::PipelineFinished {
                            pipeline: PipelineHandle::new(uuid),
                        },
                    ));
                }
                let invoke_xml = self
                    .runspace_pool
                    .invoke_get_command_metadata(uuid, &request)?;
                let send_invoke = self.connection_pool.send(&invoke_xml)?;
                self.outstanding_command_conns
                    .insert(send_invoke.get_connection_id());
                Ok(ActiveSessionOutput::SendBack(vec![send_invoke]))
            }
        }
    }

    /// Server response → plaintext XML via pool → PSRP accept → outputs (events / more sends)
    #[instrument(skip(self, response), fields(
        conn_id = response.connection_id().inner(),
        status_code = response.response().status_code,
        body_length = response.response().body.len(),
        has_auth = response.authenticated.is_some()
    ))]
    pub fn accept_server_response(
        &mut self,
        response: HttpResponseTargeted,
    ) -> Result<Vec<ActiveSessionOutput>, crate::PwshCoreError> {
        info!("ActiveSession: processing server response");

        let conn_id = response.connection_id();
        // This connection's in-flight request has completed; note whether it was a Receive
        // or Command so a reauth retry can keep tracking on its new connection.
        let was_receive = self.outstanding_receive_conns.remove(&conn_id);
        let was_pool_receive = self.outstanding_pool_receive_conns.remove(&conn_id);
        let was_command = self.outstanding_command_conns.remove(&conn_id);

        // 0) Drop the one doomed straggler from a connection retired at disconnect time
        //    (e.g. the long-poll Receive that was in flight). This must run in ALL states,
        //    including after a reconnect returns the pool to Opened, so a late stale fault
        //    cannot reach the normal PSRP path and kill the session.
        if self.retired_conn_ids.remove(&conn_id) {
            warn!(
                conn_id = conn_id.inner(),
                "ignoring straggler response from a connection retired at disconnect"
            );
            // The straggler bypasses ConnectionPool::accept, so drop the pool entry
            // explicitly to avoid leaking its Pending/SSPI state across reconnect cycles.
            self.connection_pool.discard(conn_id);
            return Ok(vec![ActiveSessionOutput::Ignore]);
        }

        // 1) Decrypt & state-transition inside the pool, get plaintext SOAP
        let xml_body = match self.connection_pool.accept(response)? {
            ConnectionPoolAccept::Body(xml_body) => xml_body,
            ConnectionPoolAccept::SendBack(reqs) => {
                use crate::runspace_pool::RunspacePoolState;
                // A reauth retry (e.g. 401) moves the operation to a fresh connection.
                // During a disconnect/reconnect, follow the tracked conn id to the retry's
                // connection so the eventual response is still recognized; drop retries for
                // non-tracked transitional traffic (the dying in-flight Receive), which the
                // fail-closed routing would otherwise ignore anyway.
                match self.runspace_pool.state {
                    RunspacePoolState::Disconnecting
                        if self.disconnect_conn_id == Some(conn_id) =>
                    {
                        if let Some(retry) = reqs.first() {
                            self.disconnect_conn_id = Some(retry.get_connection_id());
                        }
                    }
                    RunspacePoolState::Connecting if self.reconnect_conn_id == Some(conn_id) => {
                        if let Some(retry) = reqs.first() {
                            self.reconnect_conn_id = Some(retry.get_connection_id());
                        }
                    }
                    RunspacePoolState::Closing if self.close_conn_id == Some(conn_id) => {
                        if let Some(retry) = reqs.first() {
                            self.close_conn_id = Some(retry.get_connection_id());
                        }
                    }
                    RunspacePoolState::Disconnecting
                    | RunspacePoolState::Disconnected
                    | RunspacePoolState::Connecting
                    | RunspacePoolState::Closing
                    | RunspacePoolState::Closed => {
                        warn!(
                            conn_id = conn_id.inner(),
                            "dropping reauth retry for non-tracked traffic during disconnect/reconnect/close"
                        );
                        // The dropped retry connection(s) won't be sent or accepted; drop
                        // their pool entries so they don't leak as Pending.
                        for retry in &reqs {
                            self.connection_pool.discard(retry.get_connection_id());
                        }
                        return Ok(vec![ActiveSessionOutput::Ignore]);
                    }
                    _ => {}
                }
                // If the original request was an ordered multi-envelope Send, follow its
                // connection ID across the reauth retry so the next fragment still triggers.
                if self.ordered_send_conn_id == Some(conn_id)
                    && let Some(retry) = reqs.first()
                {
                    self.ordered_send_conn_id = Some(retry.get_connection_id());
                }
                // If the original request was a Receive, its reauth retry carries the same
                // long-poll on a new connection — keep tracking it so a later Disconnect
                // retires it (and its stale response can't reach normal processing).
                if was_receive {
                    for retry in &reqs {
                        let retry_id = retry.get_connection_id();
                        self.outstanding_receive_conns.insert(retry_id);
                        if was_pool_receive {
                            self.outstanding_pool_receive_conns.insert(retry_id);
                        }
                    }
                }
                if was_command {
                    for retry in &reqs {
                        self.outstanding_command_conns
                            .insert(retry.get_connection_id());
                    }
                }
                return Ok(vec![ActiveSessionOutput::SendBack(reqs)]);
            }
        };

        // Capture whether THIS response completed the in-flight ordered Send BEFORE
        // step 4 can allocate/reuse the same idle ConnectionId for a new Send.
        let completed_ordered_send = self.ordered_send_conn_id == Some(conn_id);
        if completed_ordered_send {
            self.ordered_send_conn_id = None;
        }

        // Log the full decrypted response for error analysis when needed
        if xml_body.contains("<s:Fault") || xml_body.contains("HTTP 5") || xml_body.len() < 500 {
            warn!(
                decrypted_xml = %xml_body,
                decrypted_xml_length = xml_body.len(),
                "decrypted server response (full content logged for debugging)"
            );
        } else {
            info!(
                decrypted_xml_length = xml_body.len(),
                "decrypted server response"
            );
        }

        // 2) While a disconnect/reconnect is in progress, responses are routed to
        //    the dedicated pool accept methods instead of the PSRP receive path.
        match self.runspace_pool.state {
            crate::runspace_pool::RunspacePoolState::Disconnecting => {
                return self.accept_response_while_disconnecting(&xml_body, conn_id);
            }
            crate::runspace_pool::RunspacePoolState::Disconnected => {
                // Late traffic from connections that were in flight when the shell
                // was disconnected (e.g. the long-poll Receive). Drop it.
                warn!(
                    body_length = xml_body.len(),
                    "dropping server traffic while runspace pool is disconnected"
                );
                return Ok(vec![ActiveSessionOutput::Ignore]);
            }
            crate::runspace_pool::RunspacePoolState::Connecting => {
                return self.accept_response_while_connecting(&xml_body, conn_id);
            }
            crate::runspace_pool::RunspacePoolState::Closing => {
                return self.accept_response_while_closing(&xml_body, conn_id);
            }
            crate::runspace_pool::RunspacePoolState::Closed => {
                warn!(
                    body_length = xml_body.len(),
                    "dropping server traffic while runspace pool is closed"
                );
                return Ok(vec![ActiveSessionOutput::Ignore]);
            }
            _ => {}
        }

        // 3) Feed PSRP
        let results = self.runspace_pool.accept_response(&xml_body).map_err(|e| {
            error!("RunspacePool.accept_response failed: {:#}", e);
            e
        })?;

        info!(result_count = results.len(), "PSRP processed response");

        // 4) Translate PSRP results to outputs
        let mut outs = Vec::new();
        for (idx, res_accepted) in results.into_iter().enumerate() {
            info!(index = idx, "processing PSRP result");
            match res_accepted {
                AcceptResponsResult::ReceiveResponse { desired_streams } => {
                    info!(streams = ?desired_streams, "deferring receive to session loop");
                    outs.push(ActiveSessionOutput::PendingReceive { desired_streams });
                }
                AcceptResponsResult::SendOnly { send_xmls } => {
                    info!(
                        envelope_count = send_xmls.len(),
                        "queued send-only (deferred Command invoke)"
                    );
                    outs.push(self.enqueue_send_sequence(send_xmls, None)?);
                }
                AcceptResponsResult::SendThenReceive {
                    send_xmls,
                    desired_streams,
                } => {
                    info!(
                        envelope_count = send_xmls.len(),
                        "queued send-then-receive (key exchange / control / overflow fragments)"
                    );
                    outs.push(self.enqueue_send_sequence(send_xmls, Some(desired_streams))?);
                }
                AcceptResponsResult::PipelineCreated(pipeline) => {
                    outs.push(ActiveSessionOutput::UserEvent(UserEvent::PipelineCreated {
                        pipeline,
                    }));
                }
                AcceptResponsResult::PipelineFinished(pipeline) => {
                    info!(pipeline_id= %pipeline.id(),"pipeline finished");
                    outs.push(ActiveSessionOutput::UserEvent(
                        UserEvent::PipelineFinished { pipeline },
                    ));
                }
                AcceptResponsResult::HostCall(host_call) => {
                    info!(call_id=host_call.call_id(),method= %host_call.method_name(),"received host call");
                    outs.push(ActiveSessionOutput::HostCall(host_call));
                }
                AcceptResponsResult::PipelineOutput { output, handle } => {
                    info!(pipeline_id= %handle.id(),output_type= ?output,"pipeline output received");
                    outs.push(ActiveSessionOutput::UserEvent(UserEvent::PipelineOutput {
                        pipeline: handle,
                        output,
                    }));
                }
                AcceptResponsResult::ErrorRecord {
                    error_record,
                    handle,
                } => {
                    info!(pipeline_id= %handle.id(),error_record = ?error_record, "ErrorRecord received");
                    outs.push(ActiveSessionOutput::UserEvent(UserEvent::ErrorRecord {
                        error_record,
                        handle,
                    }));
                }
                AcceptResponsResult::PipelineRecord { record, handle } => {
                    outs.push(ActiveSessionOutput::UserEvent(UserEvent::PipelineRecord {
                        pipeline: handle,
                        record,
                    }));
                }
                AcceptResponsResult::RunspaceAvailability(avail) => {
                    outs.push(ActiveSessionOutput::RunspaceAvailability(avail));
                }
                AcceptResponsResult::PsrpUserEvent(ev) => {
                    outs.push(ActiveSessionOutput::PsrpUserEvent(ev));
                }
            }
        }

        // 5) If this response completed an envelope in an ordered multi-envelope Send
        //    sequence, advance to the next envelope (and emit any trailing Receive).
        if completed_ordered_send && self.ordered_send_conn_id.is_none() {
            outs.extend(self.advance_ordered_sends()?);
        }

        // 6) If a Disconnect was deferred waiting for Commands/Sends to settle, fire it now.
        if self.disconnect_requested_after_sends
            && self.ordered_send_conn_id.is_none()
            && self.pending_ordered_sends.is_empty()
            && self.outstanding_command_conns.is_empty()
        {
            self.disconnect_requested_after_sends = false;
            outs.push(self.begin_disconnect()?);
        }

        outs.sort();
        info!(output_count = outs.len(), "returning ActiveSession outputs");
        Ok(outs)
    }

    /// Classify a transport-level error (e.g. TCP reset) on an in-flight connection.
    ///
    /// While a Disconnect is in flight the dying long-poll Receive (or other
    /// stale connections) may fail at the transport level instead of answering
    /// with a SOAP fault; those failures are tolerated. A failure on the
    /// connection carrying the Disconnect/Reconnect itself aborts that
    /// operation so the pool does not stay stuck in a transitional state.
    pub fn handle_transport_error(&mut self, conn_id: ConnectionId) -> TransportErrorDisposition {
        use crate::runspace_pool::RunspacePoolState;

        // The failed request completed; drop any Receive/Command/ordered-Send tracking.
        self.outstanding_receive_conns.remove(&conn_id);
        self.outstanding_pool_receive_conns.remove(&conn_id);
        self.outstanding_command_conns.remove(&conn_id);
        if self.ordered_send_conn_id == Some(conn_id) {
            self.ordered_send_conn_id = None;
        }

        // A doomed straggler from a connection retired at disconnect time (e.g. the dying
        // long-poll Receive) is tolerated in any state, including after a reconnect has
        // returned the pool to Opened.
        if self.retired_conn_ids.remove(&conn_id) {
            warn!(
                conn_id = conn_id.inner(),
                "tolerating straggler transport error from a connection retired at disconnect"
            );
            self.connection_pool.discard(conn_id);
            return TransportErrorDisposition::Tolerated;
        }

        let disposition = match self.runspace_pool.state {
            RunspacePoolState::Disconnecting if self.disconnect_conn_id == Some(conn_id) => {
                self.disconnect_conn_id = None;
                self.runspace_pool.abort_disconnect();
                error!(
                    conn_id = conn_id.inner(),
                    "transport error on the Disconnect connection; reverting runspace pool to Opened"
                );
                TransportErrorDisposition::DisconnectAborted
            }
            state @ (RunspacePoolState::Disconnecting | RunspacePoolState::Disconnected) => {
                warn!(
                    conn_id = conn_id.inner(),
                    ?state,
                    "tolerating transport error on dying connection during disconnect"
                );
                TransportErrorDisposition::Tolerated
            }
            RunspacePoolState::Connecting if self.reconnect_conn_id == Some(conn_id) => {
                self.reconnect_conn_id = None;
                self.runspace_pool.abort_reconnect();
                error!(
                    conn_id = conn_id.inner(),
                    "transport error on the Reconnect connection; reverting runspace pool to Disconnected"
                );
                TransportErrorDisposition::ReconnectAborted
            }
            state @ RunspacePoolState::Connecting => {
                // A non-reconnect connection failing while reconnecting is the dying
                // pre-disconnect Receive (the response path ignores its traffic too);
                // tolerate it and keep waiting for the tracked ReconnectResponse.
                warn!(
                    conn_id = conn_id.inner(),
                    ?state,
                    "tolerating transport error on dying connection during reconnect"
                );
                TransportErrorDisposition::Tolerated
            }
            RunspacePoolState::Closing if self.close_conn_id == Some(conn_id) => {
                self.close_conn_id = None;
                self.runspace_pool.mark_closed();
                warn!(
                    conn_id = conn_id.inner(),
                    "transport error on the Close (Delete) connection; marking runspace pool Closed"
                );
                TransportErrorDisposition::CloseFailed
            }
            state @ (RunspacePoolState::Closing | RunspacePoolState::Closed) => {
                warn!(
                    conn_id = conn_id.inner(),
                    ?state,
                    "tolerating transport error on dying connection during close"
                );
                TransportErrorDisposition::Tolerated
            }
            state => {
                error!(
                    conn_id = conn_id.inner(),
                    ?state,
                    "fatal transport error on connection"
                );
                TransportErrorDisposition::Fatal
            }
        };

        // The failed connection won't be processed by ConnectionPool::accept; drop its pool
        // entry so its Pending/SSPI state doesn't leak. (A Fatal error ends the session.)
        if disposition != TransportErrorDisposition::Fatal {
            self.connection_pool.discard(conn_id);
        }
        disposition
    }

    /// Handle a server response that arrives while a Disconnect is in flight.
    ///
    /// Besides the DisconnectResponse itself, the long-poll Receive that was in
    /// flight when the Disconnect was issued typically completes with a fault or
    /// unrelated body once the server tears the shell down — tolerate that
    /// traffic instead of failing the session. A fault arriving on the connection
    /// that carries the Disconnect itself means the Disconnect failed: abort it
    /// so the pool does not stay stuck in `Disconnecting` forever.
    fn accept_response_while_disconnecting(
        &mut self,
        xml_body: &str,
        conn_id: ConnectionId,
    ) -> Result<Vec<ActiveSessionOutput>, crate::PwshCoreError> {
        // Fail closed: only the tracked disconnect connection may complete or abort the
        // disconnect. Traffic on any other connection (the dying in-flight Receive) is
        // tolerated and ignored — it must never be able to flip the pool to Disconnected
        // (premature completion) nor abort it.
        if self.disconnect_conn_id != Some(conn_id) {
            warn!(
                conn_id = conn_id.inner(),
                disconnect_conn_id = self.disconnect_conn_id.map(|id| id.inner()),
                body_length = xml_body.len(),
                "ignoring non-disconnect traffic while disconnecting (expected in-flight Receive teardown)"
            );
            return Ok(vec![ActiveSessionOutput::Ignore]);
        }

        let mut outs = match self.runspace_pool.accept_disconnect_response(xml_body) {
            Ok(()) => {
                self.disconnect_conn_id = None;
                vec![ActiveSessionOutput::OperationSuccess]
            }
            Err(PwshCoreError::InvalidResponse(reason)) => {
                // The Disconnect request itself received the wrong shape of response:
                // revert to Opened so the session loop surfaces the failed disconnect
                // instead of remaining stuck in Disconnecting.
                self.disconnect_conn_id = None;
                self.runspace_pool.abort_disconnect();
                error!(
                    reason = %reason,
                    body = %xml_body,
                    conn_id = conn_id.inner(),
                    "Disconnect request returned an invalid response; reverting runspace pool to Opened"
                );
                if self.close_requested_after_transition {
                    Vec::new()
                } else {
                    vec![ActiveSessionOutput::PendingReceive {
                        desired_streams: self.runspace_pool.compute_active_desired_streams(),
                    }]
                }
            }
            Err(PwshCoreError::SoapFault { code, reason }) => {
                // The Disconnect request faulted: revert the pool to Opened. The session
                // loop observes the Disconnecting → Opened transition and surfaces the
                // failure to the user.
                self.disconnect_conn_id = None;
                self.runspace_pool.abort_disconnect();
                error!(
                    %code,
                    %reason,
                    conn_id = conn_id.inner(),
                    "Disconnect request faulted; reverting runspace pool to Opened"
                );
                if self.close_requested_after_transition {
                    Vec::new()
                } else {
                    vec![ActiveSessionOutput::PendingReceive {
                        desired_streams: self.runspace_pool.compute_active_desired_streams(),
                    }]
                }
            }
            Err(e) => return Err(e),
        };

        if let Some(close_out) = self.take_deferred_close()? {
            outs.push(close_out);
        }
        Ok(outs)
    }

    /// Handle a server response that arrives while a Reconnect is in flight.
    ///
    /// Late traffic from the pre-disconnect Receive can race ahead of the
    /// ReconnectResponse. Only the tracked reconnect connection is allowed to
    /// complete the reconnect; everything else is discarded like disconnected
    /// state traffic.
    fn accept_response_while_connecting(
        &mut self,
        xml_body: &str,
        conn_id: ConnectionId,
    ) -> Result<Vec<ActiveSessionOutput>, crate::PwshCoreError> {
        // Fail closed: only the tracked reconnect connection may complete the reconnect.
        // Anything else — including the case where no reconnect connection is tracked — is
        // late pre-disconnect traffic and must never be allowed to flip the pool to Opened
        // against a dead shell.
        if self.reconnect_conn_id != Some(conn_id) {
            warn!(
                conn_id = conn_id.inner(),
                reconnect_conn_id = self.reconnect_conn_id.map(|id| id.inner()),
                body_length = xml_body.len(),
                "dropping non-reconnect traffic while runspace pool is reconnecting"
            );
            return Ok(vec![ActiveSessionOutput::Ignore]);
        }

        let mut outs = match self.runspace_pool.accept_reconnect_response(xml_body) {
            Ok(()) => {
                self.reconnect_conn_id = None;
                if self.close_requested_after_transition {
                    vec![ActiveSessionOutput::OperationSuccess]
                } else {
                    // The pre-disconnect Receive is gone; schedule a fresh Receive covering
                    // surviving pipelines (plus the pool stream when none) so the session loop
                    // resumes the receive loop.
                    vec![
                        ActiveSessionOutput::OperationSuccess,
                        ActiveSessionOutput::PendingReceive {
                            desired_streams: self.runspace_pool.compute_active_desired_streams(),
                        },
                    ]
                }
            }
            Err(PwshCoreError::InvalidResponse(reason)) => {
                // The Reconnect request itself received the wrong shape of response: revert
                // to Disconnected so the session loop surfaces ReconnectFailed instead of
                // remaining stuck in Connecting.
                self.reconnect_conn_id = None;
                self.runspace_pool.abort_reconnect();
                error!(
                    reason = %reason,
                    body = %xml_body,
                    conn_id = conn_id.inner(),
                    "Reconnect request returned an invalid response; reverting runspace pool to Disconnected"
                );
                vec![ActiveSessionOutput::Ignore]
            }
            Err(PwshCoreError::SoapFault { code, reason }) => {
                // The Reconnect request faulted (e.g. the shell is gone): revert to
                // Disconnected. The session loop observes Connecting → Disconnected and
                // surfaces ReconnectFailed to the user.
                self.reconnect_conn_id = None;
                self.runspace_pool.abort_reconnect();
                error!(
                    %code,
                    %reason,
                    conn_id = conn_id.inner(),
                    "Reconnect request faulted; reverting runspace pool to Disconnected"
                );
                vec![ActiveSessionOutput::Ignore]
            }
            Err(e) => return Err(e),
        };

        if let Some(close_out) = self.take_deferred_close()? {
            outs.push(close_out);
        }
        Ok(outs)
    }

    /// Initiate MS-WSMV Disconnect and retire in-flight Receive connections.
    fn begin_disconnect(&mut self) -> Result<ActiveSessionOutput, crate::PwshCoreError> {
        let disconnect_xml = match self.runspace_pool.fire_disconnect() {
            Ok(xml) => xml,
            Err(e @ PwshCoreError::InvalidState(_)) => {
                warn!(error = %e, "ignoring mistimed Disconnect operation");
                return Ok(ActiveSessionOutput::Ignore);
            }
            Err(e) => return Err(e),
        };
        let ts_send = self.connection_pool.send(&disconnect_xml)?;
        self.disconnect_conn_id = Some(ts_send.get_connection_id());
        self.outstanding_pool_receive_conns.clear();
        let doomed: Vec<ConnectionId> = self.outstanding_receive_conns.drain().collect();
        self.retire_connections(doomed);
        Ok(ActiveSessionOutput::SendBack(vec![ts_send]))
    }

    /// Initiate WS-Transfer `Delete` for the pool's shell and retire in-flight Receives.
    fn begin_close(&mut self) -> Result<ActiveSessionOutput, crate::PwshCoreError> {
        self.disconnect_requested_after_sends = false;
        let delete_xml = self.runspace_pool.fire_close()?;
        let ts_send = self.connection_pool.send(&delete_xml)?;
        self.close_conn_id = Some(ts_send.get_connection_id());
        self.ordered_send_conn_id = None;
        self.pending_ordered_sends.clear();
        self.outstanding_command_conns.clear();
        self.outstanding_pool_receive_conns.clear();
        let doomed: Vec<ConnectionId> = self.outstanding_receive_conns.drain().collect();
        self.retire_connections(doomed);
        Ok(ActiveSessionOutput::SendBack(vec![ts_send]))
    }

    /// If a `UserOperation::Close` was deferred while a Disconnect or Reconnect
    /// was in flight, fire the WS-Transfer `Delete` now that the transition settled.
    pub fn take_deferred_close(
        &mut self,
    ) -> Result<Option<ActiveSessionOutput>, crate::PwshCoreError> {
        if !self.close_requested_after_transition {
            return Ok(None);
        }
        self.close_requested_after_transition = false;
        self.begin_close().map(Some)
    }

    /// Handle a server response that arrives while a Close (WS-Transfer Delete) is in flight.
    ///
    /// Stragglers from pre-close connections are ignored. Only the tracked close connection
    /// completes the close. If the Delete request itself faults (other than `InvalidSelectors`,
    /// which `accept_delete_response` treats as already closed), propagate the error text inside
    /// `SessionClosed { error: Some(...) }` while still finalizing `Closed`.
    fn accept_response_while_closing(
        &mut self,
        xml_body: &str,
        conn_id: ConnectionId,
    ) -> Result<Vec<ActiveSessionOutput>, crate::PwshCoreError> {
        if self.close_conn_id != Some(conn_id) {
            warn!(
                conn_id = conn_id.inner(),
                close_conn_id = self.close_conn_id.map(|id| id.inner()),
                body_length = xml_body.len(),
                "ignoring non-close traffic while closing (expected in-flight Receive teardown)"
            );
            return Ok(vec![ActiveSessionOutput::Ignore]);
        }

        self.close_conn_id = None;
        match self.runspace_pool.accept_delete_response(xml_body) {
            Ok(()) => Ok(vec![ActiveSessionOutput::SessionClosed { error: None }]),
            Err(PwshCoreError::SoapFault { code, reason }) => {
                warn!(
                    %code,
                    %reason,
                    conn_id = conn_id.inner(),
                    "Delete request faulted; marking runspace pool Closed and surfacing error"
                );
                self.runspace_pool.mark_closed();
                Ok(vec![ActiveSessionOutput::SessionClosed {
                    error: Some(format!("WS-Man Delete fault ({code}): {reason}")),
                }])
            }
            Err(PwshCoreError::InvalidResponse(reason)) => {
                warn!(
                    reason = %reason,
                    conn_id = conn_id.inner(),
                    "Delete request returned unexpected response; marking runspace pool Closed and surfacing error"
                );
                self.runspace_pool.mark_closed();
                Ok(vec![ActiveSessionOutput::SessionClosed {
                    error: Some(format!("WS-Man Delete invalid response: {reason}")),
                }])
            }
            Err(e) => {
                self.runspace_pool.mark_closed();
                Err(e)
            }
        }
    }

    /// Build + send a pipeline host response, then queue a receive for that pipeline.
    #[instrument(skip(self, result, error), fields(command_id = %command_id, call_id, method = ?method))]
    fn send_pipeline_host_response(
        &mut self,
        command_id: uuid::Uuid,
        call_id: i64,
        method: ironposh_psrp::RemoteHostMethodId,
        result: Option<PsValue>,
        error: Option<PsValue>,
    ) -> Result<ActiveSessionOutput, crate::PwshCoreError> {
        use ironposh_psrp::PipelineHostResponse;

        // void methods: nothing to send
        if result.is_none() && error.is_none() {
            info!("void method, no response to send");
            return Ok(ActiveSessionOutput::OperationSuccess);
        }

        let mut result = result;
        let mut error = error;
        if let Some(v) = result.as_mut() {
            self.runspace_pool.encrypt_secure_strings_in_value(v)?;
        }
        if let Some(v) = error.as_mut() {
            self.runspace_pool.encrypt_secure_strings_in_value(v)?;
        }

        info!("building pipeline host response");
        let host_resp = PipelineHostResponse::builder()
            .call_id(call_id)
            .method(method)
            .method_result_opt(result)
            .method_exception_opt(error)
            .build();

        // 1) Fragment into MaxEnvelopeSize-bounded SOAP XML envelopes
        let send_xmls = self
            .runspace_pool
            .send_pipeline_host_response(command_id, &host_resp)?;
        info!(envelope_count = send_xmls.len(), "built host response XML");

        // 2) Send (sequentially if multi-envelope), then receive for this pipeline's streams
        self.enqueue_send_sequence(send_xmls, Some(DesiredStream::pipeline_streams(command_id)))
    }

    /// Build + send a runspace-pool host response, then queue a receive for pool streams.
    #[instrument(skip(self, result, error), fields(call_id, method = ?method))]
    fn send_runspace_pool_host_response(
        &mut self,
        call_id: i64,
        method: ironposh_psrp::RemoteHostMethodId,
        result: Option<PsValue>,
        error: Option<PsValue>,
    ) -> Result<ActiveSessionOutput, crate::PwshCoreError> {
        use ironposh_psrp::RunspacePoolHostResponse;

        // void methods: nothing to send
        if result.is_none() && error.is_none() {
            info!("void method, no response to send");
            return Ok(ActiveSessionOutput::OperationSuccess);
        }

        let mut result = result;
        let mut error = error;
        if let Some(v) = result.as_mut() {
            self.runspace_pool.encrypt_secure_strings_in_value(v)?;
        }
        if let Some(v) = error.as_mut() {
            self.runspace_pool.encrypt_secure_strings_in_value(v)?;
        }

        info!("building runspace pool host response");
        let host_resp = RunspacePoolHostResponse::builder()
            .call_id(call_id)
            .method(method)
            .method_result_opt(result)
            .method_exception_opt(error)
            .build();

        // 1) Fragment into MaxEnvelopeSize-bounded SOAP XML envelopes
        let send_xmls = self
            .runspace_pool
            .send_runspace_pool_host_response(&host_resp)?;
        info!(
            envelope_count = send_xmls.len(),
            "built pool host response XML"
        );

        // 2) Send (sequentially if multi-envelope), then receive for pool streams
        self.enqueue_send_sequence(send_xmls, Some(DesiredStream::runspace_pool_streams()))
    }

    /// Enqueue zero or more ordered WS-Man `Send` batches produced by a single
    /// client operation (e.g., flushed pipeline inputs plus an optional key-exchange send).
    fn enqueue_many_send_sequences(
        &mut self,
        batches: Vec<(Vec<String>, Option<Vec<DesiredStream>>)>,
    ) -> Result<ActiveSessionOutput, crate::PwshCoreError> {
        if batches.is_empty() {
            return Ok(ActiveSessionOutput::OperationSuccess);
        }
        let mut iter = batches.into_iter();
        let (first_xmls, first_recv) = iter.next().expect("non-empty checked");
        let first_out = self.enqueue_send_sequence(first_xmls, first_recv)?;
        for (xmls, recv) in iter {
            if !xmls.is_empty() {
                self.pending_ordered_sends.push_back(OrderedSendBatch {
                    envelopes: xmls.into(),
                    then_receive: recv,
                });
            }
        }
        Ok(first_out)
    }

    /// Enqueue one or more ordered WS-Man `Send` envelopes with an optional trailing
    /// Receive. Every dispatched envelope is tracked via `ordered_send_conn_id` until
    /// acknowledged so consecutive sends (including single-envelope `PipelineInput` +
    /// `EndOfPipelineInput` in parallel mode) never overtake each other.
    fn enqueue_send_sequence(
        &mut self,
        mut send_xmls: Vec<String>,
        then_receive: Option<Vec<DesiredStream>>,
    ) -> Result<ActiveSessionOutput, crate::PwshCoreError> {
        if send_xmls.is_empty() {
            return Ok(then_receive
                .map_or(ActiveSessionOutput::OperationSuccess, |desired_streams| {
                    ActiveSessionOutput::PendingReceive { desired_streams }
                }));
        }

        if send_xmls.len() == 1
            && self.ordered_send_conn_id.is_none()
            && self.pending_ordered_sends.is_empty()
        {
            let xml = send_xmls.remove(0);
            let ts_send = self.connection_pool.send(&xml)?;
            self.ordered_send_conn_id = Some(ts_send.get_connection_id());
            return Ok(match then_receive {
                Some(then_receive_streams) => ActiveSessionOutput::SendAndThenReceive {
                    send_request: ts_send,
                    then_receive_streams,
                },
                None => ActiveSessionOutput::SendBack(vec![ts_send]),
            });
        }

        self.pending_ordered_sends.push_back(OrderedSendBatch {
            envelopes: send_xmls.into(),
            then_receive,
        });

        if self.ordered_send_conn_id.is_some() {
            return Ok(ActiveSessionOutput::OperationSuccess);
        }

        let outs = self.advance_ordered_sends()?;
        Ok(outs
            .into_iter()
            .next()
            .unwrap_or(ActiveSessionOutput::OperationSuccess))
    }

    /// Emit the next SOAP envelope from `pending_ordered_sends` (tracking it via
    /// `ordered_send_conn_id`), plus any trailing `PendingReceive` from batches that
    /// just finished — continuing through finished batches so a queued subsequent
    /// batch is never stalled.
    fn advance_ordered_sends(&mut self) -> Result<Vec<ActiveSessionOutput>, crate::PwshCoreError> {
        let mut outs = Vec::new();
        while let Some(front) = self.pending_ordered_sends.front_mut() {
            if let Some(next_xml) = front.envelopes.pop_front() {
                let is_last_in_batch = front.envelopes.is_empty();
                let ts_send = self.connection_pool.send(&next_xml)?;
                self.ordered_send_conn_id = Some(ts_send.get_connection_id());
                if is_last_in_batch {
                    let batch = self
                        .pending_ordered_sends
                        .pop_front()
                        .expect("front checked");
                    outs.push(match batch.then_receive {
                        Some(then_receive_streams) => ActiveSessionOutput::SendAndThenReceive {
                            send_request: ts_send,
                            then_receive_streams,
                        },
                        None => ActiveSessionOutput::SendBack(vec![ts_send]),
                    });
                } else {
                    outs.push(ActiveSessionOutput::SendBack(vec![ts_send]));
                }
                break;
            }
            let finished = self
                .pending_ordered_sends
                .pop_front()
                .expect("front checked");
            if let Some(desired_streams) = finished.then_receive {
                outs.push(ActiveSessionOutput::PendingReceive { desired_streams });
            }
        }
        Ok(outs)
    }
}
