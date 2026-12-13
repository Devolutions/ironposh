use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
};

use base64::Engine;
use ironposh_psrp::{
    ApartmentState, ApplicationArguments, ApplicationPrivateData, ConnectRunspacePool,
    CreatePipeline, Defragmenter, ErrorRecord, HostInfo, InitRunspacePool, PSThreadOptions,
    PipelineOutput, SessionCapability, fragmentation,
};
use ironposh_winrm::ws_management::{OptionSetValue, WsMan};
use rsa::RsaPrivateKey;
use tracing::{debug, info, instrument, trace, warn};

use uuid::Uuid;

use crate::{
    PwshCoreError,
    host::HostCall,
    pipeline::{Pipeline, PipelineCommand},
    powershell::PipelineHandle,
    runspace::win_rs::WinRunspace,
    runspace_pool::PsInvocationState,
};

use super::enums::RunspacePoolState;

const PROTOCOL_VERSION: &str = "2.3";
const PS_VERSION: &str = "2.0";
const SERIALIZATION_VERSION: &str = "1.1.0.1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredStream {
    name: String,
    command_id: Option<Uuid>,
}
impl DesiredStream {
    pub(crate) fn new(name: impl Into<String>, command_id: Option<Uuid>) -> Self {
        Self {
            name: name.into(),
            command_id,
        }
    }

    #[cfg(any(test, feature = "test-helpers"))]
    pub fn test_new(name: impl Into<String>, command_id: Option<Uuid>) -> Self {
        Self {
            name: name.into(),
            command_id,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn command_id(&self) -> Option<&Uuid> {
        self.command_id.as_ref()
    }

    pub(crate) fn runspace_pool_streams() -> Vec<Self> {
        vec![Self {
            name: "stdout".to_string(),
            command_id: None,
        }]
    }

    pub(crate) fn pipeline_streams(command_id: Uuid) -> Vec<Self> {
        vec![Self {
            name: "stdout".to_string(),
            command_id: Some(command_id),
        }]
    }

    pub(crate) fn stdout_for_command(command_id: Uuid) -> Self {
        Self {
            name: "stdout".to_string(),
            command_id: Some(command_id),
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum AcceptResponsResult {
    ReceiveResponse {
        desired_streams: Vec<DesiredStream>,
    },
    SendOnly {
        send_xmls: Vec<String>,
    },
    SendThenReceive {
        send_xmls: Vec<String>,
        desired_streams: Vec<DesiredStream>,
    },
    PipelineCreated(PipelineHandle),
    PipelineFinished(PipelineHandle),
    HostCall(HostCall),
    PipelineOutput {
        output: PipelineOutput,
        handle: PipelineHandle,
    },
    ErrorRecord {
        error_record: ErrorRecord,
        handle: PipelineHandle,
    },
    PipelineRecord {
        record: crate::psrp_record::PsrpRecord,
        handle: PipelineHandle,
    },
    RunspaceAvailability(ironposh_psrp::RunspaceAvailability),
    PsrpUserEvent(Box<ironposh_psrp::PsrpUserEvent>),
}

pub(crate) type SendBatch = (Vec<String>, Option<Vec<DesiredStream>>);

#[derive(Debug)]
pub(crate) enum PendingPipelineInputOp {
    Input(ironposh_psrp::PsValue),
    EndOfInput,
}

#[derive(Debug)]
pub struct RunspacePool {
    pub(super) id: uuid::Uuid,
    pub(crate) state: RunspacePoolState,
    pub(super) min_runspaces: usize,
    pub(super) max_runspaces: usize,
    pub(super) thread_options: PSThreadOptions,
    pub(super) apartment_state: ApartmentState,
    pub(super) host_info: HostInfo,
    pub(super) application_arguments: ApplicationArguments,
    pub(super) shell: WinRunspace,
    pub(super) connection: Arc<WsMan>,
    pub(super) defragmenter: Defragmenter,
    pub(super) application_private_data: Option<ApplicationPrivateData>,
    pub(super) session_capability: Option<SessionCapability>,
    pub(super) pipelines: HashMap<uuid::Uuid, Pipeline>,
    pub(super) fragmenter: fragmentation::Fragmenter,
    pub(super) desired_stream_is_pooling: bool,
    pub(super) key_exchange: Option<super::crypto::KeyExchangeState>,
    pub(super) psrp_key_exchange_pending: bool,
    pub(super) pending_host_calls: VecDeque<HostCall>,
    pub(super) pending_secure_invokes: VecDeque<(Uuid, crate::pipeline::PipelineSpec)>,
    pub(super) pending_pipeline_inputs: HashMap<Uuid, VecDeque<PendingPipelineInputOp>>,
}

impl RunspacePool {
    pub fn has_session_key(&self) -> bool {
        self.key_exchange
            .as_ref()
            .and_then(|s| s.session_key.as_ref())
            .is_some()
    }

    /// `true` when `pipeline_id` has unsent overflow `CreatePipeline` fragments
    /// or queued `PipelineInput` ops waiting for `CommandResponse`.
    pub(crate) fn pipeline_has_pending_sends(&self, pipeline_id: Uuid) -> bool {
        self.pipelines
            .get(&pipeline_id)
            .is_some_and(Pipeline::has_pending_create_fragments)
            || self
                .pending_pipeline_inputs
                .get(&pipeline_id)
                .is_some_and(|q| !q.is_empty())
    }

    /// `true` while a runspace-pool-level exchange (e.g. PSRP key exchange) is
    /// waiting on a server message over the runspace-pool stream.
    pub(crate) fn has_pending_pool_work(&self) -> bool {
        self.psrp_key_exchange_pending
    }

    /// Cancel a `CreatePipeline` that was deferred awaiting PSRP key exchange.
    /// Returns `true` if a deferred invoke for `id` was found and removed.
    pub(crate) fn cancel_deferred_invoke(&mut self, id: Uuid) -> bool {
        let before = self.pending_secure_invokes.len();
        self.pending_secure_invokes.retain(|(u, _)| *u != id);
        let removed = self.pending_secure_invokes.len() != before;
        if removed {
            self.pending_pipeline_inputs.remove(&id);
        }
        removed
    }

    pub fn encrypt_secure_strings_in_value(
        &self,
        value: &mut ironposh_psrp::PsValue,
    ) -> Result<(), crate::PwshCoreError> {
        let session_key = self
            .key_exchange
            .as_ref()
            .and_then(|s| s.session_key.as_deref());
        super::crypto::encrypt_secure_strings_in_value_rec(value, session_key)
    }

    pub fn decrypt_secure_strings_in_value(
        &self,
        value: &mut ironposh_psrp::PsValue,
    ) -> Result<(), crate::PwshCoreError> {
        let session_key = self
            .key_exchange
            .as_ref()
            .and_then(|s| s.session_key.as_deref());
        super::crypto::decrypt_secure_strings_in_value_rec(value, session_key)
    }

    pub(crate) fn spec_needs_key_exchange(&self, spec: &crate::pipeline::PipelineSpec) -> bool {
        if self.has_session_key() {
            return false;
        }
        spec.commands.iter().any(|cmd| {
            cmd.parameters.iter().any(|p| match p {
                crate::pipeline::Parameter::Named { value, .. }
                | crate::pipeline::Parameter::Positional { value } => {
                    super::crypto::contains_secure_string(value)
                }
                crate::pipeline::Parameter::Switch { .. } => false,
            })
        })
    }

    /// Start client-initiated PSRP key exchange if not already in flight.
    /// Returns the `PublicKey` WS-Man `Send` SOAP envelopes if initiated now,
    /// or `None` if an exchange is already pending.
    pub(crate) fn start_key_exchange_if_needed(
        &mut self,
    ) -> Result<Option<Vec<String>>, PwshCoreError> {
        if self.psrp_key_exchange_pending {
            return Ok(None);
        }
        self.psrp_key_exchange_pending = true;
        info!(
            target: "key_exchange",
            "starting client-initiated PSRP key exchange"
        );
        let public_key_b64 = self.build_public_key_blob_base64()?;
        let public_key_msg = ironposh_psrp::PublicKey {
            public_key: public_key_b64,
        };
        let send_xmls = self.send_runspace_pool_message(&public_key_msg)?;
        Ok(Some(send_xmls))
    }

    pub(crate) fn defer_invoke_for_key_exchange(
        &mut self,
        uuid: Uuid,
        spec: crate::pipeline::PipelineSpec,
    ) -> Result<Option<Vec<String>>, PwshCoreError> {
        self.pending_secure_invokes.push_back((uuid, spec));
        self.start_key_exchange_if_needed()
    }

    /// Queue a `PipelineInput` or `EndOfPipelineInput` for `handle`, preserving
    /// strict FIFO order behind:
    /// 1. deferred secure-string `CreatePipeline` key exchange,
    /// 2. server `CommandResponse` acknowledgement and any overflow `CreatePipeline` fragments,
    /// 3. any earlier deferred `SecureString` input on the same pipeline.
    ///
    /// Returns any immediately sendable `(send_xmls, desired_streams)` pairs (e.g.
    /// the input envelopes and/or a `PublicKey` exchange envelope).
    pub(crate) fn enqueue_or_send_pipeline_input(
        &mut self,
        handle: &PipelineHandle,
        op: PendingPipelineInputOp,
    ) -> Result<Vec<SendBatch>, PwshCoreError> {
        let id = handle.id();
        let is_pending_invoke = self.pending_secure_invokes.iter().any(|(u, _)| *u == id);
        if let Some(pipeline) = self.pipelines.get(&id) {
            if pipeline.is_terminal() {
                return Err(PwshCoreError::InvalidState(
                    "Cannot send input to a finished pipeline",
                ));
            }
        } else if !is_pending_invoke {
            return Err(PwshCoreError::InvalidState("Pipeline handle not found"));
        }

        self.pending_pipeline_inputs
            .entry(id)
            .or_default()
            .push_back(op);

        let is_ready = self
            .pipelines
            .get(&id)
            .is_some_and(Pipeline::is_ready_for_input);
        if !is_ready {
            return Ok(Vec::new());
        }

        self.flush_pipeline_inputs(id)
    }

    /// Drain as many queued input ops for `pipeline_id` as can be sent now,
    /// stopping at the first `SecureString` input if the session key is not yet
    /// established (triggering client-initiated key exchange in that case).
    pub(crate) fn flush_pipeline_inputs(
        &mut self,
        pipeline_id: Uuid,
    ) -> Result<Vec<SendBatch>, PwshCoreError> {
        let mut envelopes = Vec::new();
        let mut saw_end_of_input = false;
        let mut needs_key_exchange = false;
        let handle = PipelineHandle::new(pipeline_id);

        let has_session_key = self.has_session_key();
        loop {
            let next_op = {
                let Some(queue) = self.pending_pipeline_inputs.get_mut(&pipeline_id) else {
                    break;
                };
                match queue.front() {
                    Some(PendingPipelineInputOp::Input(v))
                        if !has_session_key && super::crypto::contains_secure_string(v) =>
                    {
                        needs_key_exchange = true;
                        None
                    }
                    Some(_) => queue.pop_front(),
                    None => None,
                }
            };

            let Some(op) = next_op else {
                break;
            };

            match op {
                PendingPipelineInputOp::Input(value) => {
                    envelopes.extend(self.send_pipeline_input(&handle, value)?);
                }
                PendingPipelineInputOp::EndOfInput => {
                    saw_end_of_input = true;
                    envelopes.extend(self.send_end_of_pipeline_input(&handle)?);
                }
            }
        }

        if self
            .pending_pipeline_inputs
            .get(&pipeline_id)
            .is_some_and(VecDeque::is_empty)
        {
            self.pending_pipeline_inputs.remove(&pipeline_id);
        }

        let mut out = Vec::new();
        if !envelopes.is_empty() {
            let then_recv = saw_end_of_input.then(|| DesiredStream::pipeline_streams(pipeline_id));
            out.push((envelopes, then_recv));
        }
        if needs_key_exchange && let Some(pk_xmls) = self.start_key_exchange_if_needed()? {
            out.push((pk_xmls, Some(DesiredStream::runspace_pool_streams())));
        }
        Ok(out)
    }

    /// Build the negotiation payload shared by [`Self::open`] and
    /// [`Self::connect`]: SESSION_CAPABILITY plus the path-specific second
    /// message, fragmented into a single base64-encoded request group, with
    /// the matching `protocolversion` OptionSet.
    fn negotiation_payload(
        &mut self,
        second_message: &dyn ironposh_psrp::PsObjectWithType,
    ) -> Result<(String, OptionSetValue), crate::PwshCoreError> {
        let session_capability = SessionCapability {
            protocol_version: PROTOCOL_VERSION.to_string(),
            ps_version: PS_VERSION.to_string(),
            serialization_version: SERIALIZATION_VERSION.to_string(),
            time_zone: None,
        };

        debug!(
            session_capability = ?session_capability,
            "building negotiation payload"
        );

        let request_groups = self.fragmenter.fragment_multiple(
            &[&session_capability, second_message],
            self.id,
            None,
        )?;

        trace!(
            target: "fragmentation",
            request_groups = ?request_groups,
            group_count = request_groups.len(),
            "fragmented negotiation requests"
        );

        if request_groups.len() != 1 {
            return Err(crate::PwshCoreError::InvalidState(
                "Negotiation payload exceeded max_envelope_size (multiple fragment groups)",
            ));
        }

        let request = request_groups
            .into_iter()
            .next()
            .ok_or(crate::PwshCoreError::UnlikelyToHappen(
                "No request group generated for negotiation",
            ))
            .map(|bytes| base64::engine::general_purpose::STANDARD.encode(&bytes[..]))?;

        let option_set = OptionSetValue::new().add_option("protocolversion", PROTOCOL_VERSION);

        Ok((request, option_set))
    }

    #[instrument(skip(self), name = "RunspacePool::open")]
    pub fn open(
        mut self,
    ) -> Result<(String, super::expect_shell_created::ExpectShellCreated), crate::PwshCoreError>
    {
        if self.state != RunspacePoolState::BeforeOpen {
            return Err(crate::PwshCoreError::InvalidState(
                "RunspacePool must be in BeforeOpen state to open",
            ));
        }

        let init_runspace_pool = InitRunspacePool {
            min_runspaces: i32::try_from(self.min_runspaces).unwrap_or(i32::MAX),
            max_runspaces: i32::try_from(self.max_runspaces).unwrap_or(i32::MAX),
            thread_options: self.thread_options,
            apartment_state: self.apartment_state,
            host_info: self.host_info.clone(),
            application_arguments: self.application_arguments.clone(),
        };

        debug!(
            min_runspaces = self.min_runspaces,
            max_runspaces = self.max_runspaces,
            "starting runspace pool open"
        );
        debug!(init_runspace_pool = ?init_runspace_pool);

        let (request, option_set) = self.negotiation_payload(&init_runspace_pool)?;

        self.state = RunspacePoolState::NegotiationSent;

        let result = self
            .shell
            .open(&self.connection, Some(option_set), &request);

        Ok((
            result.into().to_xml_string()?,
            super::expect_shell_created::ExpectShellCreated {
                runspace_pool: self,
            },
        ))
    }

    /// Open this pool by attaching to an EXISTING disconnected shell
    /// (MS-WSMV 3.1.4.15 Connect / MS-PSRP 3.1.5.4).
    ///
    /// Embeds SESSION_CAPABILITY + CONNECT_RUNSPACEPOOL in the `connectXml`
    /// payload of a WSMan Connect request addressed at the shell whose id
    /// equals this pool's RPID (shell id == pool RPID in this codebase).
    #[instrument(skip(self), name = "RunspacePool::connect")]
    pub fn connect(
        mut self,
    ) -> Result<(String, super::expect_shell_connected::ExpectShellConnected), crate::PwshCoreError>
    {
        if self.state != RunspacePoolState::BeforeOpen {
            return Err(crate::PwshCoreError::InvalidState(
                "RunspacePool must be in BeforeOpen state to connect",
            ));
        }

        let connect_runspace_pool = ConnectRunspacePool {
            min_runspaces: i32::try_from(self.min_runspaces).unwrap_or(i32::MAX),
            max_runspaces: i32::try_from(self.max_runspaces).unwrap_or(i32::MAX),
        };

        debug!(
            connect_runspace_pool = ?connect_runspace_pool,
            runspace_pool_id = %self.id,
            "starting runspace pool connect to existing shell"
        );

        let (request, option_set) = self.negotiation_payload(&connect_runspace_pool)?;

        self.state = RunspacePoolState::Connecting;

        let result = self
            .shell
            .connect(&self.connection, Some(option_set), &request);

        Ok((
            result.into().to_xml_string()?,
            super::expect_shell_connected::ExpectShellConnected {
                runspace_pool: self,
            },
        ))
    }

    /// Server-assigned shell id (available after the shell has been created).
    pub fn shell_id(&self) -> Option<&str> {
        self.shell.shell_id()
    }

    /// Server-supplied ApplicationPrivateData, if delivered during open/connect.
    pub fn application_private_data(&self) -> Option<&ApplicationPrivateData> {
        self.application_private_data.as_ref()
    }

    /// Abort an in-flight Disconnect after the server faulted the request.
    /// Valid only in `Disconnecting` state; reverts the pool to `Opened`.
    pub(crate) fn abort_disconnect(&mut self) {
        if self.state == RunspacePoolState::Disconnecting {
            self.state = RunspacePoolState::Opened;
            warn!(runspace_pool_id = %self.id, "disconnect aborted, runspace pool reverted to Opened");
        } else {
            warn!(
                runspace_pool_id = %self.id,
                state = ?self.state,
                "abort_disconnect called outside Disconnecting state; ignoring"
            );
        }
    }

    /// Abort an in-flight Reconnect after a transport-level failure.
    /// Valid only in `Connecting` state; reverts the pool to `Disconnected`.
    pub(crate) fn abort_reconnect(&mut self) {
        if self.state == RunspacePoolState::Connecting {
            self.state = RunspacePoolState::Disconnected;
            warn!(runspace_pool_id = %self.id, "reconnect aborted, runspace pool reverted to Disconnected");
        } else {
            warn!(
                runspace_pool_id = %self.id,
                state = ?self.state,
                "abort_reconnect called outside Connecting state; ignoring"
            );
        }
    }

    /// Force-transition the pool to `Closed` when a Delete request faults or fails
    /// at the transport layer so shutdown always completes cleanly.
    pub(crate) fn mark_closed(&mut self) {
        self.pipelines.clear();
        self.pending_pipeline_inputs.clear();
        self.pending_secure_invokes.clear();
        self.state = RunspacePoolState::Closed;
    }

    /// Compute desired streams for all currently active pipelines, plus the runspace pool stream.
    /// Used to re-issue a Receive after a timeout heartbeat.
    pub(crate) fn compute_active_desired_streams(&self) -> Vec<DesiredStream> {
        let mut streams: Vec<DesiredStream> = self
            .pipelines
            .keys()
            .map(|pipeline_id| DesiredStream::stdout_for_command(*pipeline_id))
            .collect();

        // Always include runspace pool stream if no pipeline-specific streams
        if streams.is_empty() {
            streams = DesiredStream::runspace_pool_streams();
        }

        streams
    }

    pub(crate) fn init_pipeline(
        &mut self,
        uuid: Uuid,
    ) -> Result<PipelineHandle, crate::PwshCoreError> {
        if self.pipelines.contains_key(&uuid) {
            return Err(crate::PwshCoreError::InvalidState(
                "Pipeline with this UUID already exists",
            ));
        }

        self.pipelines.insert(uuid, Pipeline::new());
        Ok(PipelineHandle { id: uuid })
    }

    #[instrument(skip_all)]
    pub fn invoke_pipeline_request(
        &mut self,
        handle: &PipelineHandle,
    ) -> Result<String, PwshCoreError> {
        let session_key = self
            .key_exchange
            .as_ref()
            .and_then(|s| s.session_key.clone());

        let (protocol_pipeline, is_nested, no_input) = {
            let pipeline = self
                .pipelines
                .get_mut(&handle.id())
                .ok_or(PwshCoreError::InvalidState("Pipeline handle not found"))?;

            // Encrypt any SecureString values in command parameters before serializing.
            for cmd in &mut pipeline.commands {
                for param in &mut cmd.parameters {
                    match param {
                        crate::pipeline::Parameter::Named { value, .. }
                        | crate::pipeline::Parameter::Positional { value } => {
                            super::crypto::encrypt_secure_strings_in_value_rec(
                                value,
                                session_key.as_deref(),
                            )?;
                        }
                        crate::pipeline::Parameter::Switch { .. } => {}
                    }
                }
            }

            // Set pipeline state to Running
            pipeline.set_state(PsInvocationState::Running);
            info!(pipeline_id = %handle.id(), is_nested = pipeline.is_nested(), has_input = pipeline.has_input(), "Invoking pipeline");

            (
                pipeline.to_protocol_pipeline(),
                pipeline.is_nested(),
                !pipeline.has_input(),
            )
        };

        let create_pipeline = CreatePipeline::builder()
            .pipeline(protocol_pipeline)
            .host_info(self.host_info.clone())
            .apartment_state(self.apartment_state)
            .is_nested(is_nested)
            .no_input(no_input)
            .build();

        debug!(?create_pipeline);

        let fragmented =
            self.fragmenter
                .fragment(&create_pipeline, self.id, Some(handle.id()), None)?;

        let mut arguments = fragmented
            .into_iter()
            .map(|bytes| base64::engine::general_purpose::STANDARD.encode(&bytes[..]))
            .collect::<Vec<_>>();

        // Put only the first fragment in WS-Man Command to stay within MaxEnvelopeSize;
        // any overflow fragments are flushed sequentially via WS-Man Send upon CommandResponse.
        let first_arg = if arguments.is_empty() {
            Vec::new()
        } else {
            let first = arguments.remove(0);
            if !arguments.is_empty()
                && let Some(pipeline) = self.pipelines.get_mut(&handle.id())
            {
                pipeline.set_pending_create_fragments(arguments);
            }
            vec![first]
        };

        let request = self.shell.create_pipeline_request(
            &self.connection,
            handle.id(),
            first_arg,
            None,
            None,
        );

        Ok(request.into().to_xml_string()?)
    }

    /// Send a runspace pool host response to the server, returning one WS-Man
    /// `Send` SOAP XML envelope per PSRP fragment so every envelope stays within
    /// `MaxEnvelopeSize`.
    #[instrument(
        skip_all,
        fields(
            call_id = host_response.call_id,
            method = ?host_response.method
        )
    )]
    pub fn send_runspace_pool_host_response(
        &mut self,
        host_response: &ironposh_psrp::RunspacePoolHostResponse,
    ) -> Result<Vec<String>, PwshCoreError> {
        let _span = tracing::trace_span!("send_runspace_pool_host_response").entered();

        // Fragment the host response message
        tracing::trace!(stage = "fragment");
        let fragmented = self.fragmenter.fragment(
            host_response,
            self.id,
            None, // No command ID for runspace pool messages
            None,
        )?;
        tracing::trace!(fragment_count = fragmented.len(), stage = "fragmented");

        let arguments = fragmented
            .into_iter()
            .map(|bytes| base64::engine::general_purpose::STANDARD.encode(&bytes[..]))
            .collect::<Vec<_>>();

        self.build_send_envelopes(None, "pr", &arguments)
    }

    pub(super) fn ensure_key_exchange_state(
        &mut self,
    ) -> Result<&mut super::crypto::KeyExchangeState, PwshCoreError> {
        if self.key_exchange.is_none() {
            let mut rng = rand::thread_rng();
            let private_key = RsaPrivateKey::new(&mut rng, 2048).map_err(|e| {
                PwshCoreError::InternalError(format!("failed to generate RSA keypair: {e}"))
            })?;
            self.key_exchange = Some(super::crypto::KeyExchangeState {
                private_key,
                session_key: None,
            });
        }

        Ok(self
            .key_exchange
            .as_mut()
            .expect("key exchange state initialized"))
    }

    pub(crate) fn add_command(
        &mut self,
        powershell: &PipelineHandle,
        command: PipelineCommand,
    ) -> Result<(), PwshCoreError> {
        let pipeline = self
            .pipelines
            .get_mut(&powershell.id())
            .ok_or(PwshCoreError::InvalidState("Pipeline handle not found"))?;

        if pipeline.state() != PsInvocationState::NotStarted {
            return Err(PwshCoreError::InvalidState(
                "Cannot add to a pipeline that has already been started",
            ));
        }

        pipeline.add_command(command);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runspace_pool::RunspacePoolCreator;
    use ironposh_psrp::{HostDefaultData, Size};
    use ironposh_winrm::ws_management::SelectorSetValue;

    const SHELL_ID: &str = "2D6534D0-6B12-40E3-B773-CBA26459CFA8";

    fn test_pool(state: RunspacePoolState) -> RunspacePool {
        let size = Size {
            width: 80,
            height: 25,
        };
        let host_data = HostDefaultData::builder()
            .buffer_size(size.clone())
            .window_size(size.clone())
            .max_window_size(size.clone())
            .max_physical_window_size(size)
            .build();
        let host_info = HostInfo::builder()
            .host_default_data(host_data)
            .use_runspace_host(true)
            .build();

        let connection = Arc::new(
            WsMan::builder()
                .to("http://127.0.0.1:5985/wsman".to_string())
                .build(),
        );

        let mut pool = RunspacePoolCreator::builder()
            .host_info(host_info)
            .build()
            .into_runspace_pool(connection);

        pool.shell = WinRunspace::builder()
            .id(pool.id)
            .selector_set(SelectorSetValue::new().add_selector("ShellId", SHELL_ID))
            .build();
        pool.state = state;
        pool
    }

    fn response_envelope(action: &str, body_element: &str) -> String {
        format!(
            r#"<s:Envelope xml:lang="en-US"
    xmlns:s="http://www.w3.org/2003/05/soap-envelope"
    xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
    xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
    xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
    xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd">
    <s:Header>
        <a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/{action}</a:Action>
        <a:MessageID>uuid:6C334787-EF2C-40E4-992F-DE4599ED2505</a:MessageID>
        <a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>
        <a:RelatesTo>uuid:87d0a667-c08e-4311-8d2d-069367f452d8</a:RelatesTo>
    </s:Header>
    <s:Body>
        {body_element}
    </s:Body>
</s:Envelope>"#
        )
    }

    /// Envelope shape real Windows WinRM servers send for shell
    /// Disconnect/Reconnect responses: the operation is identified by the
    /// `a:Action` header and the `s:Body` is empty (no `rsp:*Response`
    /// element). Captured live from a Windows Server WinRM endpoint.
    fn empty_body_response_envelope(action: &str) -> String {
        format!(
            r#"<s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/{action}</a:Action><a:MessageID>uuid:D853D945-103C-47C0-933B-227915A3B45E</a:MessageID><p:OperationID s:mustUnderstand="false">uuid:9f0f3ab8-15d4-4421-a687-adac10be157f</p:OperationID><p:SequenceId>1</p:SequenceId><a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To><a:RelatesTo>uuid:e5ec8121-80b1-408f-825c-f6e2c4cccad1</a:RelatesTo></s:Header><s:Body></s:Body></s:Envelope>"#
        )
    }

    const FAULT_ENVELOPE: &str = r#"<s:Envelope xml:lang="en-US"
    xmlns:s="http://www.w3.org/2003/05/soap-envelope"
    xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
    xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
    xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd">
    <s:Header>
        <a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action>
        <a:MessageID>uuid:BB7AF8AE-D64A-422D-B36E-15A04FA17C5C</a:MessageID>
        <a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>
        <a:RelatesTo>uuid:bead0162-a67d-424d-9e22-4a18b6aefea8</a:RelatesTo>
    </s:Header>
    <s:Body>
        <s:Fault>
            <s:Code>
                <s:Value>s:Sender</s:Value>
                <s:Subcode>
                    <s:Value>w:SchemaValidationError</s:Value>
                </s:Subcode>
            </s:Code>
            <s:Reason>
                <s:Text xml:lang="en-US">The SOAP XML in the message does not match the corresponding XML schema definition.</s:Text>
            </s:Reason>
        </s:Fault>
    </s:Body>
</s:Envelope>"#;

    #[test]
    fn fire_disconnect_requires_opened_state() {
        let mut pool = test_pool(RunspacePoolState::BeforeOpen);
        let result = pool.fire_disconnect();
        assert!(
            matches!(result, Err(PwshCoreError::InvalidState(_))),
            "fire_disconnect must fail outside Opened state, got: {result:?}"
        );
        assert_eq!(pool.state, RunspacePoolState::BeforeOpen);
    }

    #[test]
    fn fire_reconnect_requires_disconnected_state() {
        let mut pool = test_pool(RunspacePoolState::Opened);
        let result = pool.fire_reconnect();
        assert!(
            matches!(result, Err(PwshCoreError::InvalidState(_))),
            "fire_reconnect must fail outside Disconnected state, got: {result:?}"
        );
        assert_eq!(pool.state, RunspacePoolState::Opened);
    }

    #[test]
    fn accept_disconnect_response_requires_disconnecting_state() {
        let mut pool = test_pool(RunspacePoolState::Opened);
        let xml = response_envelope("DisconnectResponse", "<rsp:DisconnectResponse/>");
        let result = pool.accept_disconnect_response(&xml);
        assert!(
            matches!(result, Err(PwshCoreError::InvalidState(_))),
            "accept_disconnect_response must fail outside Disconnecting state, got: {result:?}"
        );
    }

    #[test]
    fn disconnect_envelope_targets_shell() {
        let mut pool = test_pool(RunspacePoolState::Opened);
        let xml = pool.fire_disconnect().expect("fire_disconnect");

        assert!(
            xml.contains("http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Disconnect"),
            "disconnect envelope must carry the Disconnect action, got: {xml}"
        );
        assert!(
            xml.contains(SHELL_ID),
            "disconnect envelope must carry the ShellId selector, got: {xml}"
        );
        assert!(
            xml.contains("<rsp:Disconnect"),
            "disconnect envelope must carry the rsp:Disconnect body, got: {xml}"
        );
        assert_eq!(pool.state, RunspacePoolState::Disconnecting);
    }

    #[test]
    fn disconnect_then_reconnect_roundtrip() {
        let mut pool = test_pool(RunspacePoolState::Opened);

        pool.fire_disconnect().expect("fire_disconnect");
        assert_eq!(pool.state, RunspacePoolState::Disconnecting);

        let disconnect_response =
            response_envelope("DisconnectResponse", "<rsp:DisconnectResponse/>");
        pool.accept_disconnect_response(&disconnect_response)
            .expect("accept_disconnect_response");
        assert_eq!(pool.state, RunspacePoolState::Disconnected);

        let reconnect_xml = pool.fire_reconnect().expect("fire_reconnect");
        assert!(
            reconnect_xml
                .contains("http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Reconnect"),
            "reconnect envelope must carry the Reconnect action, got: {reconnect_xml}"
        );
        assert!(
            reconnect_xml.contains(SHELL_ID),
            "reconnect envelope must carry the ShellId selector, got: {reconnect_xml}"
        );
        assert_eq!(pool.state, RunspacePoolState::Connecting);

        let reconnect_response = response_envelope("ReconnectResponse", "<rsp:ReconnectResponse/>");
        pool.accept_reconnect_response(&reconnect_response)
            .expect("accept_reconnect_response");
        assert_eq!(pool.state, RunspacePoolState::Opened);
    }

    #[test]
    fn accept_disconnect_response_accepts_empty_body_with_action_header() {
        let mut pool = test_pool(RunspacePoolState::Opened);
        pool.fire_disconnect().expect("fire_disconnect");

        pool.accept_disconnect_response(&empty_body_response_envelope("DisconnectResponse"))
            .expect("real-server DisconnectResponse (empty body + action header) must be accepted");
        assert_eq!(pool.state, RunspacePoolState::Disconnected);
    }

    #[test]
    fn accept_reconnect_response_accepts_empty_body_with_action_header() {
        let mut pool = test_pool(RunspacePoolState::Disconnected);
        pool.fire_reconnect().expect("fire_reconnect");

        pool.accept_reconnect_response(&empty_body_response_envelope("ReconnectResponse"))
            .expect("real-server ReconnectResponse (empty body + action header) must be accepted");
        assert_eq!(pool.state, RunspacePoolState::Opened);
    }

    #[test]
    fn accept_disconnect_response_rejects_unrelated_action_with_empty_body() {
        let mut pool = test_pool(RunspacePoolState::Opened);
        pool.fire_disconnect().expect("fire_disconnect");

        let result =
            pool.accept_disconnect_response(&empty_body_response_envelope("ReceiveResponse"));
        assert!(
            matches!(result, Err(PwshCoreError::InvalidResponse(_))),
            "unrelated traffic must stay rejected so the tolerance logic can ignore it, got: {result:?}"
        );
        assert_eq!(pool.state, RunspacePoolState::Disconnecting);
    }

    #[test]
    fn abort_reconnect_reverts_connecting_to_disconnected() {
        let mut pool = test_pool(RunspacePoolState::Disconnected);
        pool.fire_reconnect().expect("fire_reconnect");
        assert_eq!(pool.state, RunspacePoolState::Connecting);

        pool.abort_reconnect();
        assert_eq!(pool.state, RunspacePoolState::Disconnected);
    }

    #[test]
    fn abort_reconnect_outside_connecting_is_ignored() {
        let mut pool = test_pool(RunspacePoolState::Opened);
        pool.abort_reconnect();
        assert_eq!(
            pool.state,
            RunspacePoolState::Opened,
            "abort_reconnect must not touch the state outside Connecting"
        );
    }

    #[test]
    fn accept_disconnect_response_surfaces_fault() {
        let mut pool = test_pool(RunspacePoolState::Opened);
        pool.fire_disconnect().expect("fire_disconnect");

        let result = pool.accept_disconnect_response(FAULT_ENVELOPE);
        assert!(
            matches!(result, Err(PwshCoreError::SoapFault { .. })),
            "a WSMan fault must surface as SoapFault, got: {result:?}"
        );
    }

    #[test]
    fn non_timeout_fault_while_pipeline_stopping_finishes_it() {
        let mut pool = test_pool(RunspacePoolState::Opened);
        let id = uuid::Uuid::new_v4();
        let mut pipeline = Pipeline::new();
        pipeline.set_state(PsInvocationState::Stopping);
        pool.pipelines.insert(id, pipeline);

        let results = pool
            .accept_response(FAULT_ENVELOPE)
            .expect("a fault answering a Stopping pipeline must not kill the session");

        assert!(
            results
                .iter()
                .any(|r| matches!(r, AcceptResponsResult::PipelineFinished(h) if h.id == id)),
            "the stopping pipeline should be reported finished, got: {results:?}"
        );
        assert!(
            pool.pipelines.is_empty(),
            "the stopping pipeline should be removed from the pool"
        );
    }

    #[test]
    fn non_timeout_fault_without_stopping_pipeline_stays_fatal() {
        let mut pool = test_pool(RunspacePoolState::Opened);
        let result = pool.accept_response(FAULT_ENVELOPE);
        assert!(
            matches!(result, Err(PwshCoreError::SoapFault { .. })),
            "a fault unrelated to a stopping pipeline must still be fatal, got: {result:?}"
        );
    }

    #[test]
    fn fire_close_requires_opened_or_disconnected_state() {
        let mut pool = test_pool(RunspacePoolState::BeforeOpen);
        let result = pool.fire_close();
        assert!(
            matches!(result, Err(PwshCoreError::InvalidState(_))),
            "fire_close must fail in BeforeOpen, got: {result:?}"
        );
        assert_eq!(pool.state, RunspacePoolState::BeforeOpen);
    }

    #[test]
    fn close_envelope_targets_shell_and_accepts_delete_response() {
        let mut pool = test_pool(RunspacePoolState::Opened);
        let xml = pool.fire_close().expect("fire_close");
        assert!(
            xml.contains("http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"),
            "close envelope must carry WS-Transfer Delete action, got: {xml}"
        );
        assert!(
            xml.contains(SHELL_ID),
            "close envelope must carry ShellId selector, got: {xml}"
        );
        assert_eq!(pool.state, RunspacePoolState::Closing);

        let delete_resp = r#"<s:Envelope xml:lang="en-US"
    xmlns:s="http://www.w3.org/2003/05/soap-envelope"
    xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">
    <s:Header>
        <a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action>
        <a:MessageID>uuid:D853D945-103C-47C0-933B-227915A3B45E</a:MessageID>
    </s:Header>
    <s:Body/>
</s:Envelope>"#;
        pool.accept_delete_response(delete_resp)
            .expect("accept_delete_response");
        assert_eq!(pool.state, RunspacePoolState::Closed);
    }

    #[test]
    fn fire_close_from_disconnected_transitions_to_closing() {
        let mut pool = test_pool(RunspacePoolState::Disconnected);
        pool.fire_close().expect("fire_close from Disconnected");
        assert_eq!(pool.state, RunspacePoolState::Closing);
    }

    #[test]
    fn accept_delete_response_surfaces_fault() {
        let mut pool = test_pool(RunspacePoolState::Opened);
        pool.fire_close().expect("fire_close");
        let result = pool.accept_delete_response(FAULT_ENVELOPE);
        assert!(
            matches!(result, Err(PwshCoreError::SoapFault { .. })),
            "Delete SOAP fault must surface as SoapFault, got: {result:?}"
        );
    }

    #[test]
    fn oversized_create_pipeline_splits_into_command_plus_sequential_sends_within_max_envelope() {
        let max_env = 16_384u32;
        let size = Size {
            width: 80,
            height: 25,
        };
        let host_data = HostDefaultData::builder()
            .buffer_size(size.clone())
            .window_size(size.clone())
            .max_window_size(size.clone())
            .max_physical_window_size(size)
            .build();
        let host_info = HostInfo::builder()
            .host_default_data(host_data)
            .use_runspace_host(true)
            .build();
        let connection = Arc::new(
            WsMan::builder()
                .to("http://127.0.0.1:5985/wsman".to_string())
                .max_envelope_size(max_env)
                .build(),
        );
        let mut pool = RunspacePoolCreator::builder()
            .host_info(host_info)
            .build()
            .into_runspace_pool(connection);
        pool.shell = WinRunspace::builder()
            .id(pool.id)
            .selector_set(SelectorSetValue::new().add_selector("ShellId", SHELL_ID))
            .build();
        pool.state = RunspacePoolState::Opened;

        // Build a script larger than max_env so it MUST split across multiple fragments.
        let pipeline_id = Uuid::new_v4();
        let big_script = format!("Write-Output '{}'", "A".repeat(25_000));
        let cmd_xml = pool
            .invoke_spec(
                pipeline_id,
                crate::pipeline::PipelineSpec::new(vec![PipelineCommand::new_script(big_script)]),
            )
            .expect("invoke_spec");

        assert!(
            cmd_xml.len() <= max_env as usize,
            "initial Command envelope ({}) must not exceed max_envelope_size ({max_env})",
            cmd_xml.len()
        );

        let cmd_resp = response_envelope(
            "CommandResponse",
            &format!(
                "<rsp:CommandResponse><rsp:CommandId>{pipeline_id}</rsp:CommandId></rsp:CommandResponse>"
            ),
        );
        let results = pool
            .accept_response(&cmd_resp)
            .expect("accept CommandResponse");
        let send_xmls = results
            .iter()
            .find_map(|r| match r {
                AcceptResponsResult::SendThenReceive { send_xmls, .. } => Some(send_xmls),
                _ => None,
            })
            .expect("overflow fragments must be emitted as SendThenReceive envelopes");

        assert!(
            send_xmls.len() >= 2,
            "expected multiple overflow Send envelopes, got {}",
            send_xmls.len()
        );
        for (idx, xml) in send_xmls.iter().enumerate() {
            assert!(
                xml.len() <= max_env as usize,
                "overflow Send envelope {idx} ({}) exceeded max_envelope_size ({max_env})",
                xml.len()
            );
        }
    }

    #[test]
    fn runspace_pool_host_call_is_dispatched_with_runspace_pool_scope() {
        use ironposh_psrp::{
            Destination, PowerShellRemotingMessage, PsObjectWithType as _, RemoteHostMethodId,
            RunspacePoolHostCall, fragmentation::Fragment,
        };

        let mut pool = test_pool(RunspacePoolState::Opened);
        let rhc = RunspacePoolHostCall::builder()
            .call_id(42)
            .method(RemoteHostMethodId::GetName)
            .build();
        let wire = PowerShellRemotingMessage::new(
            Destination::Client,
            rhc.message_type(),
            pool.id,
            None,
            &rhc.to_ps_object(),
        )
        .unwrap();
        let frag = Fragment::new(1, 0, wire.pack(), true, true);
        let payload_b64 = base64::engine::general_purpose::STANDARD.encode(frag.pack());

        let receive_resp = response_envelope(
            "ReceiveResponse",
            &format!(
                r#"<rsp:ReceiveResponse><rsp:Stream Name="stdout">{payload_b64}</rsp:Stream></rsp:ReceiveResponse>"#
            ),
        );

        let results = pool
            .accept_response(&receive_resp)
            .expect("accept ReceiveResponse");
        let hc = results
            .iter()
            .find_map(|r| match r {
                AcceptResponsResult::HostCall(hc) => Some(hc),
                _ => None,
            })
            .expect("RunspacepoolHostCall must produce AcceptResponsResult::HostCall");
        assert_eq!(hc.call_id(), 42);
        assert_eq!(hc.scope(), crate::host::HostCallScope::RunspacePool);
        assert_eq!(hc.method(), RemoteHostMethodId::GetName);
    }

    #[test]
    fn nested_and_input_flags_propagate_to_create_pipeline_and_input_sends_work() {
        use ironposh_psrp::{DefragmentResult, Defragmenter, MessageType, PsValue};
        use ironposh_xml::mapping::FromXml as _;

        let mut pool = test_pool(RunspacePoolState::Opened);
        let pipeline_id = Uuid::new_v4();
        let spec = crate::pipeline::PipelineSpec::new(vec![PipelineCommand::new_script(
            "$input | ForEach-Object { $_ }".to_owned(),
        )])
        .with_nested()
        .with_input();

        let cmd_xml = pool.invoke_spec(pipeline_id, spec).expect("invoke_spec");
        let doc = ironposh_xml::parser::parse(&cmd_xml).unwrap();
        let env = ironposh_winrm::soap::SoapEnvelope::from_xml(doc.root_element()).unwrap();
        let arg_b64 = env
            .body
            .as_ref()
            .command_line
            .as_ref()
            .unwrap()
            .as_ref()
            .arguments[0]
            .as_str();
        let arg_bytes = base64::engine::general_purpose::STANDARD
            .decode(arg_b64)
            .unwrap();
        let mut defrag = Defragmenter::new();
        let DefragmentResult::Complete(msgs) = defrag.defragment(&arg_bytes).unwrap() else {
            panic!("expected complete CreatePipeline");
        };
        assert_eq!(msgs[0].message_type, MessageType::CreatePipeline);
        let cp_xml = String::from_utf8(msgs[0].data.clone()).unwrap();
        assert!(
            cp_xml.contains(r#"<B N="IsNested">true</B>"#),
            "got: {cp_xml}"
        );
        assert!(
            cp_xml.contains(r#"<B N="NoInput">false</B>"#),
            "got: {cp_xml}"
        );

        let handle = PipelineHandle::new(pipeline_id);
        let input_envelopes = pool
            .send_pipeline_input(&handle, PsValue::from("hello-input"))
            .expect("send_pipeline_input");
        assert_eq!(input_envelopes.len(), 1);
        let upper_id = pipeline_id.to_string().to_ascii_uppercase();
        assert!(
            input_envelopes[0].contains(&format!(
                r#"<rsp:Stream Name="stdin" CommandId="{upper_id}""#
            )),
            "Send envelope must place CommandId on <rsp:Stream Name=\"stdin\">, got: {}",
            input_envelopes[0]
        );

        let host_resp = ironposh_psrp::PipelineHostResponse::builder()
            .call_id(1)
            .method(ironposh_psrp::RemoteHostMethodId::GetName)
            .method_result(PsValue::from("IronPosh"))
            .build();
        let host_envelopes = pool
            .send_pipeline_host_response(pipeline_id, &host_resp)
            .expect("send_pipeline_host_response");
        assert!(
            host_envelopes[0].contains(&format!(r#"<rsp:Stream Name="pr" CommandId="{upper_id}""#)),
            "Host response must use Name=\"pr\" with CommandId on <rsp:Stream>, got: {}",
            host_envelopes[0]
        );

        let end_envelopes = pool
            .send_end_of_pipeline_input(&handle)
            .expect("send_end_of_pipeline_input");
        assert_eq!(end_envelopes.len(), 1);
    }

    #[test]
    fn inbound_pipeline_output_decrypts_secure_string_when_session_key_is_set() {
        use ironposh_psrp::{
            Destination, MessageType, PowerShellRemotingMessage, PsPrimitiveValue, PsValue,
            fragmentation::Fragment,
        };
        use rsa::pkcs1::DecodeRsaPrivateKey as _;

        let mut pool = test_pool(RunspacePoolState::Opened);
        let session_key = vec![0x7Au8; 32];
        let private_key = rsa::RsaPrivateKey::from_pkcs1_der(include_bytes!(
            "../../test_data/session_key_exchange_rsa_key.der"
        ))
        .unwrap();
        pool.key_exchange = Some(super::super::crypto::KeyExchangeState {
            private_key,
            session_key: Some(session_key),
        });

        let secret_utf16: Vec<u8> = "TopSecret"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut outbound = PsValue::Primitive(PsPrimitiveValue::SecureString(secret_utf16.clone()));
        pool.encrypt_secure_strings_in_value(&mut outbound)
            .expect("encrypt");
        assert_ne!(
            outbound,
            PsValue::Primitive(PsPrimitiveValue::SecureString(secret_utf16.clone()))
        );

        let cmd_id = Uuid::new_v4();
        let wire = PowerShellRemotingMessage::new(
            Destination::Client,
            MessageType::PipelineOutput,
            pool.id,
            Some(cmd_id),
            &outbound,
        )
        .unwrap();
        let frag = Fragment::new(1, 0, wire.pack(), true, true);
        let payload_b64 = base64::engine::general_purpose::STANDARD.encode(frag.pack());
        let receive_resp = response_envelope(
            "ReceiveResponse",
            &format!(
                r#"<rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="{cmd_id}">{payload_b64}</rsp:Stream></rsp:ReceiveResponse>"#
            ),
        );

        let results = pool.accept_response(&receive_resp).expect("accept");
        let output = results
            .into_iter()
            .find_map(|r| match r {
                AcceptResponsResult::PipelineOutput { output, .. } => Some(output),
                _ => None,
            })
            .expect("expected PipelineOutput");
        assert_eq!(
            output.data,
            PsValue::Primitive(PsPrimitiveValue::SecureString(secret_utf16))
        );
    }
}
