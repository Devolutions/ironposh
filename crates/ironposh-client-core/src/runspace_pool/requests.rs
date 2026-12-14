//! Outbound WSMan request builders for [`RunspacePool`].
//!
//! This file is a continuation of the `impl RunspacePool` block that lives in
//! [`super::pool`]. It groups the methods that build outbound WSMan requests
//! (Receive / Disconnect / Reconnect / Signal / Send) and the PSRP message
//! serialization that feeds them, so that all `&self.connection` (WsMan) usage
//! is collected in one place as groundwork for a future transport seam.
//!
//! This is a pure file-organization split: the methods here are behavior- and
//! signature-identical to their previous definitions in `pool.rs`.

use base64::Engine;
use rsa::traits::PublicKeyParts;
use tracing::{error, info, instrument};
use uuid::Uuid;

use crate::{
    PwshCoreError, pipeline::PipelineSpec, powershell::PipelineHandle,
    runspace_pool::PsInvocationState,
};

use super::enums::RunspacePoolState;
use super::pool::{DesiredStream, RunspacePool};

impl RunspacePool {
    // We should accept the pipeline id here, but for now let's ignore it
    pub(crate) fn fire_receive(
        &self,
        desired_streams: Vec<DesiredStream>,
        hold_secs: Option<f64>,
    ) -> Result<String, crate::PwshCoreError> {
        debug_assert!(!desired_streams.is_empty(), "At least one desired stream");
        Ok(self
            .shell
            .fire_receive(&self.connection, desired_streams, hold_secs)
            .into()
            .to_xml_string()?)
    }

    /// Build a Disconnect request for this pool's shell (MS-WSMV 3.1.4.13).
    /// Valid only in `Opened` state; transitions the pool to `Disconnecting`.
    #[instrument(skip(self))]
    pub fn fire_disconnect(&mut self) -> Result<String, crate::PwshCoreError> {
        if self.state != RunspacePoolState::Opened {
            return Err(crate::PwshCoreError::InvalidState(
                "RunspacePool must be in Opened state to disconnect",
            ));
        }

        let xml = self
            .shell
            .fire_disconnect(&self.connection)
            .into()
            .to_xml_string()?;

        self.state = RunspacePoolState::Disconnecting;
        info!(runspace_pool_id = %self.id, "runspace pool disconnect requested");
        Ok(xml)
    }

    /// Build a Reconnect request for this pool's shell (MS-WSMV 3.1.4.14).
    /// Valid only in `Disconnected` state; transitions the pool to `Connecting`.
    #[instrument(skip(self))]
    pub fn fire_reconnect(&mut self) -> Result<String, crate::PwshCoreError> {
        if self.state != RunspacePoolState::Disconnected {
            return Err(crate::PwshCoreError::InvalidState(
                "RunspacePool must be in Disconnected state to reconnect",
            ));
        }

        let xml = self
            .shell
            .fire_reconnect(&self.connection)
            .into()
            .to_xml_string()?;

        self.state = RunspacePoolState::Connecting;
        info!(runspace_pool_id = %self.id, "runspace pool reconnect requested");
        Ok(xml)
    }

    /// Build a WS-Transfer Delete request to close this pool's remote shell (MS-WSMV 3.1.4.4).
    /// Valid in `Opened` or `Disconnected` states; transitions the pool to `Closing`.
    #[instrument(skip(self))]
    pub fn fire_close(&mut self) -> Result<String, crate::PwshCoreError> {
        if !matches!(
            self.state,
            RunspacePoolState::Opened | RunspacePoolState::Disconnected
        ) {
            return Err(crate::PwshCoreError::InvalidState(
                "RunspacePool must be in Opened or Disconnected state to close",
            ));
        }

        let xml = self
            .shell
            .fire_delete(&self.connection)
            .into()
            .to_xml_string()?;

        self.state = RunspacePoolState::Closing;
        info!(runspace_pool_id = %self.id, "runspace pool close (WS-Man Delete) requested");
        Ok(xml)
    }

    pub fn kill_pipeline(&mut self, handle: &PipelineHandle) -> Result<String, PwshCoreError> {
        let pipeline = self
            .pipelines
            .get_mut(&handle.id())
            .ok_or(PwshCoreError::InvalidState(
                "Pipeline handle not found, pipeline_id",
            ))
            .inspect_err(|_| {
                error!(pipeline_id = ?&handle.id(), "Pipeline handle not found ");
            })?;

        if pipeline.is_terminal() {
            return Err(PwshCoreError::InvalidState(
                "Cannot kill a pipeline that is already stopped, completed, or failed",
            ));
        }

        // Set pipeline state to Stopping
        pipeline.set_state(PsInvocationState::Stopping);
        info!(pipeline_id = %handle.id(), "Killing pipeline");

        let request = self
            .shell
            .terminal_pipeline_signal(&self.connection, handle.id())?;

        Ok(request.into().to_xml_string()?)
    }

    /// Build one WS-Man `Send` SOAP XML envelope per base64-encoded fragment so
    /// every envelope stays strictly below `MaxEnvelopeSize`.
    ///
    /// `stream_name` is `"pr"` for host responses (MS-PSRP §3.1.5.3.4) and
    /// `"stdin"` for pipeline input, overflow `CreatePipeline` fragments, and
    /// runspace-pool control messages.
    pub(super) fn build_send_envelopes(
        &self,
        command_id: Option<Uuid>,
        stream_name: &str,
        fragments_b64: &[String],
    ) -> Result<Vec<String>, PwshCoreError> {
        let mut envelopes = Vec::with_capacity(fragments_b64.len());
        for frag in fragments_b64 {
            let slice = std::slice::from_ref(frag);
            let request =
                self.shell
                    .send_data_request(&self.connection, command_id, stream_name, slice)?;
            let element: ironposh_xml::builder::Element<'_> = request.into();
            let xml = element.to_xml_string()?;
            envelopes.push(xml);
        }
        Ok(envelopes)
    }

    /// Send a pipeline host response to the server on the `"pr"` priority stream,
    /// returning one WS-Man `Send` SOAP envelope per PSRP fragment.
    #[instrument(
        skip_all,
        fields(
            command_id = %command_id,
            call_id = host_response.call_id,
            method = ?host_response.method
        )
    )]
    pub fn send_pipeline_host_response(
        &mut self,
        command_id: uuid::Uuid,
        host_response: &ironposh_psrp::PipelineHostResponse,
    ) -> Result<Vec<String>, PwshCoreError> {
        let _span = tracing::trace_span!("send_pipeline_host_response").entered();

        // Fragment the host response message
        tracing::trace!(stage = "fragment");
        let fragmented =
            self.fragmenter
                .fragment(host_response, self.id, Some(command_id), None)?;
        tracing::trace!(fragment_count = fragmented.len(), stage = "fragmented");

        // Encode fragments as base64
        tracing::trace!(stage = "base64_encode");
        let arguments = fragmented
            .into_iter()
            .map(|bytes| base64::engine::general_purpose::STANDARD.encode(&bytes[..]))
            .collect::<Vec<_>>();
        tracing::trace!(
            argument_count = arguments.len(),
            first_len = arguments.first().map(String::len),
            stage = "base64_encoded"
        );

        self.build_send_envelopes(Some(command_id), "pr", &arguments)
    }

    pub(super) fn send_runspace_pool_message(
        &mut self,
        message: &dyn ironposh_psrp::PsObjectWithType,
    ) -> Result<Vec<String>, PwshCoreError> {
        let _span = tracing::trace_span!(
            "send_runspace_pool_message",
            message_type = ?message.message_type()
        )
        .entered();

        tracing::trace!(stage = "fragment");
        let fragmented = self.fragmenter.fragment(message, self.id, None, None)?;
        tracing::trace!(fragment_count = fragmented.len(), stage = "fragmented");

        tracing::trace!(stage = "base64_encode");
        let arguments = fragmented
            .into_iter()
            .map(|bytes| base64::engine::general_purpose::STANDARD.encode(&bytes[..]))
            .collect::<Vec<_>>();

        self.build_send_envelopes(None, "stdin", &arguments)
    }

    pub(super) fn build_public_key_blob_base64(&mut self) -> Result<String, PwshCoreError> {
        const MAGIC: [u8; 4] = [0x06, 0x02, 0x00, 0x00];
        const KEYTYPE: [u8; 4] = [0x00, 0xA4, 0x00, 0x00];
        const RSA1: [u8; 4] = [0x52, 0x53, 0x41, 0x31];
        const BITLEN_2048: [u8; 4] = [0x00, 0x08, 0x00, 0x00];

        let state = self.ensure_key_exchange_state()?;
        let public_key = state.private_key.to_public_key();

        let exponent_be_raw = public_key.e().to_bytes_be();
        if exponent_be_raw.is_empty() || exponent_be_raw.len() > 4 {
            return Err(PwshCoreError::InternalError(format!(
                "unexpected RSA exponent length: {} bytes",
                exponent_be_raw.len()
            )));
        }
        let mut exponent_be_padded = [0u8; 4];
        exponent_be_padded[4 - exponent_be_raw.len()..].copy_from_slice(&exponent_be_raw);
        let exponent_u32 = u32::from_be_bytes(exponent_be_padded);
        let exponent_le_u32_bytes = exponent_u32.to_le_bytes();

        let mut modulus_be = public_key.n().to_bytes_be();
        if modulus_be.len() > 256 {
            return Err(PwshCoreError::InternalError(format!(
                "RSA modulus too large: {} bytes",
                modulus_be.len()
            )));
        }
        if modulus_be.len() < 256 {
            let mut padded = vec![0u8; 256 - modulus_be.len()];
            padded.extend_from_slice(&modulus_be);
            modulus_be = padded;
        }
        let modulus_le_bytes = modulus_be.into_iter().rev().collect::<Vec<u8>>();

        let mut blob = Vec::with_capacity(4 + 4 + 4 + 4 + 4 + 256);
        blob.extend_from_slice(&MAGIC);
        blob.extend_from_slice(&KEYTYPE);
        blob.extend_from_slice(&RSA1);
        blob.extend_from_slice(&BITLEN_2048);
        blob.extend_from_slice(&exponent_le_u32_bytes);
        blob.extend_from_slice(&modulus_le_bytes);

        Ok(base64::engine::general_purpose::STANDARD.encode(blob))
    }

    /// Send a `PIPELINE_INPUT` object to a running pipeline (MS-PSRP §2.2.2.17),
    /// returning one `MaxEnvelopeSize`-bounded WS-Man `Send` SOAP XML per fragment.
    #[instrument(skip(self, value), fields(pipeline_id = %handle.id()))]
    pub fn send_pipeline_input(
        &mut self,
        handle: &PipelineHandle,
        mut value: ironposh_psrp::PsValue,
    ) -> Result<Vec<String>, PwshCoreError> {
        let pipeline = self
            .pipelines
            .get(&handle.id())
            .ok_or(PwshCoreError::InvalidState("Pipeline handle not found"))?;
        if pipeline.is_terminal() {
            return Err(PwshCoreError::InvalidState(
                "Cannot send input to a finished pipeline",
            ));
        }

        self.encrypt_secure_strings_in_value(&mut value)?;
        let input_msg = ironposh_psrp::PipelineInput::new(value);
        let fragmented = self
            .fragmenter
            .fragment(&input_msg, self.id, Some(handle.id()), None)?;
        let arguments = fragmented
            .into_iter()
            .map(|bytes| base64::engine::general_purpose::STANDARD.encode(&bytes[..]))
            .collect::<Vec<_>>();
        self.build_send_envelopes(Some(handle.id()), "stdin", &arguments)
    }

    /// Send `END_OF_PIPELINE_INPUT` to close the input stream of a running pipeline
    /// (MS-PSRP §2.2.2.18).
    #[instrument(skip(self), fields(pipeline_id = %handle.id()))]
    pub fn send_end_of_pipeline_input(
        &mut self,
        handle: &PipelineHandle,
    ) -> Result<Vec<String>, PwshCoreError> {
        let pipeline = self
            .pipelines
            .get(&handle.id())
            .ok_or(PwshCoreError::InvalidState("Pipeline handle not found"))?;
        if pipeline.is_terminal() {
            return Err(PwshCoreError::InvalidState(
                "Cannot close input on a finished pipeline",
            ));
        }

        let fragmented = self.fragmenter.fragment(
            &ironposh_psrp::EndOfPipelineInput,
            self.id,
            Some(handle.id()),
            None,
        )?;
        let arguments = fragmented
            .into_iter()
            .map(|bytes| base64::engine::general_purpose::STANDARD.encode(&bytes[..]))
            .collect::<Vec<_>>();
        self.build_send_envelopes(Some(handle.id()), "stdin", &arguments)
    }

    /// Build WS-Man `Send` envelope(s) for `SET_MAX_RUNSPACES` (MS-PSRP §2.2.2.4).
    pub fn send_set_max_runspaces(
        &mut self,
        max_runspaces: i32,
        call_id: i64,
    ) -> Result<Vec<String>, PwshCoreError> {
        let msg = ironposh_psrp::SetMaxRunspaces::builder()
            .max_runspaces(max_runspaces)
            .call_id(call_id)
            .build();
        self.send_runspace_pool_message(&msg)
    }

    /// Build WS-Man `Send` envelope(s) for `SET_MIN_RUNSPACES` (MS-PSRP §2.2.2.5).
    pub fn send_set_min_runspaces(
        &mut self,
        min_runspaces: i32,
        call_id: i64,
    ) -> Result<Vec<String>, PwshCoreError> {
        let msg = ironposh_psrp::SetMinRunspaces::builder()
            .min_runspaces(min_runspaces)
            .call_id(call_id)
            .build();
        self.send_runspace_pool_message(&msg)
    }

    /// Build WS-Man `Send` envelope(s) for `GET_AVAILABLE_RUNSPACES` (MS-PSRP §2.2.2.8).
    pub fn send_get_available_runspaces(
        &mut self,
        call_id: i64,
    ) -> Result<Vec<String>, PwshCoreError> {
        let msg = ironposh_psrp::GetAvailableRunspaces::builder()
            .call_id(call_id)
            .build();
        self.send_runspace_pool_message(&msg)
    }

    /// Build WS-Man `Send` envelope(s) for `RESET_RUNSPACE_STATE` (MS-PSRP §2.2.2.22).
    pub fn send_reset_runspace_state(
        &mut self,
        call_id: i64,
    ) -> Result<Vec<String>, PwshCoreError> {
        let msg = ironposh_psrp::ResetRunspaceState::builder()
            .call_id(call_id)
            .build();
        self.send_runspace_pool_message(&msg)
    }

    /// Build WS-Man `Command` envelope for `GET_COMMAND_METADATA` (MS-PSRP §2.2.2.12).
    pub fn invoke_get_command_metadata(
        &mut self,
        uuid: Uuid,
        msg: &ironposh_psrp::GetCommandMetadata,
    ) -> Result<String, PwshCoreError> {
        let handle = self.init_pipeline(uuid)?;
        let fragmented = self
            .fragmenter
            .fragment(msg, self.id, Some(handle.id()), None)?;
        let mut arguments = fragmented
            .into_iter()
            .map(|bytes| base64::engine::general_purpose::STANDARD.encode(&bytes[..]))
            .collect::<Vec<_>>();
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
        if let Some(pipeline) = self.pipelines.get_mut(&handle.id()) {
            pipeline.set_state(PsInvocationState::Running);
        }
        let request = self.shell.create_pipeline_request(
            &self.connection,
            handle.id(),
            first_arg,
            None,
            None,
        );
        Ok(request.into().to_xml_string()?)
    }

    /// Create, populate, and invoke a pipeline in one operation
    pub(crate) fn invoke_spec(
        &mut self,
        uuid: Uuid,
        spec: PipelineSpec,
    ) -> Result<String, PwshCoreError> {
        // 1) Create the pipeline
        let handle = self.init_pipeline(uuid)?;
        if let Some(pipeline) = self.pipelines.get_mut(&handle.id()) {
            pipeline.set_nested(spec.is_nested);
            pipeline.set_has_input(spec.has_input);
        }

        // 2) Add all commands from the spec
        for cmd in spec.commands {
            self.add_command(&handle, cmd)?;
        }

        // 3) Invoke the pipeline using existing logic
        self.invoke_pipeline_request(&handle)
    }
}
