use anyhow::Context;
use futures::SinkExt;
use futures::channel::mpsc::Receiver;
use ironposh_client_core::connector::{WinRmConfig, active_session::UserEvent};
use ironposh_client_core::pipeline::{PipelineCommand, PipelineSpec};
use ironposh_client_core::powershell::PipelineHandle;
use tracing::instrument;

use crate::{
    HttpClient,
    connection::{self, ConnectionHandle},
};

/// Async PowerShell client for executing commands and managing sessions
#[derive(Clone)]
pub struct RemoteAsyncPowershellClient {
    handle: ConnectionHandle,
}

/// Everything produced by [`RemoteAsyncPowershellClient::open_task`].
///
/// Bundles the client handle, the host I/O and event channels, and the
/// background connection task that must be polled (typically spawned) to
/// drive the session.
pub struct OpenedSession<T> {
    /// Client handle for issuing pipelines and disconnect/reconnect requests.
    pub client: RemoteAsyncPowershellClient,
    /// Host call I/O (host calls from the runspace plus the response submitter).
    pub host_io: crate::HostIo,
    /// Session lifecycle events (connection established, errors, closed, ...).
    pub session_events: futures::channel::mpsc::UnboundedReceiver<crate::SessionEvent>,
    /// Runspace pool disconnect/reconnect notifications.
    pub lifecycle_events: futures::channel::mpsc::UnboundedReceiver<crate::PoolLifecycleEvent>,
    /// Background task driving the connection; resolves when the session ends.
    ///
    /// Generic rather than boxed because `HttpClient::send_request` futures
    /// carry no `Send` bound (the wasm client's futures are thread-local), so
    /// the task can only be boxed where the concrete client type is known.
    pub connection_task: T,
}

impl RemoteAsyncPowershellClient {
    /// Create a new client and background task for the given configuration.
    ///
    /// When `connect_shell_id` is set, the client attaches to that existing
    /// disconnected runspace pool shell (WSMan Connect / browser-refresh
    /// reattach) instead of creating a new one.
    pub fn open_task(
        config: WinRmConfig,
        connect_shell_id: Option<uuid::Uuid>,
        client: impl HttpClient,
    ) -> OpenedSession<impl std::future::Future<Output = anyhow::Result<()>>> {
        let (handle, host_io, session_event_rx, lifecycle_event_rx, task) =
            connection::establish_connection(config, connect_shell_id, client);

        OpenedSession {
            client: Self { handle },
            host_io,
            session_events: session_event_rx,
            lifecycle_events: lifecycle_event_rx,
            connection_task: task,
        }
    }

    /// Create a new client using the serial (single-connection) session loop.
    ///
    /// All WinRM operations are serialized through a single HTTP connection.
    /// Required when the transport only allows one connection per token
    /// (e.g. Devolutions Gateway with jti-based replay detection).
    /// Supports `connect_shell_id` reattach and `Disconnect`/`Reconnect`.
    pub fn open_task_serial(
        config: WinRmConfig,
        connect_shell_id: Option<uuid::Uuid>,
        client: impl HttpClient,
    ) -> OpenedSession<impl std::future::Future<Output = anyhow::Result<()>>> {
        let (handle, host_io, session_event_rx, lifecycle_event_rx, task) =
            connection::establish_connection_serial(config, connect_shell_id, client);

        OpenedSession {
            client: Self { handle },
            host_io,
            session_events: session_event_rx,
            lifecycle_events: lifecycle_event_rx,
            connection_task: task,
        }
    }

    /// Execute a PowerShell command and return its output
    #[instrument(skip(self))]
    pub async fn send_script(&mut self, script: String) -> anyhow::Result<Receiver<UserEvent>> {
        let (_pipeline, rx) = self.start_script(script).await?;
        Ok(rx)
    }

    /// Like [`Self::send_script`], but also hands back the pipeline's handle
    /// right away, so the caller can stop the command with
    /// [`Self::kill_pipeline`] without reading its output first.
    #[instrument(skip(self))]
    pub async fn start_script(
        &mut self,
        script: String,
    ) -> anyhow::Result<(PipelineHandle, Receiver<UserEvent>)> {
        // Build the command pipeline
        let commands = vec![
            PipelineCommand::new_script(script),
            PipelineCommand::new_output_stream(),
        ];

        let uuid = uuid::Uuid::new_v4();
        let (tx, rx) = futures::channel::mpsc::channel(10);

        self.handle
            .pipeline_input_tx
            .send(connection::PipelineInput::Invoke {
                uuid,
                spec: PipelineSpec::new(commands),
                response_tx: tx,
            })
            .await
            .context("Failed to send CreatePipeline operation")?;

        self.handle
            .pipeline_input_tx
            .flush()
            .await
            .context("Failed to flush pipeline input")?;

        Ok((PipelineHandle::new(uuid), rx))
    }

    /// Execute a nested PowerShell script (e.g. inside `EnterNestedPrompt` or a
    /// debugger prompt) with `CreatePipeline::is_nested = true`.
    #[instrument(skip(self))]
    pub async fn send_nested_script(
        &mut self,
        script: String,
    ) -> anyhow::Result<Receiver<UserEvent>> {
        let commands = vec![
            PipelineCommand::new_script(script),
            PipelineCommand::new_output_stream(),
        ];
        let (_handle, rx) = self
            .start_pipeline(PipelineSpec::new(commands).with_nested())
            .await?;
        Ok(rx)
    }

    /// Start a pipeline from an explicit [`PipelineSpec`] (supporting nested
    /// pipelines and streamed `PipelineInput`), returning its handle and event stream.
    #[instrument(skip(self, spec))]
    pub async fn start_pipeline(
        &mut self,
        spec: PipelineSpec,
    ) -> anyhow::Result<(PipelineHandle, Receiver<UserEvent>)> {
        let uuid = uuid::Uuid::new_v4();
        let (tx, rx) = futures::channel::mpsc::channel(10);

        self.handle
            .pipeline_input_tx
            .send(connection::PipelineInput::Invoke {
                uuid,
                spec,
                response_tx: tx,
            })
            .await
            .context("Failed to send CreatePipeline operation")?;

        self.handle
            .pipeline_input_tx
            .flush()
            .await
            .context("Failed to flush pipeline input")?;

        Ok((PipelineHandle::new(uuid), rx))
    }

    /// Stream an input object (`PIPELINE_INPUT`) to a running pipeline started with
    /// [`PipelineSpec::with_input`].
    #[instrument(skip(self, value))]
    pub async fn send_pipeline_input(
        &mut self,
        pipeline_handle: PipelineHandle,
        value: ironposh_psrp::PsValue,
    ) -> anyhow::Result<()> {
        self.handle
            .pipeline_input_tx
            .send(connection::PipelineInput::SendInput {
                pipeline_handle,
                value,
            })
            .await
            .context("Failed to send PipelineInput operation")?;
        Ok(())
    }

    /// Close the input stream (`END_OF_PIPELINE_INPUT`) of a running pipeline.
    #[instrument(skip(self))]
    pub async fn end_pipeline_input(
        &mut self,
        pipeline_handle: PipelineHandle,
    ) -> anyhow::Result<()> {
        self.handle
            .pipeline_input_tx
            .send(connection::PipelineInput::EndInput { pipeline_handle })
            .await
            .context("Failed to send EndOfPipelineInput operation")?;
        Ok(())
    }

    /// Execute a PowerShell script and return raw PSRP output objects (no Out-String formatting).
    #[instrument(skip(self))]
    pub async fn send_script_raw(&mut self, script: String) -> anyhow::Result<Receiver<UserEvent>> {
        let commands = vec![PipelineCommand::new_script(script)];

        let (tx, rx) = futures::channel::mpsc::channel(10);

        self.handle
            .pipeline_input_tx
            .send(connection::PipelineInput::Invoke {
                uuid: uuid::Uuid::new_v4(),
                spec: PipelineSpec::new(commands),
                response_tx: tx,
            })
            .await
            .context("Failed to send CreatePipeline operation")?;

        self.handle
            .pipeline_input_tx
            .flush()
            .await
            .context("Failed to flush pipeline input")?;

        Ok(rx)
    }

    #[instrument(skip(self))]
    pub async fn send_command(&mut self, command: String) -> anyhow::Result<Receiver<UserEvent>> {
        let (tx, rx) = futures::channel::mpsc::channel(10);

        self.handle
            .pipeline_input_tx
            .send(connection::PipelineInput::Invoke {
                uuid: uuid::Uuid::new_v4(),
                spec: PipelineSpec::new(vec![PipelineCommand::new_command(command)]),
                response_tx: tx,
            })
            .await
            .context("Failed to send CreatePipeline operation")?;

        Ok(rx)
    }

    pub async fn kill_pipeline(&mut self, pipeline_handle: PipelineHandle) -> anyhow::Result<()> {
        self.handle
            .pipeline_input_tx
            .send(connection::PipelineInput::Kill { pipeline_handle })
            .await
            .context("Failed to send KillPipeline operation")?;

        Ok(())
    }

    /// Disconnect the runspace pool shell (MS-WSMV Disconnect).
    ///
    /// Completion is reported through the `PoolLifecycleEvent` channel returned
    /// by [`Self::open_task`] or [`Self::open_task_serial`].
    #[instrument(skip(self))]
    pub async fn disconnect(&mut self) -> anyhow::Result<()> {
        self.handle
            .pipeline_input_tx
            .send(connection::PipelineInput::Disconnect)
            .await
            .context("Failed to send Disconnect operation")?;

        Ok(())
    }

    /// Reconnect a previously disconnected runspace pool shell (MS-WSMV Reconnect).
    ///
    /// Completion is reported through the `PoolLifecycleEvent` channel returned
    /// by [`Self::open_task`] or [`Self::open_task_serial`].
    #[instrument(skip(self))]
    pub async fn reconnect(&mut self) -> anyhow::Result<()> {
        self.handle
            .pipeline_input_tx
            .send(connection::PipelineInput::Reconnect)
            .await
            .context("Failed to send Reconnect operation")?;

        Ok(())
    }

    /// Gracefully close and delete the remote WinRM shell (WS-Transfer Delete)
    /// and wait for the session loop to finish teardown.
    ///
    /// Safe to call even if the session has already ended.
    #[instrument(skip(self))]
    pub async fn close(&mut self) -> anyhow::Result<()> {
        let (ack_tx, ack_rx) = futures::channel::oneshot::channel();
        if self
            .handle
            .pipeline_input_tx
            .send(connection::PipelineInput::Close { ack: ack_tx })
            .await
            .is_err()
        {
            // Session already ended.
            return Ok(());
        }
        match ack_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(anyhow::anyhow!("{err}")),
            Err(_) => Err(anyhow::anyhow!(
                "session ended before remote shell close was confirmed"
            )),
        }
    }

    /// Update the maximum runspace count on the server pool (`SET_MAX_RUNSPACES`).
    #[instrument(skip(self))]
    pub async fn set_max_runspaces(&mut self, max_runspaces: i32) -> anyhow::Result<bool> {
        let call_id = self.handle.alloc_call_id();
        let (tx, rx) = futures::channel::oneshot::channel();
        self.handle
            .pipeline_input_tx
            .send(connection::PipelineInput::SetMaxRunspaces {
                max_runspaces,
                call_id,
                reply: tx,
            })
            .await
            .context("Failed to send SetMaxRunspaces")?;
        let avail = rx
            .await
            .context("Session ended before RunspaceAvailability response")?
            .map_err(anyhow::Error::msg)?;
        avail
            .as_bool()
            .ok_or_else(|| anyhow::anyhow!("unexpected RunspaceAvailability payload: {avail:?}"))
    }

    /// Update the minimum runspace count on the server pool (`SET_MIN_RUNSPACES`).
    #[instrument(skip(self))]
    pub async fn set_min_runspaces(&mut self, min_runspaces: i32) -> anyhow::Result<bool> {
        let call_id = self.handle.alloc_call_id();
        let (tx, rx) = futures::channel::oneshot::channel();
        self.handle
            .pipeline_input_tx
            .send(connection::PipelineInput::SetMinRunspaces {
                min_runspaces,
                call_id,
                reply: tx,
            })
            .await
            .context("Failed to send SetMinRunspaces")?;
        let avail = rx
            .await
            .context("Session ended before RunspaceAvailability response")?
            .map_err(anyhow::Error::msg)?;
        avail
            .as_bool()
            .ok_or_else(|| anyhow::anyhow!("unexpected RunspaceAvailability payload: {avail:?}"))
    }

    /// Query the number of available runspaces on the server pool (`GET_AVAILABLE_RUNSPACES`).
    #[instrument(skip(self))]
    pub async fn get_available_runspaces(&mut self) -> anyhow::Result<i64> {
        let call_id = self.handle.alloc_call_id();
        let (tx, rx) = futures::channel::oneshot::channel();
        self.handle
            .pipeline_input_tx
            .send(connection::PipelineInput::GetAvailableRunspaces { call_id, reply: tx })
            .await
            .context("Failed to send GetAvailableRunspaces")?;
        let avail = rx
            .await
            .context("Session ended before RunspaceAvailability response")?
            .map_err(anyhow::Error::msg)?;
        avail
            .as_count()
            .ok_or_else(|| anyhow::anyhow!("unexpected RunspaceAvailability payload: {avail:?}"))
    }

    /// Reset the remote runspace state (`RESET_RUNSPACE_STATE`).
    #[instrument(skip(self))]
    pub async fn reset_runspace_state(&mut self) -> anyhow::Result<bool> {
        let call_id = self.handle.alloc_call_id();
        let (tx, rx) = futures::channel::oneshot::channel();
        self.handle
            .pipeline_input_tx
            .send(connection::PipelineInput::ResetRunspaceState { call_id, reply: tx })
            .await
            .context("Failed to send ResetRunspaceState")?;
        let avail = rx
            .await
            .context("Session ended before RunspaceAvailability response")?
            .map_err(anyhow::Error::msg)?;
        avail
            .as_bool()
            .ok_or_else(|| anyhow::anyhow!("unexpected RunspaceAvailability payload: {avail:?}"))
    }

    /// Query command metadata from the remote endpoint (`GET_COMMAND_METADATA`).
    #[instrument(skip(self))]
    pub async fn get_command_metadata(
        &mut self,
        request: ironposh_psrp::GetCommandMetadata,
    ) -> anyhow::Result<Receiver<UserEvent>> {
        let uuid = uuid::Uuid::new_v4();
        let (tx, rx) = futures::channel::mpsc::channel(10);
        self.handle
            .pipeline_input_tx
            .send(connection::PipelineInput::GetCommandMetadata {
                uuid,
                request,
                response_tx: tx,
            })
            .await
            .context("Failed to send GetCommandMetadata")?;
        Ok(rx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;

    #[test]
    fn client_queues_disconnect_and_reconnect() {
        let (pipeline_input_tx, mut pipeline_input_rx) = futures::channel::mpsc::channel(4);
        let mut client = RemoteAsyncPowershellClient {
            handle: ConnectionHandle {
                pipeline_input_tx,
                next_call_id: std::sync::Arc::new(std::sync::atomic::AtomicI64::new(1)),
            },
        };

        client
            .disconnect()
            .now_or_never()
            .expect("disconnect future resolves")
            .expect("disconnect succeeds");
        client
            .reconnect()
            .now_or_never()
            .expect("reconnect future resolves")
            .expect("reconnect succeeds");

        assert!(matches!(
            pipeline_input_rx.try_next().unwrap(),
            Some(connection::PipelineInput::Disconnect)
        ));
        assert!(matches!(
            pipeline_input_rx.try_next().unwrap(),
            Some(connection::PipelineInput::Reconnect)
        ));
    }
}
