use ironposh_psrp::{CommandParameter, PsValue};

use crate::runspace_pool::PsInvocationState;

/// Represents a single parameter for a command
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parameter {
    Named { name: String, value: PsValue },
    Positional { value: PsValue },
    Switch { name: String, value: bool },
}

/// Represents a single PowerShell command in business logic terms
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineCommand {
    pub command_text: String,
    pub is_script: bool,
    pub parameters: Vec<Parameter>,
}

/// Represents a pipeline specification at the API boundary
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PipelineSpec {
    pub commands: Vec<PipelineCommand>,
    /// Whether this pipeline runs nested inside an already-running pipeline
    /// (e.g. inside `EnterNestedPrompt` / debugger prompt).
    pub is_nested: bool,
    /// Whether the caller will stream `PipelineInput` objects followed by
    /// `EndOfPipelineInput` (controls `CreatePipeline::no_input`).
    pub has_input: bool,
}

impl PipelineSpec {
    pub fn new(commands: Vec<PipelineCommand>) -> Self {
        Self {
            commands,
            is_nested: false,
            has_input: false,
        }
    }

    pub fn with_nested(mut self) -> Self {
        self.is_nested = true;
        self
    }

    pub fn with_input(mut self) -> Self {
        self.has_input = true;
        self
    }
}

impl PipelineCommand {
    pub fn new_script(script: String) -> Self {
        Self {
            command_text: script,
            is_script: true,
            parameters: Vec::new(),
        }
    }

    pub fn new_command(command: String) -> Self {
        Self {
            command_text: command,
            is_script: false,
            parameters: Vec::new(),
        }
    }

    pub fn add_parameter(&mut self, params: Parameter) {
        self.parameters.push(params);
    }

    pub fn with_parameter(mut self, params: Parameter) -> Self {
        self.parameters.push(params);
        self
    }

    pub fn new_output_stream() -> Self {
        Self::new_command("Out-String".to_string()).with_parameter(Parameter::Switch {
            name: "-Stream".to_owned(),
            value: true,
        })
    }
}

/// Represents execution results in business terms
#[derive(Debug, Clone, Default)]
pub struct ExecutionResult {
    pub error_messages: Vec<String>,
    pub warning_messages: Vec<String>,
    pub debug_messages: Vec<String>,
    pub information_messages: Vec<String>,
    pub progress_records: Vec<ironposh_psrp::ProgressRecord>,
    pub information_records: Vec<ironposh_psrp::InformationRecord>,
}

/// Internal representation of a PowerShell pipeline's state and configuration.
/// This is owned and managed by the `RunspacePool`.
#[derive(Debug, Clone)]
pub struct Pipeline {
    state: PsInvocationState,
    pub(crate) commands: Vec<PipelineCommand>,
    pub(crate) is_nested: bool,
    pub(crate) has_input: bool,
    /// `true` once `CommandResponse` has been received from WinRM and the server
    /// knows about this `CommandId` (so `Send(CommandId=...)` is safe to issue).
    ready_for_input: bool,
    pub(crate) results: ExecutionResult,
    /// Base64-encoded overflow PSRP fragments of an oversized `CreatePipeline` message
    /// that did not fit in the initial WS-Man `Command` envelope and must be sent via
    /// sequential WS-Man `Send` requests once `CommandResponse` arrives.
    pending_create_fragments: Vec<String>,
}

impl Pipeline {
    pub(crate) fn new() -> Self {
        Self {
            state: PsInvocationState::NotStarted,
            commands: Vec::new(),
            is_nested: false,
            has_input: false,
            ready_for_input: false,
            results: ExecutionResult::default(),
            pending_create_fragments: Vec::new(),
        }
    }

    pub(crate) fn is_ready_for_input(&self) -> bool {
        self.ready_for_input
    }

    pub(crate) fn mark_ready_for_input(&mut self) {
        self.ready_for_input = true;
    }

    pub(crate) fn is_nested(&self) -> bool {
        self.is_nested
    }

    pub(crate) fn set_nested(&mut self, is_nested: bool) {
        self.is_nested = is_nested;
    }

    pub(crate) fn has_input(&self) -> bool {
        self.has_input
    }

    pub(crate) fn set_has_input(&mut self, has_input: bool) {
        self.has_input = has_input;
    }

    pub(crate) fn set_pending_create_fragments(&mut self, fragments: Vec<String>) {
        self.pending_create_fragments = fragments;
    }

    pub(crate) fn has_pending_create_fragments(&self) -> bool {
        !self.pending_create_fragments.is_empty()
    }

    pub(crate) fn take_pending_create_fragments(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pending_create_fragments)
    }

    pub(crate) fn add_information_record(&mut self, record: ironposh_psrp::InformationRecord) {
        self.results.information_records.push(record);
    }

    pub(crate) fn add_progress_record(&mut self, record: ironposh_psrp::ProgressRecord) {
        self.results.progress_records.push(record);
    }

    pub(crate) fn add_command(&mut self, command: PipelineCommand) {
        self.commands.push(command);
    }

    /// Returns the current invocation state of the pipeline.
    pub(crate) fn state(&self) -> PsInvocationState {
        self.state
    }

    /// Sets the invocation state of the pipeline.
    pub(crate) fn set_state(&mut self, state: PsInvocationState) {
        self.state = state;
    }

    /// Returns `true` when the pipeline has reached a terminal state
    /// (`Completed`, `Failed`, or `Stopped`).
    pub(crate) fn is_terminal(&self) -> bool {
        matches!(
            self.state,
            PsInvocationState::Completed | PsInvocationState::Failed | PsInvocationState::Stopped
        )
    }
}

impl Pipeline {
    /// Convert the business-level pipeline to a protocol-level PowerShellPipeline
    pub(crate) fn to_protocol_pipeline(
        &self,
    ) -> ironposh_psrp::messages::create_pipeline::PowerShellPipeline {
        use ironposh_psrp::Command;

        // Convert all commands to protocol commands
        let protocol_commands: Vec<Command> = self
            .commands
            .iter()
            .map(|cmd| {
                ironposh_psrp::Command::builder()
                    .cmd(cmd.command_text.clone())
                    .is_script(cmd.is_script)
                    .args(
                        cmd.parameters
                            .iter()
                            .map(|param| match param {
                                Parameter::Named { name, value } => {
                                    CommandParameter::named(name.clone(), value.clone())
                                }
                                Parameter::Positional { value } => {
                                    CommandParameter::positional(value.clone())
                                }
                                Parameter::Switch { name, value } => {
                                    CommandParameter::named(name.clone(), *value)
                                }
                            })
                            .collect(),
                    )
                    .build()
            })
            .collect();

        ironposh_psrp::messages::create_pipeline::PowerShellPipeline::builder()
            .is_nested(self.is_nested)
            .redirect_shell_error_output_pipe(true)
            .cmds(protocol_commands)
            .build()
    }
}
