//! Sans-IO WS-Man shell enumeration (`Enumerate` / `Pull`) for discovering
//! active and disconnected remote PowerShell sessions on a WinRM endpoint.

use ironposh_winrm::{
    cores::{Tag, Text},
    rsp::shell_value::ShellValue,
    soap::{SoapEnvelope, body::SoapBody},
    ws_management::{
        WsAction, WsMan,
        body::{EnumerateTag, EnumerateValue, PullTag, PullValue},
    },
};
use ironposh_xml::mapping::FromXml as _;

use crate::{
    PwshCoreError,
    connector::{
        WinRmConfig,
        auth_sequence::AuthSequenceConfig,
        connection_pool::{ConnectionPool, ConnectionPoolAccept, ConnectionPoolConfig, TrySend},
        http::HttpResponseTargeted,
    },
};

const DEFAULT_MAX_ELEMENTS: u32 = 50;

/// Normalize a wire `ShellId` by stripping any optional `uuid:` prefix (MS-WSMV §4.7.6).
fn normalize_shell_id(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("uuid:")
        .or_else(|| trimmed.strip_prefix("UUID:"))
        .unwrap_or(trimmed)
        .to_owned()
}

/// Metadata for a single remote WinRM shell discovered via WS-Man `Enumerate`/`Pull`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteShellInfo {
    pub shell_id: Option<String>,
    pub name: Option<String>,
    pub resource_uri: Option<String>,
    pub state: Option<String>,
    pub owner: Option<String>,
    pub client_ip: Option<String>,
    pub shell_run_time: Option<String>,
    pub shell_inactivity: Option<String>,
}

impl RemoteShellInfo {
    fn from_shell_value(shell: &ShellValue<'_>) -> Self {
        Self {
            shell_id: shell
                .shell_id
                .as_ref()
                .map(|s| normalize_shell_id(<&str>::from(s.as_ref()))),
            name: shell
                .name
                .as_ref()
                .map(|s| <&str>::from(s.as_ref()).to_owned()),
            resource_uri: shell
                .resource_uri
                .as_ref()
                .map(|s| <&str>::from(s.as_ref()).to_owned()),
            state: shell
                .state
                .as_ref()
                .map(|s| <&str>::from(s.as_ref()).to_owned()),
            owner: shell
                .owner
                .as_ref()
                .map(|s| <&str>::from(s.as_ref()).to_owned()),
            client_ip: shell
                .client_ip
                .as_ref()
                .map(|s| <&str>::from(s.as_ref()).to_owned()),
            shell_run_time: shell
                .shell_run_time
                .as_ref()
                .map(|s| <&str>::from(s.as_ref()).to_owned()),
            shell_inactivity: shell
                .shell_inactivity
                .as_ref()
                .map(|s| <&str>::from(s.as_ref()).to_owned()),
        }
    }
}

/// Output of one step of [`ShellEnumerator`].
#[expect(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum ShellEnumeratorStep {
    SendBack(TrySend),
    Done(Vec<RemoteShellInfo>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnumState {
    Idle,
    AwaitingEnumerate,
    AwaitingPull,
    Done,
}

/// Sans-IO state machine that enumerates WinRM shells (`Enumerate` + `Pull` loop).
#[derive(Debug)]
pub struct ShellEnumerator {
    wsman: WsMan,
    resource_uri: String,
    connection_pool: ConnectionPool,
    state: EnumState,
    shells: Vec<RemoteShellInfo>,
}

impl ShellEnumerator {
    pub fn new(config: WinRmConfig) -> Self {
        let resource_uri = config.shell_resource_uri();
        let wsman = config.operation_timeout_secs.map_or_else(
            || {
                WsMan::builder()
                    .to(config.wsman_to(None))
                    .resource_uri(resource_uri.clone())
                    .build()
            },
            |timeout| {
                WsMan::builder()
                    .to(config.wsman_to(None))
                    .resource_uri(resource_uri.clone())
                    .operation_timeout(timeout)
                    .build()
            },
        );
        let pool_cfg = ConnectionPoolConfig::from(&config);
        let auth_cfg = AuthSequenceConfig::new(
            config.authentication,
            config.transport.requires_sspi_sealing(),
        );
        Self {
            wsman,
            resource_uri,
            connection_pool: ConnectionPool::new(pool_cfg, auth_cfg),
            state: EnumState::Idle,
            shells: Vec::new(),
        }
    }

    pub fn step(
        &mut self,
        response: Option<HttpResponseTargeted>,
    ) -> Result<ShellEnumeratorStep, PwshCoreError> {
        match self.state {
            EnumState::Idle => {
                let enum_val = EnumerateValue::new()
                    .with_optimization(true)
                    .with_max_elements(DEFAULT_MAX_ELEMENTS);
                let xml = self
                    .wsman
                    .invoke(
                        &WsAction::Enumerate,
                        Some(&self.resource_uri),
                        SoapBody::builder()
                            .enumerate(Tag::from_name(EnumerateTag).with_value(enum_val))
                            .build(),
                        None,
                        None,
                    )
                    .into_element()
                    .to_xml_string()?;
                let try_send = self.connection_pool.send(&xml)?;
                self.state = EnumState::AwaitingEnumerate;
                Ok(ShellEnumeratorStep::SendBack(try_send))
            }
            EnumState::AwaitingEnumerate | EnumState::AwaitingPull => {
                let response = response.ok_or(PwshCoreError::InvalidState(
                    "ShellEnumerator expected an HTTP response",
                ))?;
                let xml_body = match self.connection_pool.accept(response)? {
                    ConnectionPoolAccept::Body(body) => body,
                    ConnectionPoolAccept::SendBack(mut reqs) => {
                        let next = reqs.remove(0);
                        return Ok(ShellEnumeratorStep::SendBack(next));
                    }
                };

                let parsed = ironposh_xml::parser::parse(&xml_body)?;
                let soap = SoapEnvelope::from_xml(parsed.root_element())
                    .map_err(PwshCoreError::XmlParsingError)?;
                crate::runspace_pool::RunspacePool::fault_to_error(&soap)?;

                let (shells, context, end_of_sequence) =
                    if self.state == EnumState::AwaitingEnumerate {
                        let resp = soap
                            .body
                            .as_ref()
                            .enumerate_response
                            .as_ref()
                            .ok_or_else(|| {
                                PwshCoreError::InvalidResponse(
                                    "No EnumerateResponse found in response".into(),
                                )
                            })?
                            .as_ref();
                        (
                            resp.shells
                                .iter()
                                .map(RemoteShellInfo::from_shell_value)
                                .collect::<Vec<_>>(),
                            resp.enumeration_context.clone(),
                            resp.end_of_sequence,
                        )
                    } else {
                        let resp = soap
                            .body
                            .as_ref()
                            .pull_response
                            .as_ref()
                            .ok_or_else(|| {
                                PwshCoreError::InvalidResponse(
                                    "No PullResponse found in response".into(),
                                )
                            })?
                            .as_ref();
                        (
                            resp.shells
                                .iter()
                                .map(RemoteShellInfo::from_shell_value)
                                .collect::<Vec<_>>(),
                            resp.enumeration_context.clone(),
                            resp.end_of_sequence,
                        )
                    };

                self.shells.extend(shells);

                if end_of_sequence || context.is_none() {
                    self.state = EnumState::Done;
                    return Ok(ShellEnumeratorStep::Done(std::mem::take(&mut self.shells)));
                }

                let ctx = context.expect("checked above");
                let pull_val =
                    PullValue::new(Text::from(ctx)).with_max_elements(DEFAULT_MAX_ELEMENTS);
                let pull_xml = self
                    .wsman
                    .invoke(
                        &WsAction::Pull,
                        Some(&self.resource_uri),
                        SoapBody::builder()
                            .pull(Tag::from_name(PullTag).with_value(pull_val))
                            .build(),
                        None,
                        None,
                    )
                    .into_element()
                    .to_xml_string()?;
                let try_send = self.connection_pool.send(&pull_xml)?;
                self.state = EnumState::AwaitingPull;
                Ok(ShellEnumeratorStep::SendBack(try_send))
            }
            EnumState::Done => Err(PwshCoreError::InvalidState(
                "ShellEnumerator already finished",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connector::{
        TransportSecurity,
        config::{AuthenticatorConfig, TlsOptions},
        http::{HttpBody, HttpResponse, ServerAddress},
    };
    use ironposh_psrp::{HostDefaultData, HostInfo, Size};

    fn test_config() -> WinRmConfig {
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
        WinRmConfig {
            server: (ServerAddress::parse("127.0.0.1").unwrap(), 5985),
            transport: TransportSecurity::HttpInsecure,
            authentication: AuthenticatorConfig::Basic {
                username: "u".into(),
                password: "p".into(),
            },
            host_info: HostInfo::builder()
                .host_default_data(host_data)
                .use_runspace_host(true)
                .build(),
            operation_timeout_secs: Some(1.0),
            tls: TlsOptions::default(),
            configuration_name: None,
        }
    }

    #[test]
    fn enumerator_handles_enumerate_then_pull_to_end_of_sequence() {
        let mut enumerator = ShellEnumerator::new(test_config());

        let ShellEnumeratorStep::SendBack(TrySend::JustSend { request, conn_id }) =
            enumerator.step(None).expect("initial step")
        else {
            panic!("expected JustSend");
        };
        let body = request.body.unwrap().as_str().unwrap().to_owned();
        assert!(body.contains("enumeration/Enumerate"));
        assert!(
            body.contains("http://schemas.microsoft.com/powershell/Microsoft.PowerShell"),
            "Enumerate must target the configured PowerShell resource URI, got: {body}"
        );

        let enum_resp = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
            <s:Body><n:EnumerateResponse>
                <n:EnumerationContext>page-2</n:EnumerationContext>
                <w:Items><rsp:Shell><rsp:ShellId>uuid:SHELL-1</rsp:ShellId><rsp:State>Disconnected</rsp:State></rsp:Shell></w:Items>
            </n:EnumerateResponse></s:Body>
        </s:Envelope>"#;

        let ShellEnumeratorStep::SendBack(TrySend::JustSend {
            request: pull_req,
            conn_id: pull_conn,
        }) = enumerator
            .step(Some(HttpResponseTargeted::new(
                HttpResponse {
                    status_code: 200,
                    headers: vec![],
                    body: HttpBody::Xml(enum_resp.to_owned()),
                    peer_cert_der: None,
                },
                conn_id,
                None,
            )))
            .expect("pull step")
        else {
            panic!("expected Pull JustSend");
        };
        let pull_body = pull_req.body.unwrap().as_str().unwrap().to_owned();
        assert!(pull_body.contains("enumeration/Pull"));
        assert!(pull_body.contains("page-2"));

        let pull_resp = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
            <s:Body><n:PullResponse>
                <n:Items><rsp:Shell><rsp:ShellId>SHELL-2</rsp:ShellId><rsp:State>Connected</rsp:State></rsp:Shell></n:Items>
                <n:EndOfSequence/>
            </n:PullResponse></s:Body>
        </s:Envelope>"#;

        let ShellEnumeratorStep::Done(shells) = enumerator
            .step(Some(HttpResponseTargeted::new(
                HttpResponse {
                    status_code: 200,
                    headers: vec![],
                    body: HttpBody::Xml(pull_resp.to_owned()),
                    peer_cert_der: None,
                },
                pull_conn,
                None,
            )))
            .expect("done step")
        else {
            panic!("expected Done");
        };

        assert_eq!(shells.len(), 2);
        assert_eq!(shells[0].shell_id.as_deref(), Some("SHELL-1"));
        assert_eq!(shells[0].state.as_deref(), Some("Disconnected"));
        assert_eq!(shells[1].shell_id.as_deref(), Some("SHELL-2"));
        assert_eq!(shells[1].state.as_deref(), Some("Connected"));
    }
}
