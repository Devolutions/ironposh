use crate::ps_value::{PsPrimitiveValue, PsValue};
use ironposh_macros::{PsDeserialize, PsSerialize};

/// SET_MAX_RUNSPACES (MS-PSRP §2.2.2.4): client → server.
#[derive(Debug, Clone, PartialEq, Eq, typed_builder::TypedBuilder, PsSerialize, PsDeserialize)]
#[ps(message_type = SetMaxRunspaces)]
pub struct SetMaxRunspaces {
    #[ps(name = "MaxRunspaces")]
    pub max_runspaces: i32,
    #[ps(name = "ci")]
    pub call_id: i64,
}

/// SET_MIN_RUNSPACES (MS-PSRP §2.2.2.5): client → server.
#[derive(Debug, Clone, PartialEq, Eq, typed_builder::TypedBuilder, PsSerialize, PsDeserialize)]
#[ps(message_type = SetMinRunspaces)]
pub struct SetMinRunspaces {
    #[ps(name = "MinRunspaces")]
    pub min_runspaces: i32,
    #[ps(name = "ci")]
    pub call_id: i64,
}

/// RUNSPACE_AVAILABILITY (MS-PSRP §2.2.2.6): server → client response to
/// `SET_MAX_RUNSPACES`, `SET_MIN_RUNSPACES`, `GET_AVAILABLE_RUNSPACES`, and
/// `RESET_RUNSPACE_STATE`.
///
/// The `SetMinMaxRunspacesResponse` property carries a `Bool` for
/// SetMax/SetMin/Reset and an `I64` count for `GetAvailableRunspaces`.
#[derive(Debug, Clone, PartialEq, Eq, typed_builder::TypedBuilder, PsSerialize, PsDeserialize)]
#[ps(message_type = RunspaceAvailability)]
pub struct RunspaceAvailability {
    #[ps(name = "SetMinMaxRunspacesResponse")]
    pub response: PsValue,
    #[ps(name = "ci")]
    pub call_id: i64,
}

impl RunspaceAvailability {
    /// Extract boolean result (for `SetMaxRunspaces`, `SetMinRunspaces`, `ResetRunspaceState`).
    pub fn as_bool(&self) -> Option<bool> {
        match &self.response {
            PsValue::Primitive(PsPrimitiveValue::Bool(b)) => Some(*b),
            _ => None,
        }
    }

    /// Extract available runspace count (for `GetAvailableRunspaces`).
    pub fn as_count(&self) -> Option<i64> {
        match &self.response {
            PsValue::Primitive(PsPrimitiveValue::I64(n)) => Some(*n),
            PsValue::Primitive(PsPrimitiveValue::I32(n)) => Some(i64::from(*n)),
            _ => None,
        }
    }
}

/// GET_AVAILABLE_RUNSPACES (MS-PSRP §2.2.2.8): client → server.
#[derive(Debug, Clone, PartialEq, Eq, typed_builder::TypedBuilder, PsSerialize, PsDeserialize)]
#[ps(message_type = GetAvailableRunspaces)]
pub struct GetAvailableRunspaces {
    #[ps(name = "ci")]
    pub call_id: i64,
}

/// RESET_RUNSPACE_STATE (MS-PSRP §2.2.2.22): client → server.
#[derive(Debug, Clone, PartialEq, Eq, typed_builder::TypedBuilder, PsSerialize, PsDeserialize)]
#[ps(message_type = ResetRunspaceState)]
pub struct ResetRunspaceState {
    #[ps(name = "ci")]
    pub call_id: i64,
}

/// USER_EVENT (MS-PSRP §2.2.2.9): server → client forwarded PowerShell engine event.
#[derive(Debug, Clone, PartialEq, Eq, typed_builder::TypedBuilder, PsSerialize, PsDeserialize)]
#[ps(message_type = UserEvent)]
pub struct PsrpUserEvent {
    #[ps(name = "PSEventArgs.EventIdentifier")]
    pub event_identifier: i32,
    #[ps(name = "PSEventArgs.SourceIdentifier")]
    pub source_identifier: String,
    #[builder(default)]
    #[ps(name = "PSEventArgs.TimeGenerated", with = "datetime_conv")]
    pub time_generated: Option<String>,
    #[builder(default)]
    #[ps(name = "PSEventArgs.Sender")]
    pub sender: Option<PsValue>,
    #[builder(default)]
    #[ps(name = "PSEventArgs.SourceArgs")]
    pub source_args: Option<PsValue>,
    #[builder(default)]
    #[ps(name = "PSEventArgs.MessageData")]
    pub message_data: Option<PsValue>,
    #[builder(default)]
    #[ps(name = "PSEventArgs.ComputerName")]
    pub computer_name: Option<String>,
    #[builder(default)]
    #[ps(name = "PSEventArgs.RunspaceId", with = "guid_conv")]
    pub runspace_id: Option<String>,
}

mod datetime_conv {
    use crate::PowerShellRemotingError;
    use crate::ps_value::{PsPrimitiveValue, PsValue};

    pub fn to_ps_value(value: &str) -> PsValue {
        PsValue::Primitive(PsPrimitiveValue::DateTime(value.to_owned()))
    }

    pub fn from_ps_value(value: &PsValue) -> Result<String, PowerShellRemotingError> {
        match value {
            PsValue::Primitive(PsPrimitiveValue::DateTime(s) | PsPrimitiveValue::Str(s)) => {
                Ok(s.clone())
            }
            other => Err(PowerShellRemotingError::InvalidMessage(format!(
                "expected DateTime for TimeGenerated, got {other:?}"
            ))),
        }
    }
}

mod guid_conv {
    use crate::PowerShellRemotingError;
    use crate::ps_value::{PsPrimitiveValue, PsValue};

    pub fn to_ps_value(value: &str) -> PsValue {
        PsValue::Primitive(PsPrimitiveValue::Guid(value.to_owned()))
    }

    pub fn from_ps_value(value: &PsValue) -> Result<String, PowerShellRemotingError> {
        match value {
            PsValue::Primitive(PsPrimitiveValue::Guid(s) | PsPrimitiveValue::Str(s)) => {
                Ok(s.clone())
            }
            other => Err(PowerShellRemotingError::InvalidMessage(format!(
                "expected Guid for RunspaceId, got {other:?}"
            ))),
        }
    }
}

/// GET_COMMAND_METADATA (MS-PSRP §2.2.2.12 / §2.2.3.19): client → server command discovery.
///
/// `CommandType` is serialized as a `System.Management.Automation.CommandTypes`
/// enum `<Obj>`, and `Namespace` / `ArgumentList` always emit `<Nil>` when omitted.
#[derive(Debug, Clone, PartialEq, Eq, typed_builder::TypedBuilder)]
pub struct GetCommandMetadata {
    pub name: Vec<String>,
    #[builder(default = 0x3FF)]
    pub command_type: i32,
    #[builder(default)]
    pub namespace: Option<Vec<String>>,
    #[builder(default)]
    pub argument_list: Option<Vec<PsValue>>,
}

impl crate::ps_value::PsObjectWithType for GetCommandMetadata {
    fn message_type(&self) -> crate::MessageType {
        crate::MessageType::GetCommandMetadata
    }

    fn to_ps_object(&self) -> PsValue {
        let mut props = crate::ps_value::Properties::new();
        props.insert_extended("Name", opt_string_list_conv::to_ps_value(&self.name));
        props.insert_extended(
            "CommandType",
            command_types_conv::to_ps_value(self.command_type),
        );
        props.insert_extended(
            "Namespace",
            self.namespace.as_deref().map_or(
                PsValue::Primitive(PsPrimitiveValue::Nil),
                opt_string_list_conv::to_ps_value,
            ),
        );
        props.insert_extended(
            "ArgumentList",
            self.argument_list.as_deref().map_or(
                PsValue::Primitive(PsPrimitiveValue::Nil),
                opt_value_list_conv::to_ps_value,
            ),
        );
        PsValue::Object(crate::ps_value::ComplexObject {
            type_def: None,
            to_string: None,
            content: crate::ps_value::ComplexObjectContent::Standard,
            properties: props,
        })
    }
}

impl TryFrom<crate::ps_value::ComplexObject> for GetCommandMetadata {
    type Error = crate::PowerShellRemotingError;

    fn try_from(obj: crate::ps_value::ComplexObject) -> Result<Self, Self::Error> {
        let name = obj
            .properties
            .get("Name")
            .ok_or_else(|| {
                crate::PowerShellRemotingError::InvalidMessage(
                    "GetCommandMetadata missing Name".to_owned(),
                )
            })
            .and_then(opt_string_list_conv::from_ps_value)?;
        let command_type = obj
            .properties
            .get("CommandType")
            .map_or(Ok(0x3FF), command_types_conv::from_ps_value)?;
        let namespace = match obj.properties.get("Namespace") {
            None | Some(PsValue::Primitive(PsPrimitiveValue::Nil)) => None,
            Some(v) => Some(opt_string_list_conv::from_ps_value(v)?),
        };
        let argument_list = match obj.properties.get("ArgumentList") {
            None | Some(PsValue::Primitive(PsPrimitiveValue::Nil)) => None,
            Some(v) => Some(opt_value_list_conv::from_ps_value(v)?),
        };
        Ok(Self {
            name,
            command_type,
            namespace,
            argument_list,
        })
    }
}

mod command_types_conv {
    use crate::PowerShellRemotingError;
    use crate::ps_value::{
        ComplexObject, ComplexObjectContent, PsEnums, PsPrimitiveValue, PsType, PsValue,
    };
    use std::borrow::Cow;

    pub fn to_ps_value(value: i32) -> PsValue {
        PsValue::Object(ComplexObject {
            type_def: Some(PsType {
                type_names: vec![
                    Cow::Borrowed("System.Management.Automation.CommandTypes"),
                    Cow::Borrowed("System.Enum"),
                    Cow::Borrowed("System.ValueType"),
                    Cow::Borrowed("System.Object"),
                ],
            }),
            to_string: Some(value.to_string()),
            content: ComplexObjectContent::PsEnums(PsEnums { value }),
            properties: crate::ps_value::Properties::new(),
        })
    }

    pub fn from_ps_value(value: &PsValue) -> Result<i32, PowerShellRemotingError> {
        match value {
            PsValue::Primitive(PsPrimitiveValue::I32(v)) => Ok(*v),
            PsValue::Object(obj) => match &obj.content {
                ComplexObjectContent::PsEnums(e) => Ok(e.value),
                ComplexObjectContent::ExtendedPrimitive(PsPrimitiveValue::I32(v)) => Ok(*v),
                other => Err(PowerShellRemotingError::InvalidMessage(format!(
                    "expected CommandTypes enum object, got {other:?}"
                ))),
            },
            other @ PsValue::Primitive(_) => Err(PowerShellRemotingError::InvalidMessage(format!(
                "expected CommandTypes enum object, got {other:?}"
            ))),
        }
    }
}

mod opt_string_list_conv {
    use crate::PowerShellRemotingError;
    use crate::ps_value::{
        ComplexObject, ComplexObjectContent, Container, PsPrimitiveValue, PsType, PsValue,
    };
    use std::borrow::Cow;

    pub fn to_ps_value(values: &[String]) -> PsValue {
        PsValue::Object(ComplexObject {
            type_def: Some(PsType {
                type_names: vec![
                    Cow::Borrowed("System.String[]"),
                    Cow::Borrowed("System.Array"),
                    Cow::Borrowed("System.Object"),
                ],
            }),
            to_string: None,
            content: ComplexObjectContent::Container(Container::List(
                values
                    .iter()
                    .map(|s| PsValue::Primitive(PsPrimitiveValue::Str(s.clone())))
                    .collect(),
            )),
            properties: crate::ps_value::Properties::new(),
        })
    }

    pub fn from_ps_value(value: &PsValue) -> Result<Vec<String>, PowerShellRemotingError> {
        match value {
            PsValue::Object(obj) => match &obj.content {
                ComplexObjectContent::Container(Container::List(items)) => items
                    .iter()
                    .map(|item| match item {
                        PsValue::Primitive(PsPrimitiveValue::Str(s)) => Ok(s.clone()),
                        other => Err(PowerShellRemotingError::InvalidMessage(format!(
                            "expected String in list, got {other:?}"
                        ))),
                    })
                    .collect(),
                other => Err(PowerShellRemotingError::InvalidMessage(format!(
                    "expected list container, got {other:?}"
                ))),
            },
            other @ PsValue::Primitive(_) => Err(PowerShellRemotingError::InvalidMessage(format!(
                "expected String[] object, got {other:?}"
            ))),
        }
    }
}

mod opt_value_list_conv {
    use crate::PowerShellRemotingError;
    use crate::ps_value::{ComplexObject, ComplexObjectContent, Container, PsType, PsValue};
    use std::borrow::Cow;

    pub fn to_ps_value(values: &[PsValue]) -> PsValue {
        PsValue::Object(ComplexObject {
            type_def: Some(PsType {
                type_names: vec![
                    Cow::Borrowed("System.Object[]"),
                    Cow::Borrowed("System.Array"),
                    Cow::Borrowed("System.Object"),
                ],
            }),
            to_string: None,
            content: ComplexObjectContent::Container(Container::List(values.to_vec())),
            properties: crate::ps_value::Properties::new(),
        })
    }

    pub fn from_ps_value(value: &PsValue) -> Result<Vec<PsValue>, PowerShellRemotingError> {
        match value {
            PsValue::Object(obj) => match &obj.content {
                ComplexObjectContent::Container(Container::List(items)) => Ok(items.clone()),
                other => Err(PowerShellRemotingError::InvalidMessage(format!(
                    "expected list container, got {other:?}"
                ))),
            },
            other @ PsValue::Primitive(_) => Err(PowerShellRemotingError::InvalidMessage(format!(
                "expected Object[] object, got {other:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Destination, PowerShellRemotingMessage, PsObjectWithType, PsrpMessage};
    use uuid::Uuid;

    fn roundtrip_wire(msg: &dyn PsObjectWithType) -> PsrpMessage {
        let wire = PowerShellRemotingMessage::new(
            Destination::Server,
            msg.message_type(),
            Uuid::nil(),
            None,
            &msg.to_ps_object(),
        )
        .expect("serialize wire");
        PsrpMessage::parse(&wire).expect("parse wire")
    }

    #[test]
    fn roundtrips_pool_management_messages() {
        let set_max = SetMaxRunspaces::builder()
            .max_runspaces(5)
            .call_id(1)
            .build();
        assert!(matches!(
            roundtrip_wire(&set_max),
            PsrpMessage::SetMaxRunspaces(parsed) if parsed == set_max
        ));

        let set_min = SetMinRunspaces::builder()
            .min_runspaces(2)
            .call_id(2)
            .build();
        assert!(matches!(
            roundtrip_wire(&set_min),
            PsrpMessage::SetMinRunspaces(parsed) if parsed == set_min
        ));

        let avail = RunspaceAvailability::builder()
            .response(PsValue::from(true))
            .call_id(3)
            .build();
        assert_eq!(avail.as_bool(), Some(true));
        assert!(matches!(
            roundtrip_wire(&avail),
            PsrpMessage::RunspaceAvailability(parsed) if parsed == avail
        ));

        let avail_count = RunspaceAvailability::builder()
            .response(PsValue::Primitive(PsPrimitiveValue::I64(4)))
            .call_id(4)
            .build();
        assert_eq!(avail_count.as_count(), Some(4));

        let get_avail = GetAvailableRunspaces::builder().call_id(5).build();
        assert!(matches!(
            roundtrip_wire(&get_avail),
            PsrpMessage::GetAvailableRunspaces(parsed) if parsed == get_avail
        ));

        let reset = ResetRunspaceState::builder().call_id(6).build();
        assert!(matches!(
            roundtrip_wire(&reset),
            PsrpMessage::ResetRunspaceState(parsed) if parsed == reset
        ));

        let ev = PsrpUserEvent::builder()
            .event_identifier(10)
            .source_identifier("MySource".to_owned())
            .message_data(Some(PsValue::from("payload")))
            .build();
        assert!(matches!(
            roundtrip_wire(&ev),
            PsrpMessage::UserEvent(parsed) if *parsed == ev
        ));

        let cmd_meta = GetCommandMetadata::builder()
            .name(vec!["Get-Process".to_owned()])
            .build();
        let cmd_wire = PowerShellRemotingMessage::new(
            Destination::Server,
            cmd_meta.message_type(),
            Uuid::nil(),
            None,
            &cmd_meta.to_ps_object(),
        )
        .expect("serialize GetCommandMetadata");
        let cmd_xml = String::from_utf8(cmd_wire.data.clone()).unwrap();
        assert!(
            cmd_xml.contains("System.Management.Automation.CommandTypes"),
            "CommandType must serialize as CommandTypes enum object, got: {cmd_xml}"
        );
        assert!(
            cmd_xml.contains(r#"<Nil N="Namespace""#),
            "omitted Namespace must serialize as Nil, got: {cmd_xml}"
        );
        assert!(
            cmd_xml.contains(r#"<Nil N="ArgumentList""#),
            "omitted ArgumentList must serialize as Nil, got: {cmd_xml}"
        );
        assert!(matches!(
            PsrpMessage::parse(&cmd_wire).expect("parse GetCommandMetadata"),
            PsrpMessage::GetCommandMetadata(parsed) if parsed == cmd_meta
        ));
    }

    #[test]
    fn parses_real_wire_user_event_with_datetime_and_guid_primitives() {
        let xml = r#"<Obj RefId="0"><MS>
            <I32 N="PSEventArgs.EventIdentifier">7</I32>
            <S N="PSEventArgs.SourceIdentifier">PowerShell.Exiting</S>
            <DT N="PSEventArgs.TimeGenerated">2026-12-11T15:00:00.000Z</DT>
            <G N="PSEventArgs.RunspaceId">2d6534d0-6b12-40e3-b773-cba26459cfa8</G>
            <S N="PSEventArgs.ComputerName">WIN-SERVER</S>
        </MS></Obj>"#;
        let wire = PowerShellRemotingMessage {
            destination: Destination::Client,
            message_type: crate::MessageType::UserEvent,
            rpid: Uuid::nil(),
            pid: None,
            data: xml.as_bytes().to_vec(),
        };
        let PsrpMessage::UserEvent(ev) = PsrpMessage::parse(&wire).expect("parse real USER_EVENT")
        else {
            panic!("expected UserEvent");
        };
        assert_eq!(ev.event_identifier, 7);
        assert_eq!(ev.source_identifier, "PowerShell.Exiting");
        assert_eq!(
            ev.time_generated.as_deref(),
            Some("2026-12-11T15:00:00.000Z")
        );
        assert_eq!(
            ev.runspace_id.as_deref(),
            Some("2d6534d0-6b12-40e3-b773-cba26459cfa8")
        );
        assert_eq!(ev.computer_name.as_deref(), Some("WIN-SERVER"));
    }
}
