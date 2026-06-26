use crate::{
    MessageType,
    ps_value::{ComplexObject, PsObjectWithType, PsValue},
};

/// PIPELINE_INPUT (MS-PSRP §2.2.2.17): client → server. The message data *is* the
/// serialized input object fed to a running pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineInput {
    pub data: PsValue,
}

impl PipelineInput {
    pub fn new(data: PsValue) -> Self {
        Self { data }
    }
}

impl PsObjectWithType for PipelineInput {
    fn message_type(&self) -> MessageType {
        MessageType::PipelineInput
    }

    fn to_ps_object(&self) -> PsValue {
        self.data.clone()
    }
}

/// END_OF_PIPELINE_INPUT (MS-PSRP §2.2.2.18): client → server.
///
/// Closes the input collection for a pipeline. The body is an empty object
/// (`<Obj/>`) — the `pwrshplugin` server rejects a `<Nil/>` body with
/// "Deserialized remoting data is null", so it must be an (empty) object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndOfPipelineInput;

impl PsObjectWithType for EndOfPipelineInput {
    fn message_type(&self) -> MessageType {
        MessageType::EndOfPipelineInput
    }

    fn to_ps_object(&self) -> PsValue {
        PsValue::Object(ComplexObject::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PowerShellRemotingMessage;
    use crate::ps_value::PsPrimitiveValue;
    use uuid::Uuid;

    #[test]
    fn pipeline_input_carries_the_input_object() {
        let input = PipelineInput::new(PsValue::Primitive(PsPrimitiveValue::Str("hello".into())));
        let msg = PowerShellRemotingMessage::from_ps_message(
            &input,
            Uuid::nil(),
            Some(Uuid::from_u128(7)),
        )
        .expect("build message");
        assert_eq!(msg.message_type, MessageType::PipelineInput);
        let xml = String::from_utf8(msg.data).unwrap();
        assert!(
            xml.contains("<S>hello</S>"),
            "the input object must be serialized into the message: {xml}"
        );
    }

    #[test]
    fn end_of_pipeline_input_carries_an_empty_object() {
        let msg = PowerShellRemotingMessage::from_ps_message(
            &EndOfPipelineInput,
            Uuid::nil(),
            Some(Uuid::from_u128(7)),
        )
        .expect("build message");
        assert_eq!(msg.message_type, MessageType::EndOfPipelineInput);
        let xml = String::from_utf8(msg.data).unwrap();
        // Must be an (empty) object, not <Nil/> — the server rejects a null body.
        assert!(
            xml.contains("<Obj") && !xml.contains("<Nil"),
            "end-of-input body should be an empty object: {xml}"
        );
    }
}
