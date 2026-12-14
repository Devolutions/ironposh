use ironposh_macros::{FromXml, SimpleTagValue};
use ironposh_xml::builder::Element;
use ironposh_xml::mapping::{FromXml as FromXmlTrait, NodeExt};

use crate::cores::{
    Address, Namespace, ResourceURI, TagValue,
    tag_value::{Text, leaf_text},
};
use crate::rsp::shell_value::{Shell, ShellTag, ShellValue};
use crate::tag;
use crate::ws_management::SelectorSet;

tag!(ReferenceParameters = ReferenceParametersValue<'a> => WsAddressing2004);
tag!(ResourceCreated = ResourceCreatedValue<'a> => WsTransfer2004);
tag!(Enumerate = EnumerateValue<'a> => WsEnumeration2004);
tag!(EnumerateResponse = EnumerateResponseValue<'a> => WsEnumeration2004);
tag!(Pull = PullValue<'a> => WsEnumeration2004);
tag!(PullResponse = PullResponseValue<'a> => WsEnumeration2004);
tag!(Release = ReleaseValue<'a> => WsEnumeration2004);

// Enumeration operations
#[derive(Debug, Clone, Default)]
pub struct EnumerateValue<'a> {
    pub optimize_enumeration: Option<bool>,
    pub max_elements: Option<u32>,
    pub filter: Option<Text<'a>>,
}

impl<'a> EnumerateValue<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_optimization(mut self, optimize: bool) -> Self {
        self.optimize_enumeration = Some(optimize);
        self
    }

    pub fn with_max_elements(mut self, max: u32) -> Self {
        self.max_elements = Some(max);
        self
    }

    pub fn with_filter(mut self, filter: Text<'a>) -> Self {
        self.filter = Some(filter);
        self
    }
}

impl<'a> TagValue<'a> for EnumerateValue<'a> {
    fn append_to_element(self, mut element: Element<'a>) -> Element<'a> {
        let w_uri = Namespace::DmtfWsmanSchema.uri();
        if self.optimize_enumeration == Some(true) {
            element = element.add_child(Element::new("OptimizeEnumeration").set_namespace(w_uri));
        }
        if let Some(max) = self.max_elements {
            element = element.add_child(
                Element::new("MaxElements")
                    .set_namespace(w_uri)
                    .set_text_owned(max.to_string()),
            );
        }
        if let Some(filter) = self.filter {
            element =
                element.add_child(Element::new("Filter").set_namespace(w_uri).set_text(filter));
        }
        element
    }
}

impl<'a> FromXmlTrait<'a> for EnumerateValue<'a> {
    fn from_xml(_node: ironposh_xml::parser::Node<'a, 'a>) -> Result<Self, ironposh_xml::XmlError> {
        Ok(Self::default())
    }
}

#[derive(Debug, Clone)]
pub struct PullValue<'a> {
    pub enumeration_context: Text<'a>,
    pub max_elements: Option<u32>,
}

impl<'a> PullValue<'a> {
    pub fn new(enumeration_context: Text<'a>) -> Self {
        Self {
            enumeration_context,
            max_elements: None,
        }
    }

    pub fn with_max_elements(mut self, max: u32) -> Self {
        self.max_elements = Some(max);
        self
    }
}

impl<'a> TagValue<'a> for PullValue<'a> {
    fn append_to_element(self, mut element: Element<'a>) -> Element<'a> {
        let n_uri = Namespace::WsEnumeration2004.uri();
        let context_elem = Element::new("EnumerationContext")
            .set_namespace(n_uri)
            .set_text(self.enumeration_context);

        element = element.add_child(context_elem);

        if let Some(max) = self.max_elements {
            let max_elem = Element::new("MaxElements")
                .set_namespace(n_uri)
                .set_text_owned(max.to_string());

            element = element.add_child(max_elem);
        }

        element
    }
}

impl<'a> FromXmlTrait<'a> for PullValue<'a> {
    fn from_xml(node: ironposh_xml::parser::Node<'a, 'a>) -> Result<Self, ironposh_xml::XmlError> {
        let mut ctx = String::new();
        for child in node.children() {
            if child.is_element() && child.tag_name().name() == "EnumerationContext" {
                ctx = leaf_text(child)?.to_string();
            }
        }
        Ok(Self::new(Text::from(ctx)))
    }
}

#[derive(Debug, Clone)]
pub struct ReleaseValue<'a> {
    pub enumeration_context: Text<'a>,
}

impl<'a> ReleaseValue<'a> {
    pub fn new(enumeration_context: Text<'a>) -> Self {
        Self {
            enumeration_context,
        }
    }
}

impl<'a> TagValue<'a> for ReleaseValue<'a> {
    fn append_to_element(self, element: Element<'a>) -> Element<'a> {
        let n_uri = Namespace::WsEnumeration2004.uri();
        let context_elem = Element::new("EnumerationContext")
            .set_namespace(n_uri)
            .set_text(self.enumeration_context);

        element.add_child(context_elem)
    }
}

impl<'a> FromXmlTrait<'a> for ReleaseValue<'a> {
    fn from_xml(node: ironposh_xml::parser::Node<'a, 'a>) -> Result<Self, ironposh_xml::XmlError> {
        let mut ctx = String::new();
        for child in node.children() {
            if child.is_element() && child.tag_name().name() == "EnumerationContext" {
                ctx = leaf_text(child)?.to_string();
            }
        }
        Ok(Self::new(Text::from(ctx)))
    }
}

/// Parsed WS-Enumeration `EnumerateResponse` body (MS-WSMV §3.1.4.2).
#[derive(Debug, Clone, Default)]
pub struct EnumerateResponseValue<'a> {
    pub enumeration_context: Option<String>,
    pub shells: Vec<ShellValue<'a>>,
    pub end_of_sequence: bool,
}

impl<'a> TagValue<'a> for EnumerateResponseValue<'a> {
    fn append_to_element(self, element: Element<'a>) -> Element<'a> {
        element
    }
}

impl<'a> FromXmlTrait<'a> for EnumerateResponseValue<'a> {
    fn from_xml(node: ironposh_xml::parser::Node<'a, 'a>) -> Result<Self, ironposh_xml::XmlError> {
        parse_enum_or_pull_response(node)
    }
}

/// Parsed WS-Enumeration `PullResponse` body.
#[derive(Debug, Clone, Default)]
pub struct PullResponseValue<'a> {
    pub enumeration_context: Option<String>,
    pub shells: Vec<ShellValue<'a>>,
    pub end_of_sequence: bool,
}

impl<'a> TagValue<'a> for PullResponseValue<'a> {
    fn append_to_element(self, element: Element<'a>) -> Element<'a> {
        element
    }
}

impl<'a> FromXmlTrait<'a> for PullResponseValue<'a> {
    fn from_xml(node: ironposh_xml::parser::Node<'a, 'a>) -> Result<Self, ironposh_xml::XmlError> {
        let parsed = parse_enum_or_pull_response(node)?;
        Ok(Self {
            enumeration_context: parsed.enumeration_context,
            shells: parsed.shells,
            end_of_sequence: parsed.end_of_sequence,
        })
    }
}

fn parse_enum_or_pull_response<'a>(
    node: ironposh_xml::parser::Node<'a, 'a>,
) -> Result<EnumerateResponseValue<'a>, ironposh_xml::XmlError> {
    let mut enumeration_context = None;
    let mut shells = Vec::new();
    let mut end_of_sequence = false;

    for child in node.children() {
        if !child.is_element() {
            continue;
        }
        match child.tag_name().name() {
            "EnumerationContext" => {
                let text = leaf_text(child)?.trim().to_string();
                if !text.is_empty() {
                    enumeration_context = Some(text);
                }
            }
            "EndOfSequence" => {
                end_of_sequence = true;
            }
            "Items" => {
                for item in child.children() {
                    if item.is_element_named(
                        <ShellTag as crate::cores::TagName>::NAMESPACE,
                        <ShellTag as crate::cores::TagName>::TAG_NAME,
                    ) {
                        let shell_tag = Shell::from_xml(item)?;
                        shells.push(shell_tag.value);
                    }
                }
            }
            _ => {}
        }
    }

    Ok(EnumerateResponseValue {
        enumeration_context,
        shells,
        end_of_sequence,
    })
}

#[derive(Debug, Clone)]
pub struct GetStatusValue<'a> {
    pub enumeration_context: Text<'a>,
}

impl<'a> GetStatusValue<'a> {
    pub fn new(enumeration_context: Text<'a>) -> Self {
        Self {
            enumeration_context,
        }
    }
}

impl<'a> TagValue<'a> for GetStatusValue<'a> {
    fn append_to_element(self, element: Element<'a>) -> Element<'a> {
        let context_elem = Element::new("EnumerationContext")
            .set_namespace("http://schemas.xmlsoap.org/ws/2004/09/enumeration")
            .set_text(self.enumeration_context);

        element.add_child(context_elem)
    }
}

#[derive(Debug, Clone, SimpleTagValue, FromXml)]
pub struct ReferenceParametersValue<'a> {
    pub resource_uri: ResourceURI<'a>,
    pub selector_set: SelectorSet<'a>,
}

#[derive(Debug, Clone, SimpleTagValue, FromXml)]
pub struct ResourceCreatedValue<'a> {
    pub address: Address<'a>,
    pub reference_parameters: ReferenceParameters<'a>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironposh_xml::mapping::FromXml;

    #[test]
    fn test_resource_created_value_deserialize() {
        let xml = r#"
            <x:ResourceCreated 
                xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer"
                xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
            >
    <a:Address>
        http://10.10.0.3:5985/wsman?PSVersion=7.4.10
        </a:Address>
    <a:ReferenceParameters>
        <w:ResourceURI>
            http://schemas.microsoft.com/powershell/Microsoft.PowerShell
            </w:ResourceURI>
        <w:SelectorSet>
            <w:Selector
                Name="ShellId">
                2D6534D0-6B12-40E3-B773-CBA26459CFA8
                </w:Selector>
            </w:SelectorSet>
        </a:ReferenceParameters>
    </x:ResourceCreated>
        "#;

        let element = ironposh_xml::parser::parse(xml).unwrap();
        let root = element.root_element();
        let tag = ResourceCreated::from_xml(root).unwrap();
        let value = tag.value;

        assert_eq!(
            value.address.value,
            "http://10.10.0.3:5985/wsman?PSVersion=7.4.10".into()
        );
        assert_eq!(
            value
                .reference_parameters
                .as_ref()
                .resource_uri
                .as_ref()
                .as_ref(),
            "http://schemas.microsoft.com/powershell/Microsoft.PowerShell"
        );
    }

    #[test]
    fn enumerate_and_pull_serialize_and_parse_shells() {
        use crate::cores::Tag;
        use crate::soap::{SoapEnvelope, body::SoapBody};
        use crate::ws_management::{WsAction, WsMan};

        let wsman = WsMan::builder()
            .to("http://127.0.0.1:5985/wsman".to_owned())
            .build();
        let enum_val = EnumerateValue::new()
            .with_optimization(true)
            .with_max_elements(50);
        let env = wsman.invoke(
            &WsAction::Enumerate,
            Some("http://schemas.microsoft.com/wbem/wsman/1/windows/shell"),
            SoapBody::builder()
                .enumerate(Tag::from_name(EnumerateTag).with_value(enum_val))
                .build(),
            None,
            None,
        );
        let xml = env
            .into_element()
            .to_xml_string()
            .expect("serialize enumerate");
        assert!(xml.contains("OptimizeEnumeration"), "got: {xml}");
        assert!(
            xml.contains("<w:MaxElements>50</w:MaxElements>"),
            "got: {xml}"
        );

        let resp_xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
            <s:Header>
                <a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/EnumerateResponse</a:Action>
            </s:Header>
            <s:Body>
                <n:EnumerateResponse>
                    <n:EnumerationContext>ctx-123</n:EnumerationContext>
                    <w:Items>
                        <rsp:Shell>
                            <rsp:ShellId>2D6534D0-6B12-40E3-B773-CBA26459CFA8</rsp:ShellId>
                            <rsp:Name>Runspace1</rsp:Name>
                            <rsp:ResourceUri>http://schemas.microsoft.com/powershell/Microsoft.PowerShell</rsp:ResourceUri>
                            <rsp:Owner>DOMAIN\Admin</rsp:Owner>
                            <rsp:State>Disconnected</rsp:State>
                        </rsp:Shell>
                    </w:Items>
                    <w:EndOfSequence/>
                </n:EnumerateResponse>
            </s:Body>
        </s:Envelope>"#;

        let doc = ironposh_xml::parser::parse(resp_xml).unwrap();
        let soap = SoapEnvelope::from_xml(doc.root_element()).unwrap();
        let enum_resp = soap
            .body
            .as_ref()
            .enumerate_response
            .as_ref()
            .unwrap()
            .as_ref();
        assert_eq!(enum_resp.enumeration_context.as_deref(), Some("ctx-123"));
        assert!(enum_resp.end_of_sequence);
        assert_eq!(enum_resp.shells.len(), 1);
        assert_eq!(
            enum_resp.shells[0]
                .shell_id
                .as_ref()
                .map(|s| <&str>::from(s.as_ref())),
            Some("2D6534D0-6B12-40E3-B773-CBA26459CFA8")
        );
        assert_eq!(
            enum_resp.shells[0]
                .state
                .as_ref()
                .map(|s| <&str>::from(s.as_ref())),
            Some("Disconnected")
        );
    }
}
