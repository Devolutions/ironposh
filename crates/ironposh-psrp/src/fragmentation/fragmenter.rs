use tracing::{debug, trace};
use uuid::Uuid;

use super::fragment::Fragment;
use crate::{PowerShellRemotingError, PowerShellRemotingMessage, ps_value::PsObjectWithType};

/// Fragmenter handles fragmentation of outgoing PowerShell remoting messages
#[derive(Debug)]
pub struct Fragmenter {
    max_fragment_size: usize,
    outgoing_counter: u64,
}

fn safe_split_at(data: &[u8], size: usize) -> (&[u8], &[u8]) {
    if data.len() <= size {
        (data, &[])
    } else {
        data.split_at(size)
    }
}

impl Fragmenter {
    pub fn new(max_fragment_size: usize) -> Self {
        // Subtract header size (21 bytes) from max fragment size; floor at 1 so
        // chunking never panics on tiny values.
        let actual_max_size = max_fragment_size.saturating_sub(21).max(1);

        Self {
            max_fragment_size: actual_max_size,
            outgoing_counter: 1,
        }
    }

    /// Fragment a single message into multiple fragments
    pub fn fragment(
        &mut self,
        ps_object: &dyn PsObjectWithType,
        rpid: Uuid,
        pid: Option<Uuid>,
        remaining_size: Option<usize>,
    ) -> Result<Vec<Vec<u8>>, PowerShellRemotingError> {
        let message = PowerShellRemotingMessage::from_ps_message(ps_object, rpid, pid)?;
        let message_bytes_source = message.pack();
        let mut remaining_bytes = message_bytes_source.as_slice();
        let max_size = self.max_fragment_size;
        let mut start = true;
        let mut fragment_id = 0;
        let mut fragments = Vec::new();

        if let Some(remaining_size) = remaining_size
            && remaining_size > 0
        {
            let (frag1, remaining) = safe_split_at(remaining_bytes, remaining_size);
            let end = remaining.is_empty();

            remaining_bytes = remaining;

            let fragment = Fragment::new(
                self.outgoing_counter,
                fragment_id,
                frag1.to_vec(),
                start,
                end,
            );

            fragments.push(fragment.pack());
            fragment_id += 1;
            start = false;
        }

        if !remaining_bytes.is_empty() {
            let total_chunks = remaining_bytes.len().div_ceil(max_size);
            for (idx, chunk) in remaining_bytes.chunks(max_size).enumerate() {
                let end = idx + 1 == total_chunks;
                let fragment = Fragment::new(
                    self.outgoing_counter,
                    fragment_id,
                    chunk.to_vec(),
                    start,
                    end,
                );

                fragments.push(fragment.pack());
                fragment_id += 1;
                start = false;
            }
        }

        self.outgoing_counter += 1;

        Ok(fragments)
    }

    /// Fragment multiple messages, grouping them by WSMAN request boundaries
    /// Returns a Vec where each inner Vec contains fragments that should be sent in one WSMAN request
    pub fn fragment_multiple(
        &mut self,
        messages: &[&dyn PsObjectWithType],
        rpid: Uuid,
        pid: Option<Uuid>,
    ) -> Result<Vec<Vec<u8>>, PowerShellRemotingError> {
        const HEADER_LEN: usize = 21;
        let max_group_bytes = self.max_fragment_size + HEADER_LEN;
        let mut remaining_group_bytes = max_group_bytes;
        let mut groups: Vec<Vec<u8>> = Vec::new();

        for message in messages {
            // Only pack into the current group if there is room for a 21-byte header + >=1 payload byte.
            let can_append = !groups.is_empty()
                && remaining_group_bytes > HEADER_LEN
                && remaining_group_bytes < max_group_bytes;
            let first_payload_budget = if can_append {
                Some(remaining_group_bytes - HEADER_LEN)
            } else {
                None
            };

            let mut message_fragments = self.fragment(*message, rpid, pid, first_payload_budget)?;
            trace!(
                "Fragmented message {:?} into {} fragments",
                message.message_type(),
                message_fragments.len()
            );

            if can_append && !message_fragments.is_empty() {
                debug!(
                    "Appending to last fragment group, remaining group bytes: {}",
                    remaining_group_bytes
                );
                if let Some(last) = groups.last_mut() {
                    last.extend(message_fragments.remove(0));
                }
            }

            groups.extend(message_fragments);

            let last_len = groups.last().map_or(0, Vec::len);
            remaining_group_bytes = max_group_bytes.saturating_sub(last_len);
            if remaining_group_bytes <= HEADER_LEN {
                remaining_group_bytes = max_group_bytes;
            }
        }

        Ok(groups)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fragmentation::{DefragmentResult, Defragmenter};
    use crate::{PipelineInput, PsPrimitiveValue, PsValue};

    #[test]
    fn exact_multiple_of_max_fragment_size_sets_end_flag() {
        // Construct a message and set Fragmenter max_fragment_size so the packed
        // message byte length is an exact multiple of max_blob_size (2x).
        let msg_obj =
            PipelineInput::new(PsValue::Primitive(PsPrimitiveValue::Str("x".repeat(200))));
        let packed = PowerShellRemotingMessage::from_ps_message(&msg_obj, Uuid::nil(), None)
            .unwrap()
            .pack();
        assert!(packed.len() > 200);

        // Pick a divisor of packed.len() (or test exact 1x and 2x when even).
        let msg_even = if packed.len().is_multiple_of(2) {
            msg_obj
        } else {
            PipelineInput::new(PsValue::Primitive(PsPrimitiveValue::Str("x".repeat(201))))
        };
        let packed_even = PowerShellRemotingMessage::from_ps_message(&msg_even, Uuid::nil(), None)
            .unwrap()
            .pack();
        assert!(packed_even.len().is_multiple_of(2));

        let half = packed_even.len() / 2;
        let mut fragmenter = Fragmenter::new(half + 21);
        let frags = fragmenter
            .fragment(&msg_even, Uuid::nil(), None, None)
            .unwrap();
        assert_eq!(frags.len(), 2, "expected exactly 2 fragments");

        let (f0, _) = Fragment::unpack(&frags[0]).unwrap();
        let (f1, _) = Fragment::unpack(&frags[1]).unwrap();
        assert!(
            f0.start && !f0.end,
            "first fragment must have start=true, end=false"
        );
        assert!(
            !f1.start && f1.end,
            "final exact-multiple fragment must have end=true"
        );

        let mut defrag = Defragmenter::new();
        assert!(matches!(
            defrag.defragment(&frags[0]).unwrap(),
            DefragmentResult::Incomplete
        ));
        let DefragmentResult::Complete(msgs) = defrag.defragment(&frags[1]).unwrap() else {
            panic!("second fragment must complete the message");
        };
        assert_eq!(msgs.len(), 1);
    }

    #[test]
    fn fragment_multiple_respects_group_size_without_underflow() {
        let m1 = PipelineInput::new(PsValue::Primitive(PsPrimitiveValue::Str("a".repeat(60))));
        let m2 = PipelineInput::new(PsValue::Primitive(PsPrimitiveValue::Str("b".repeat(60))));
        let mut fragmenter = Fragmenter::new(100);
        let groups = fragmenter
            .fragment_multiple(&[&m1, &m2], Uuid::nil(), None)
            .unwrap();
        assert!(groups.len() >= 2);
        for (i, group) in groups.iter().enumerate() {
            assert!(
                group.len() <= 100,
                "group {i} exceeded max_fragment_size: {} > 100",
                group.len()
            );
        }

        // Defragmenting all groups in order must yield both original messages.
        let mut defrag = Defragmenter::new();
        let mut all = Vec::new();
        for g in groups {
            if let DefragmentResult::Complete(msgs) = defrag.defragment(&g).unwrap() {
                all.extend(msgs);
            }
        }
        assert_eq!(all.len(), 2);
    }
}
