//! Inspect the existing Borsh envelope before reading a protected request body.

use super::*;

// One enum tag, the 32-byte group identifier, and the inner request tag.
const ROUTE_LEN: usize = 1 + 32 + 1;

/// The group tag depends on the active wire feature set. Obtain it from the
/// actual codec once, rather than maintaining a second table of variant IDs.
fn group_tag() -> Result<u8> {
    static TAG: OnceLock<Option<u8>> = OnceLock::new();
    TAG.get_or_init(|| {
        let sample = borsh::to_vec(&WireRequest::Group {
            group_id: ConsensusGroupId::root(),
            request: Box::new(WireRequest::Health),
        })
        .ok()?;
        (sample.len() == ROUTE_LEN).then(|| sample[0])
    })
    .ok_or_else(invalid)
}

fn invalid() -> BlossomError {
    BlossomError::WireProtocol("expected a single explicit group envelope".into())
}

/// The complete request, including the two tags, remains subject to the
/// existing frame limit. Only the routing prefix is needed to check the pin.
pub(crate) struct GroupRoute {
    pub(crate) group_id: ConsensusGroupId,
    inner_tag: u8,
    remaining: usize,
}

impl GroupRoute {
    fn parse(header: &[u8], len: usize) -> Result<Self> {
        let tag = group_tag()?;
        let [outer, id @ .., inner] = header else {
            return Err(invalid());
        };
        if *outer != tag || *inner == tag {
            return Err(invalid());
        }
        Ok(Self {
            group_id: borsh::from_slice(id).map_err(|_| invalid())?,
            inner_tag: *inner,
            remaining: len.checked_sub(ROUTE_LEN).ok_or_else(invalid)?,
        })
    }

    pub(crate) fn destination(frame: &EncodedFrame) -> Result<ConsensusGroupId> {
        let header = frame
            .as_bytes()
            .get(FRAME_PREFIX_BYTES..FRAME_PREFIX_BYTES + ROUTE_LEN)
            .ok_or_else(invalid)?;
        Ok(Self::parse(header, frame.payload_len())?.group_id)
    }

    pub(crate) async fn read(reader: &mut (impl AsyncRead + Unpin)) -> Result<Option<Self>> {
        let Some(len) = read_payload_size(reader).await? else {
            return Ok(None);
        };
        if len < ROUTE_LEN {
            return Err(invalid());
        }
        let mut header = [0; ROUTE_LEN];
        reader
            .read_exact(&mut header)
            .await
            .map_err(|err| BlossomError::Io(err.to_string()))?;
        Self::parse(&header, len).map(Some)
    }

    pub(crate) async fn request(
        self,
        reader: &mut (impl AsyncRead + Unpin),
    ) -> Result<WireRequest> {
        let mut body = vec![0; 1 + self.remaining];
        body[0] = self.inner_tag;
        reader
            .read_exact(&mut body[1..])
            .await
            .map_err(|err| BlossomError::Io(err.to_string()))?;
        let request =
            borsh::from_slice(&body).map_err(|err| BlossomError::WireProtocol(err.to_string()))?;
        Ok(WireRequest::Group {
            group_id: self.group_id,
            request: Box::new(request),
        })
    }
}
