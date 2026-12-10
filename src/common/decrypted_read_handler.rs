use core::ops::Range;

use crate::{
    TlsError,
    alert::AlertDescription,
    common::decrypted_buffer_info::DecryptedBufferInfo,
    config::TlsCipherSuite,
    handshake::ServerHandshake,
    record::{RecordHeader, ServerRecord},
};

pub struct DecryptedReadHandler<'a> {
    pub source_buffer: Range<*const u8>,
    pub buffer_info: &'a mut DecryptedBufferInfo,
    pub is_open: &'a mut bool,
}

impl DecryptedReadHandler<'_> {
    pub fn handle<CipherSuite: TlsCipherSuite>(
        &mut self,
        record: ServerRecord<'_, CipherSuite>,
    ) -> Result<(), TlsError> {
        match record {
            ServerRecord::ApplicationData(data) => {
                let slice = data.data.as_slice();
                let slice_ptrs = slice.as_ptr_range();

                debug_assert!(
                    self.source_buffer.contains(&slice_ptrs.start)
                        && self.source_buffer.contains(&slice_ptrs.end)
                );

                let offset = unsafe {
                    // SAFETY: The assertion above ensures `slice` is a subslice of the read buffer.
                    // This, in turn, ensures we don't violate safety constraints of `offset_from`.

                    // TODO: We are only assuming here that the pointers are derived from the read
                    // buffer. While this is reasonable, and we don't do any pointer magic,
                    // it's not an invariant.
                    slice_ptrs.start.offset_from(self.source_buffer.start) as usize
                };

                self.buffer_info.offset = offset;
                self.buffer_info.len = slice.len();
                self.buffer_info.consumed = 0;
                self.buffer_info.record_length = data.header.content_length() + RecordHeader::LEN;
                Ok(())
            }
            ServerRecord::Alert(alert) => {
                if let AlertDescription::CloseNotify = alert.description {
                    *self.is_open = false;
                    Err(TlsError::ConnectionClosed)
                } else {
                    Err(TlsError::InternalError)
                }
            }
            ServerRecord::ChangeCipherSpec(_) => Err(TlsError::InternalError),
            ServerRecord::Handshake(ServerHandshake::NewSessionTicket(_)) => {
                // TODO: we should validate extensions and abort. We can do this automatically
                // as long as the connection is unsplit, however, split connections must be aborted
                // by the user.
                Ok(())
            }
            ServerRecord::Handshake(_) => Err(TlsError::InvalidHandshake),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Aes128GcmSha256;
    use crate::handshake::certificate::CertificateRef;

    #[test]
    fn a_handshake_message_other_than_a_session_ticket_is_refused() {
        let message = ServerHandshake::Certificate(CertificateRef::with_context(&[]));
        let mut buffer_info = DecryptedBufferInfo::default();
        let mut is_open = true;
        let mut handler = DecryptedReadHandler {
            source_buffer: core::ptr::null()..core::ptr::null(),
            buffer_info: &mut buffer_info,
            is_open: &mut is_open,
        };
        let result = handler.handle::<Aes128GcmSha256>(ServerRecord::Handshake(message));
        assert!(
            matches!(result, Err(TlsError::InvalidHandshake)),
            "{result:?}"
        );
    }
}
