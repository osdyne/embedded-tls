use crate::{
    TlsError,
    buffer::CryptoBuffer,
    config::{MaxFragmentLength, TLS_RECORD_OVERHEAD, TlsCipherSuite},
    connection::encrypt,
    crypto::TAG_LEN,
    key_schedule::{ReadKeySchedule, WriteKeySchedule},
    record::{ClientRecord, ClientRecordHeader},
};

/// The length of a record header.
const HEADER_SIZE: usize = 5;

pub struct WriteBufferInfo {
    /// Current write position, relative to `record_offset`.
    pos: usize,
    /// Closed records that are ready to be transmitted. Only non-blocking mode accumulates them;
    /// otherwise this is always 0.
    record_offset: usize,
    /// The bytes of a sealed record that the transport has already consumed.
    sent: usize,
    current_header: Option<ClientRecordHeader>,
    /// Set when the transport consumes record bytes, cleared when a transport flush completes.
    /// Under `FlushPolicy::Relaxed` nothing clears it, so the first `flush` after a switch to
    /// `Strict` flushes the transport. The handshake and `close` do not set it. They flush the
    /// transport themselves.
    transport_unflushed: bool,
    nonblocking: bool,
    /// The most plaintext one record carries: 2^14 bytes (RFC 8446, section 5.1), or the maximum
    /// fragment length the client asked for (RFC 6066, section 4).
    max_fragment_len: usize,
}

impl WriteBufferInfo {
    pub fn empty() -> Self {
        Self {
            pos: 0,
            record_offset: 0,
            sent: 0,
            current_header: None,
            transport_unflushed: false,
            nonblocking: true,
            max_fragment_len: 1 << 14,
        }
    }

    pub fn pending_bytes(&self) -> usize {
        self.record_offset + self.pos
    }
}

/// Holds one record. While a record is open, plaintext is appended to it. Once sealed, the
/// buffer keeps the encrypted record until the transport has consumed all of it, so a `flush`
/// that is cancelled or fails part way through resumes where it stopped.
///
/// In non-blocking mode, closed records accumulate in front of the open one until the caller
/// takes them (see [`WriteBuffer::into_info`]).
pub struct WriteBuffer<'a> {
    buffer: &'a mut [u8],
    info: WriteBufferInfo,
}

pub(crate) struct WriteBufferBorrow<'a> {
    buffer: &'a [u8],
    info: &'a WriteBufferInfo,
}

pub(crate) struct WriteBufferBorrowMut<'a> {
    buffer: &'a mut [u8],
    info: &'a mut WriteBufferInfo,
}

impl<'a> WriteBuffer<'a> {
    pub fn new(buffer: &'a mut [u8]) -> Self {
        debug_assert!(
            buffer.len() > TLS_RECORD_OVERHEAD,
            "The write buffer must be sufficiently large to include the tls record overhead"
        );
        Self {
            buffer,
            info: WriteBufferInfo {
                nonblocking: false,
                ..WriteBufferInfo::empty()
            },
        }
    }

    /// Reassembles a write buffer in a non-blocking context.
    /// Unlike the usage of the `WriteBuffer` in the blocking variant, this does not require
    /// there to be sufficient space in the write buffer for the TLS record overhead;
    /// `start_record()` and `close_record()` will return `TlsError::WouldBlock` in these cases.
    pub fn from_info(buffer: &'a mut [u8], info: WriteBufferInfo) -> Self {
        assert!(info.record_offset + info.pos <= buffer.len());
        Self { buffer, info }
    }

    /// Removes the buffer reference, only retains the buffer info. Returns the
    /// number of completed (`record_offset`) octets, and fixes up the returned
    /// `WriteBufferInfo` to accomodate the dropped octets.
    pub fn into_info(self) -> (usize, WriteBufferInfo) {
        (
            self.info.record_offset,
            WriteBufferInfo {
                record_offset: 0,
                ..self.info
            },
        )
    }

    pub(crate) fn reborrow_mut(&mut self) -> WriteBufferBorrowMut<'_> {
        WriteBufferBorrowMut {
            buffer: self.buffer,
            info: &mut self.info,
        }
    }

    pub(crate) fn transport_unflushed(&self) -> bool {
        self.info.transport_unflushed
    }

    /// A transport flush completed.
    pub(crate) fn transport_flushed(&mut self) {
        self.info.transport_unflushed = false;
    }

    pub(crate) fn set_max_fragment_length(&mut self, length: Option<MaxFragmentLength>) {
        self.info.max_fragment_len = length.map_or(1 << 14, MaxFragmentLength::fragment_len);
    }

    pub(crate) fn reborrow(&self) -> WriteBufferBorrow<'_> {
        WriteBufferBorrow {
            buffer: self.buffer,
            info: &self.info,
        }
    }

    pub fn is_full(&self) -> bool {
        self.reborrow().is_full()
    }

    pub fn append(&mut self, buf: &[u8]) -> usize {
        self.reborrow_mut().append(buf)
    }

    pub fn is_empty(&self) -> bool {
        self.reborrow().is_empty()
    }

    pub fn contains(&self, header: ClientRecordHeader) -> bool {
        self.reborrow().contains(header)
    }

    pub(crate) fn start_record(&mut self, header: ClientRecordHeader) -> Result<(), TlsError> {
        self.reborrow_mut().start_record(header)
    }

    pub(crate) fn close_record<CipherSuite>(
        &mut self,
        write_key_schedule: &mut WriteKeySchedule<CipherSuite>,
    ) -> Result<&[u8], TlsError>
    where
        CipherSuite: TlsCipherSuite,
    {
        close_record(self.buffer, &mut self.info, write_key_schedule)
    }

    pub fn write_record<CipherSuite>(
        &mut self,
        record: &ClientRecord<CipherSuite>,
        write_key_schedule: &mut WriteKeySchedule<CipherSuite>,
        read_key_schedule: Option<&mut ReadKeySchedule<CipherSuite>>,
    ) -> Result<&[u8], TlsError>
    where
        CipherSuite: TlsCipherSuite,
    {
        write_record(
            self.buffer,
            &mut self.info,
            record,
            write_key_schedule,
            read_key_schedule,
        )
    }
}

impl<'a> WriteBufferBorrow<'a> {
    fn max_block_size(&self) -> usize {
        // `max_block_size` is invalid to call if there is no space for the overhead.
        assert!(self.buffer.len() >= TLS_RECORD_OVERHEAD);
        self.buffer.len() - TLS_RECORD_OVERHEAD
    }

    pub fn is_full(&self) -> bool {
        self.space() == 0
    }

    pub fn len(&self) -> usize {
        self.info.pos
    }

    /// Returns whether there is no incomplete record in the buffer.
    /// Completed records (when in non-blocking) are ignored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn space(&self) -> usize {
        // `start_record` needs only `TLS_RECORD_OVERHEAD` free, and the header takes part of it.
        let free = self
            .max_block_size()
            .saturating_sub(self.info.record_offset + self.info.pos);
        let fragment = if self.is_open() {
            self.info.pos.saturating_sub(HEADER_SIZE)
        } else {
            0
        };
        usize::min(free, self.info.max_fragment_len.saturating_sub(fragment))
    }

    pub fn contains(&self, header: ClientRecordHeader) -> bool {
        self.info.current_header == Some(header)
    }

    pub(crate) fn is_open(&self) -> bool {
        self.info.current_header.is_some()
    }

    /// The bytes of the sealed record that the transport has not yet consumed. Empty while a
    /// record is open.
    pub(crate) fn unsent(&self) -> &'a [u8] {
        if self.is_open() {
            &[]
        } else {
            let start = self.info.record_offset;
            &self.buffer[start + self.info.sent..start + self.info.pos]
        }
    }
}

impl WriteBufferBorrowMut<'_> {
    fn reborrow(&self) -> WriteBufferBorrow<'_> {
        WriteBufferBorrow {
            buffer: self.buffer,
            info: self.info,
        }
    }

    pub fn is_full(&self) -> bool {
        self.reborrow().is_full()
    }

    pub fn is_empty(&self) -> bool {
        self.reborrow().is_empty()
    }

    pub fn contains(&self, header: ClientRecordHeader) -> bool {
        self.reborrow().contains(header)
    }

    pub fn append(&mut self, buf: &[u8]) -> usize {
        let buffered = usize::min(buf.len(), self.reborrow().space());
        if buffered > 0 {
            let start = self.info.record_offset + self.info.pos;
            self.buffer[start..start + buffered].copy_from_slice(&buf[..buffered]);
            self.info.pos += buffered;
        }
        buffered
    }

    pub(crate) fn start_record(&mut self, header: ClientRecordHeader) -> Result<(), TlsError> {
        start_record(self.buffer, self.info, header)
    }

    pub(crate) fn seal_record<CipherSuite>(
        &mut self,
        write_key_schedule: &mut WriteKeySchedule<CipherSuite>,
    ) -> Result<(), TlsError>
    where
        CipherSuite: TlsCipherSuite,
    {
        seal_record(self.buffer, self.info, write_key_schedule)
    }

    pub(crate) fn is_open(&self) -> bool {
        self.reborrow().is_open()
    }

    pub(crate) fn unsent(&self) -> &[u8] {
        self.reborrow().unsent()
    }

    /// Records that the transport consumed `count` bytes of the sealed record. The buffer is
    /// empty again once it has consumed all of them.
    pub(crate) fn mark_sent(&mut self, count: usize) {
        self.info.transport_unflushed = true;
        self.info.sent += count;
        if self.info.sent >= self.info.pos {
            self.info.pos = 0;
            self.info.sent = 0;
        }
    }

    pub(crate) fn transport_unflushed(&self) -> bool {
        self.info.transport_unflushed
    }

    /// A transport flush completed.
    pub(crate) fn transport_flushed(&mut self) {
        self.info.transport_unflushed = false;
    }
}

fn start_record(
    buffer: &mut [u8],
    info: &mut WriteBufferInfo,
    header: ClientRecordHeader,
) -> Result<(), TlsError> {
    debug_assert!(info.current_header.is_none());

    assert!(info.pos == 0);

    // Verify invariant.
    assert!(buffer.len() >= info.record_offset + info.pos);

    // See if there is insufficient space in the buffer for a minimum
    // application record. Outside of a non-blocking context, this cannot
    // happen since `::new` verifies that the buffer space is large enough.
    if buffer.len() - info.record_offset - info.pos < TLS_RECORD_OVERHEAD {
        return Err(TlsError::WouldBlock);
    }

    debug!("start_record({:?})", header);
    info.current_header = Some(header);

    with_buffer(buffer, info, |mut buf| {
        header.encode(&mut buf)?;
        buf.push_u16(0)?;
        Ok(buf.rewind())
    })
}

fn with_buffer(
    buffer: &mut [u8],
    info: &mut WriteBufferInfo,
    op: impl FnOnce(CryptoBuffer) -> Result<CryptoBuffer, TlsError>,
) -> Result<(), TlsError> {
    let buf = CryptoBuffer::wrap_with_pos(&mut buffer[info.record_offset..], info.pos);

    match op(buf) {
        Ok(buf) => {
            info.pos = buf.len();
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Encrypts the open record in place and leaves it in the buffer, `info.pos` bytes long.
fn seal_record<CipherSuite>(
    buffer: &mut [u8],
    info: &mut WriteBufferInfo,
    write_key_schedule: &mut WriteKeySchedule<CipherSuite>,
) -> Result<(), TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    // Verify invariant.
    assert!(buffer.len() >= info.record_offset + info.pos);

    let Some(header) = info.current_header else {
        return Err(TlsError::InternalError);
    };

    // See if there is insufficient space in the buffer to close the record.
    // Outside of a non-blocking context, this cannot happen since `::new`
    // verifies that the buffer space is large enough to fit at least some
    // data, and `append` ensures that enough space is left at the end.
    // Sealing appends the content type and the tag to an encrypted record.
    let needed = if header.is_encrypted() {
        1 + TAG_LEN
    } else {
        0
    };
    if buffer.len() - info.record_offset - info.pos < needed {
        return Err(TlsError::WouldBlock);
    }

    info.current_header = None;
    with_buffer(buffer, info, |mut buf| {
        if !header.is_encrypted() {
            return Ok(buf);
        }

        buf.push(header.trailer_content_type() as u8)
            .map_err(|_| TlsError::EncodeError)?;

        let mut buf = buf.offset(HEADER_SIZE);
        encrypt(write_key_schedule, &mut buf)?;
        Ok(buf.rewind())
    })?;
    let [upper, lower] = ((info.pos - HEADER_SIZE) as u16).to_be_bytes();

    buffer[info.record_offset + 3] = upper;
    buffer[info.record_offset + 4] = lower;

    Ok(())
}

/// Seals the open record and returns it. In non-blocking mode, closed records accumulate and
/// are eventually taken by the caller; otherwise the buffer is reused and the caller of
/// `close_record` transmits the returned record.
fn close_record<'a, CipherSuite>(
    buffer: &'a mut [u8],
    info: &mut WriteBufferInfo,
    write_key_schedule: &mut WriteKeySchedule<CipherSuite>,
) -> Result<&'a [u8], TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    seal_record(buffer, info, write_key_schedule)?;
    let start = info.record_offset;
    let len = core::mem::take(&mut info.pos);
    if info.nonblocking {
        info.record_offset += len;
    }
    Ok(&buffer[start..start + len])
}

fn write_record<'a, CipherSuite>(
    buffer: &'a mut [u8],
    info: &mut WriteBufferInfo,
    record: &ClientRecord<CipherSuite>,
    write_key_schedule: &mut WriteKeySchedule<CipherSuite>,
    read_key_schedule: Option<&mut ReadKeySchedule<CipherSuite>>,
) -> Result<&'a [u8], TlsError>
where
    CipherSuite: TlsCipherSuite,
{
    if info.current_header.is_some() {
        return Err(TlsError::InternalError);
    }

    // In a non-blocking context, starting a record could fail due to insufficient buffer space.
    start_record(buffer, info, record.header())?;

    with_buffer(buffer, info, |buf| {
        let mut buf = buf.forward();
        record.encode_payload(&mut buf)?;

        let transcript = read_key_schedule
            .ok_or(TlsError::InternalError)?
            .transcript_hash();

        record.finish_record(&mut buf, transcript, write_key_schedule)?;
        Ok(buf.rewind())
    })?;
    // The record is in the transcript already, so it cannot be retried once there is room.
    close_record(buffer, info, write_key_schedule).map_err(|e| match e {
        TlsError::WouldBlock => TlsError::InsufficientSpace,
        e => e,
    })
}

#[cfg(test)]
mod nonblocking_test {
    use super::{WriteBuffer, WriteBufferInfo};
    use crate::Aes128GcmSha256;
    use crate::TlsError;
    use crate::config::{MaxFragmentLength, TLS_RECORD_OVERHEAD};
    use crate::handshake::ClientHandshake;
    use crate::handshake::certificate::{CertificateEntryRef, CertificateRef};
    use crate::key_schedule::KeySchedule;
    use crate::record::{ClientRecord, ClientRecordHeader};

    #[test]
    fn empty_info_has_no_pending_bytes() {
        assert_eq!(WriteBufferInfo::empty().pending_bytes(), 0);
    }

    #[test]
    fn start_record_would_block_without_room_for_overhead() {
        let mut buffer = [0u8; TLS_RECORD_OVERHEAD - 1];
        let mut wb = WriteBuffer::from_info(&mut buffer, WriteBufferInfo::empty());
        assert!(matches!(
            wb.start_record(ClientRecordHeader::ApplicationData),
            Err(TlsError::WouldBlock)
        ));
    }

    #[test]
    fn accounting_is_relative_to_record_offset() {
        // Simulate one already-closed record occupying the front of the buffer.
        const RECORD_OFFSET: usize = 200;
        let mut buffer = [0u8; 1024];
        let info = WriteBufferInfo {
            pos: 0,
            record_offset: RECORD_OFFSET,
            ..WriteBufferInfo::empty()
        };
        let mut wb = WriteBuffer::from_info(&mut buffer, info);

        assert_eq!(
            wb.reborrow().space(),
            1024 - TLS_RECORD_OVERHEAD - RECORD_OFFSET
        );
        assert!(!wb.is_full());
        assert!(wb.is_empty()); // no open record yet

        wb.start_record(ClientRecordHeader::ApplicationData)
            .unwrap();
        assert!(wb.contains(ClientRecordHeader::ApplicationData));
        let header_len = wb.reborrow().len(); // header bytes written by start_record
        assert_eq!(wb.append(&[0xAB; 50]), 50);
        assert_eq!(wb.reborrow().len(), header_len + 50);
    }

    #[test]
    fn into_info_reports_closed_bytes_and_resets_record_offset() {
        let mut buffer = [0u8; 1024];
        // 200 bytes of closed records, plus an open record of 40 bytes.
        let info = WriteBufferInfo {
            pos: 40,
            record_offset: 200,
            current_header: Some(ClientRecordHeader::ApplicationData),
            ..WriteBufferInfo::empty()
        };
        let wb = WriteBuffer::from_info(&mut buffer, info);
        let (tx_complete, persisted) = wb.into_info();

        // Closed records are reported as transmittable...
        assert_eq!(tx_complete, 200);
        // ...and the persisted info carries the open record forward with record_offset zeroed.
        assert_eq!(persisted.record_offset, 0);
        assert_eq!(persisted.pos, 40);
        assert_eq!(persisted.pending_bytes(), 40);
        assert!(matches!(
            persisted.current_header,
            Some(ClientRecordHeader::ApplicationData)
        ));
    }

    /// Regression test for the blocking/async buffer-space leak: closing a record
    /// in blocking mode must NOT advance `record_offset` (the record is transmitted
    /// immediately and the buffer reused), whereas non-blocking mode retains it.
    #[test]
    fn blocking_close_does_not_accumulate_record_offset() {
        let mut ks = KeySchedule::<Aes128GcmSha256>::new();
        // A non-encrypted handshake header lets `close_record` run without real keys.
        let header = ClientRecordHeader::Handshake(false);

        // Blocking/async mode (`new`): record_offset stays 0 after a close.
        let mut blocking = [0u8; 1024];
        let mut wb = WriteBuffer::new(&mut blocking);
        wb.start_record(header).unwrap();
        wb.append(&[0xAB; 50]);
        wb.close_record(ks.write_state()).unwrap();
        assert_eq!(wb.into_info().0, 0, "blocking mode must not accumulate");

        // Non-blocking mode (`from_info`/`empty`): the closed record is retained.
        let mut nonblocking = [0u8; 1024];
        let mut wb = WriteBuffer::from_info(&mut nonblocking, WriteBufferInfo::empty());
        wb.start_record(header).unwrap();
        wb.append(&[0xAB; 50]);
        wb.close_record(ks.write_state()).unwrap();
        assert!(
            wb.into_info().0 > 0,
            "non-blocking mode must retain the record"
        );
    }

    fn handshake_keys() -> KeySchedule<Aes128GcmSha256> {
        let mut key_schedule = KeySchedule::new();
        key_schedule.initialize_early_secret(None).unwrap();
        key_schedule.initialize_handshake_secret(&[7; 32]).unwrap();
        key_schedule
    }

    #[test]
    fn close_notify_is_written_whenever_a_record_can_start() {
        let mut key_schedule = handshake_keys();
        for free in TLS_RECORD_OVERHEAD - 2..TLS_RECORD_OVERHEAD + 4 {
            let mut buffer = std::vec![0; free];
            let mut wb = WriteBuffer::from_info(&mut buffer, WriteBufferInfo::empty());
            let (write, read) = key_schedule.as_split();
            let result = wb.write_record(&ClientRecord::close_notify(true), write, Some(read));
            if free < TLS_RECORD_OVERHEAD {
                assert!(
                    matches!(result, Err(TlsError::WouldBlock)),
                    "{free}: {result:?}"
                );
            } else {
                assert!(result.is_ok(), "{free}: {result:?}");
            }
        }
    }

    #[test]
    fn a_record_started_with_little_room_takes_what_fits() {
        let mut key_schedule = handshake_keys();
        for free in TLS_RECORD_OVERHEAD..TLS_RECORD_OVERHEAD + 8 {
            let mut buffer = std::vec![0; free];
            let mut wb = WriteBuffer::from_info(&mut buffer, WriteBufferInfo::empty());
            wb.start_record(ClientRecordHeader::ApplicationData)
                .unwrap();
            let header_len = wb.reborrow().len();
            let appended = wb.append(&[0xAB; 16]);
            assert_eq!(
                appended,
                free.saturating_sub(TLS_RECORD_OVERHEAD + header_len),
                "{free}"
            );
            assert!(wb.is_full(), "{free}");
            let result = wb.close_record(key_schedule.write_state());
            assert!(result.is_ok(), "{free}: {result:?}");
        }
    }

    /// The plaintext `wb` takes into a new application data record from a long write, and the
    /// length of that record once sealed: 22 bytes more, for the header, the content type and the
    /// tag.
    fn fill_one_record(
        wb: &mut WriteBuffer,
        key_schedule: &mut KeySchedule<Aes128GcmSha256>,
    ) -> (usize, usize) {
        wb.start_record(ClientRecordHeader::ApplicationData)
            .unwrap();
        let appended = wb.append(&std::vec![0xAB; 40000]);
        assert!(wb.is_full());
        let len = wb.close_record(key_schedule.write_state()).unwrap().len();
        (appended, len)
    }

    #[test]
    fn a_record_carries_at_most_a_full_fragment() {
        let mut key_schedule = handshake_keys();

        let mut buffer = std::vec![0; 40000];
        let mut wb = WriteBuffer::new(&mut buffer);
        assert_eq!(
            fill_one_record(&mut wb, &mut key_schedule),
            (16384, 16384 + 22)
        );

        // In non-blocking mode, the next record starts behind the sealed one.
        let mut buffer = std::vec![0; 40000];
        let mut wb = WriteBuffer::from_info(&mut buffer, WriteBufferInfo::empty());
        assert_eq!(
            fill_one_record(&mut wb, &mut key_schedule),
            (16384, 16384 + 22)
        );
        assert_eq!(
            fill_one_record(&mut wb, &mut key_schedule),
            (16384, 16384 + 22)
        );
        let rest = 40000 - 2 * (16384 + 22) - TLS_RECORD_OVERHEAD - 5;
        assert_eq!(
            fill_one_record(&mut wb, &mut key_schedule),
            (rest, rest + 22)
        );
    }

    #[test]
    fn a_record_carries_at_most_the_max_fragment_length() {
        let mut key_schedule = handshake_keys();
        let mut buffer = std::vec![0; 40000];
        let mut wb = WriteBuffer::from_info(&mut buffer, WriteBufferInfo::empty());
        wb.set_max_fragment_length(Some(MaxFragmentLength::Bits10));
        assert_eq!(
            fill_one_record(&mut wb, &mut key_schedule),
            (1024, 1024 + 22)
        );
        wb.set_max_fragment_length(None);
        assert_eq!(
            fill_one_record(&mut wb, &mut key_schedule),
            (16384, 16384 + 22)
        );
    }

    #[test]
    fn a_record_that_does_not_fit_after_it_started_is_an_error() {
        let mut key_schedule = handshake_keys();
        let der = [0; 100];
        let mut certificate = CertificateRef::with_context(&[]);
        certificate.add(CertificateEntryRef::X509(&der)).unwrap();
        let record = ClientRecord::Handshake(ClientHandshake::ClientCert(certificate), true);
        let mut write = |free: usize| {
            let mut buffer = std::vec![0; free];
            let mut wb = WriteBuffer::from_info(&mut buffer, WriteBufferInfo::empty());
            let (write, read) = key_schedule.as_split();
            wb.write_record(&record, write, Some(read)).map(<[u8]>::len)
        };

        // The header, the payload, the content type and the tag.
        let len = write(1024).unwrap();
        assert!(len > TLS_RECORD_OVERHEAD, "{len}");
        let result = write(len);
        assert!(
            matches!(result, Ok(written) if written == len),
            "{result:?}"
        );
        let result = write(len - 1);
        assert!(
            matches!(result, Err(TlsError::InsufficientSpace)),
            "{result:?}"
        );
    }
}
