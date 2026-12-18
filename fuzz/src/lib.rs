//! The checks behind the fuzz targets, one function per target. The readers must hold for any
//! input:
//!
//! - It returns, with a value or with an error. It never panics.
//! - A packet that states its own length is read from these bytes alone: bytes behind it in the
//!   buffer change nothing.
//! - What was read and is written again reads the same.
//!
//! `creators` and `time_math` state their own rules.
mod creators;
mod time_math;

use std::fmt::Debug;

pub use creators::creators;
pub use time_math::time_math;

use spacepackets::cfdp::lv::Lv;
use spacepackets::cfdp::pdu::{
    CfdpPdu, PduHeader, WritablePduPacket, ack::AckPdu, eof::EofPdu, file_data::FileDataPdu,
    finished::FinishedPduReader, metadata::MetadataPduReader, nak::NakPduReader,
};
use spacepackets::cfdp::tlv::msg_to_user::{MsgToUserTlv, OriginatingTransactionIdMessage};
use spacepackets::cfdp::tlv::{
    EntityIdTlv, FilestoreRequestTlv, FilestoreResponseTlv, Tlv, msg_to_user,
};
use spacepackets::ecss::{PusPacket, tc, tc_pus_a, tm, tm_pus_a};
use spacepackets::time::{CcsdsTimeProvider, TimeReader, TimeWriter, cds, cuc};
use spacepackets::uslp::{PrimaryHeader, TransferFrameDataFieldHeader, TransferFrameReader};
use spacepackets::util::UnsignedByteField;
use spacepackets::{CcsdsPacket, CcsdsPacketReader, CcsdsZeroCopyWriter, ChecksumType, SpHeader};

const CRC: crc::Crc<u16> = crc::Crc::<u16>::new(&crc::CRC_16_IBM_3740);

/// The same bytes with a right CRC-16 at the end of the packet of `len` bytes, if it has room for
/// one behind its header.
fn with_crc(data: &[u8], header_len: usize, len: usize) -> Option<Vec<u8>> {
    if len < header_len + 2 || len > data.len() {
        return None;
    }
    let mut data = data.to_vec();
    let crc = CRC.checksum(&data[..len - 2]).to_be_bytes();
    data[len - 2..len].copy_from_slice(&crc);
    Some(data)
}

/// Reads `data` as it is and cut to the packet's own `len` bytes.
#[track_caller]
fn read_both<'a>(data: &'a [u8], len: usize, read: impl Fn(&'a [u8]) -> Option<String>) {
    let whole = read(data);
    if len < data.len() {
        let cut = read(&data[..len]);
        assert_eq!(whole, cut, "bytes behind the packet change what is read");
    }
}

/// Writes `read` again and compares it with what is read from that.
#[track_caller]
fn written_reads_the_same<'a, T: Debug, E: Debug>(
    value: &T,
    written: &'a [u8],
    read: impl Fn(&'a [u8]) -> Result<T, E>,
) {
    match read(written) {
        Ok(again) => assert_eq!(
            format!("{value:?}"),
            format!("{again:?}"),
            "written again, it reads as something else"
        ),
        Err(e) => panic!("{value:?} was read, but not once it was written again: {e:?}"),
    }
}

/// Fuzz target for space packets, with and without a CRC.
pub fn space_packet(data: &[u8]) {
    let Ok((header, _)) = SpHeader::from_be_bytes(data) else {
        return;
    };
    let len = header.packet_len();
    let mut raw = [0; 6];
    header.write_to_slice(&mut raw).unwrap();
    written_reads_the_same(&header, &raw, |b| SpHeader::from_be_bytes(b).map(|r| r.0));
    let read = |checksum: Option<ChecksumType>| {
        move |b| {
            let packet = CcsdsPacketReader::new(b, checksum).ok()?;
            assert_eq!(packet.packet_len(), packet.raw_data().len());
            Some(format!(
                "{packet:?} {:?} {:?}",
                packet.packet_data(),
                packet.user_data()
            ))
        }
    };
    let checksums = [
        None,
        Some(ChecksumType::WithCrc16),
        Some(ChecksumType::WithCrc16ButIgnored),
    ];
    for checksum in checksums {
        read_both(data, len, read(checksum));
        let mut data = data.to_vec();
        if let Ok(mut writer) = CcsdsZeroCopyWriter::new(&mut data, checksum) {
            let user_data = writer.user_data().to_vec();
            assert!(
                user_data.len() <= len - 6,
                "more user data than the packet has"
            );
            assert_eq!(user_data, writer.user_data_mut());
            writer.set_seq_count(header.seq_count());
            writer.finish();
            assert!(CcsdsPacketReader::new(&data, checksum).is_ok());
        }
    }
    if let Some(data) = with_crc(data, 6, len) {
        read_both(&data, len, read(Some(ChecksumType::WithCrc16)));
    }
}

/// The length that the space packet at the start of `data` states.
fn space_packet_len(data: &[u8]) -> Option<usize> {
    SpHeader::from_be_bytes(data)
        .ok()
        .map(|(h, _)| h.packet_len())
}

/// Fuzz target for PUS C telecommands and telemetry. The first input byte chooses the timestamp
/// length.
pub fn pus_c(data: &[u8]) {
    let [timestamp_len, data @ ..] = data else {
        return;
    };
    let timestamp_len = usize::from(timestamp_len % 16);
    let Some(len) = space_packet_len(data) else {
        return;
    };
    let read_tc = |checksum: bool, verify: bool| {
        move |b| {
            let tc = match (checksum, verify) {
                (true, true) => {
                    let tc = tc::PusTcReader::new(b);
                    assert_eq!(tc, tc::PusTcReader::new_checksum_no_table(b));
                    tc
                }
                (true, false) => tc::PusTcReader::new_no_checksum_verification(b, true),
                (false, _) => tc::PusTcReader::new_no_checksum(b),
            }
            .ok()?;
            assert_eq!(tc.len_packed(), tc.raw_data().len());
            Some(format!(
                "{tc:?} {:?} {:?}",
                tc.user_data(),
                tc.pus_version()
            ))
        }
    };
    let read_tm = |checksum: bool, verify: bool| {
        move |b| {
            let tm = match (checksum, verify) {
                (true, true) => {
                    let tm = tm::PusTmReader::new(b, timestamp_len);
                    assert_eq!(tm, tm::PusTmReader::new_checksum_no_table(b, timestamp_len));
                    tm
                }
                (has_checksum, _) => tm::PusTmReader::new_no_checksum_verification(
                    b,
                    tm::ReaderConfig {
                        timestamp_len,
                        has_checksum,
                    },
                ),
            }
            .ok()?;
            assert_eq!(tm.len_packed(), tm.raw_data().len());
            Some(format!("{tm:?} {:?} {:?}", tm.timestamp(), tm.user_data()))
        }
    };
    for (checksum, verify) in [(true, false), (false, false)] {
        read_both(data, len, read_tc(checksum, verify));
        read_both(data, len, read_tm(checksum, verify));
    }
    if let Some(data) = with_crc(data, 6, len) {
        read_both(&data, len, read_tc(true, true));
        read_both(&data, len, read_tm(true, true));
    }
    for checksum in [true, false] {
        let mut data = data.to_vec();
        if let Some(mut writer) = tm::PusTmZeroCopyWriter::new(&mut data, timestamp_len, checksum) {
            let _ = format!("{:?} {:?}", writer.user_data(), writer.pus_version());
            writer.set_msg_count(0x1234);
            writer.set_destination_id(0x5678);
            writer.finish();
            let config = tm::ReaderConfig {
                timestamp_len,
                has_checksum: checksum,
            };
            if let Ok(tm) = tm::PusTmReader::new_no_checksum_verification(&data, config) {
                assert_eq!(tm.sec_header.msg_counter, 0x1234);
                assert_eq!(tm.sec_header.dest_id, 0x5678);
            }
        }
    }
}

/// Fuzz target for PUS A telecommands and telemetry. The first two input bytes choose the
/// secondary header layout.
pub fn pus_a(data: &[u8]) {
    let [a, b, data @ ..] = data else {
        return;
    };
    let widths = [None, Some(1), Some(2), Some(4), Some(8)];
    let id_len = widths[usize::from(a & 0b111) % widths.len()];
    let spare_bytes = usize::from((a >> 3) & 0b11);
    let params = tm_pus_a::SecondaryHeaderParameters {
        timestamp_len: usize::from(b % 16),
        has_msg_counter: a >> 7 == 1,
        opt_dest_id_len: id_len,
        spare_bytes,
    };
    let Some(len) = space_packet_len(data) else {
        return;
    };
    let read_tc = |verify: bool| {
        move |b| {
            let tc = if verify {
                tc_pus_a::PusTcReader::new(b, id_len, spare_bytes)
            } else {
                tc_pus_a::PusTcReader::new_no_crc_check(b, id_len, spare_bytes)
            }
            .ok()?;
            assert_eq!(tc.len_packed(), tc.raw_data().len());
            Some(format!("{tc:?} {:?}", tc.user_data()))
        }
    };
    let read_tm = |verify: bool| {
        move |b| {
            let tm = if verify {
                tm_pus_a::PusTmReader::new(b, &params)
            } else {
                tm_pus_a::PusTmReader::new_no_crc_check(b, &params)
            }
            .ok()?;
            assert_eq!(tm.len_packed(), tm.raw_data().len());
            Some(format!("{tm:?} {:?} {:?}", tm.timestamp(), tm.user_data()))
        }
    };
    read_both(data, len, read_tc(false));
    read_both(data, len, read_tm(false));
    if let Ok(tm) = tm_pus_a::PusTmReader::new_no_crc_check(data, &params) {
        write_pus_a_tm(&tm);
    }
    if let Some(data) = with_crc(data, 6, len) {
        read_both(&data, len, read_tc(true));
        read_both(&data, len, read_tm(true));
    }
    let mut data = data.to_vec();
    if let Some(mut writer) = tm_pus_a::PusTmZeroCopyWriter::new(&mut data, &params) {
        let _ = format!("{:?} {:?}", writer.msg_counter(), writer.dest_id());
        let msg_count = writer.set_msg_count(0x12).ok().map(|()| 0x12);
        let dest_id = id_len.map(|len| UnsignedByteField::new(len, 0x34));
        if let Some(dest_id) = dest_id {
            let _ = writer.set_destination_id(dest_id);
        }
        writer.finish();
        if let Ok(tm) = tm_pus_a::PusTmReader::new_no_crc_check(&data, &params) {
            assert_eq!(tm.sec_header.msg_counter, msg_count);
            assert_eq!(tm.sec_header.dest_id, dest_id);
        }
    }
}

/// Writes a read PUS A telemetry packet again, through each of the writers. They must agree.
fn write_pus_a_tm(tm: &tm_pus_a::PusTmReader) {
    let source_data = tm.source_data();
    let Ok(creator) = tm_pus_a::PusTmCreator::new(tm.sp_header, tm.sec_header, source_data, true)
    else {
        return;
    };
    let written = creator.to_vec().unwrap();
    assert_eq!(written.len(), creator.len_written());
    let mut appended = vec![0xaa];
    assert_eq!(creator.append_to_vec(&mut appended).unwrap(), written.len());
    assert_eq!(appended[1..], written);
    let mut buf = vec![0; written.len()];
    let mut writer = tm_pus_a::PusTmCreatorWithReservedSourceData::new(
        &mut buf,
        tm.sp_header,
        tm.sec_header,
        source_data.len(),
    )
    .unwrap();
    writer.source_data_mut().copy_from_slice(source_data);
    assert_eq!(writer.finalize(), written.len());
    assert_eq!(buf, written);
    let mut too_small = vec![0; written.len() - 1];
    assert!(
        tm_pus_a::PusTmCreatorWithReservedSourceData::new(
            &mut too_small,
            tm.sp_header,
            tm.sec_header,
            source_data.len(),
        )
        .is_err()
    );
}

/// Checks one kind of PDU against `data`, whose PDU takes `len` bytes.
fn pdu<'a, T: CfdpPdu + Debug + 'a>(
    data: &'a [u8],
    len: usize,
    read: impl Fn(&'a [u8]) -> Result<T, spacepackets::cfdp::pdu::PduError>,
    use_it: impl Fn(&T) -> String,
) {
    read_both(data, len, |b| {
        let pdu = read(b).ok()?;
        Some(format!("{pdu:?} {}", use_it(&pdu)))
    });
}

fn cfdp_pdu_once(data: &[u8], len: usize) {
    let none = |_: &_| String::new();
    pdu(data, len, AckPdu::from_bytes, none);
    pdu(data, len, EofPdu::from_bytes, |_: &EofPdu| String::new());
    pdu(data, len, FileDataPdu::from_bytes, |p: &FileDataPdu| {
        format!("{:?} {}", p.file_data(), p.offset())
    });
    pdu(data, len, FinishedPduReader::from_bytes, |p| {
        let responses: Vec<_> = p.fs_responses_iter().collect();
        format!("{responses:?}")
    });
    pdu(data, len, MetadataPduReader::from_bytes, |p| {
        let options: Vec<_> = p.options_iter().into_iter().flatten().collect();
        format!(
            "{options:?} {:?} {:?}",
            p.src_file_name(),
            p.dest_file_name()
        )
    });
    pdu(data, len, NakPduReader::from_bytes, |p| {
        let requests: Vec<_> = p
            .get_segment_requests_iterator()
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(requests.len(), p.num_segment_reqs());
        format!("{requests:?}")
    });
    // These can write themselves.
    if let Ok(ack) = AckPdu::from_bytes(data) {
        written_reads_the_same(&ack, &ack.to_vec().unwrap(), AckPdu::from_bytes);
    }
    if let Ok(eof) = EofPdu::from_bytes(data) {
        written_reads_the_same(&eof, &eof.to_vec().unwrap(), EofPdu::from_bytes);
    }
    if let Ok(file_data) = FileDataPdu::from_bytes(data) {
        let written = WritablePduPacket::to_vec(&file_data).unwrap();
        written_reads_the_same(&file_data, &written, FileDataPdu::from_bytes);
    }
}

/// Fuzz target for CFDP PDUs, each once as given and once with a right CRC.
pub fn cfdp_pdu(data: &[u8]) {
    let Ok((header, header_len)) = PduHeader::from_bytes(data) else {
        return;
    };
    assert_eq!(header.header_len(), header_len);
    let mut raw = [0; 32];
    let written = header.write_to_slice(&mut raw).unwrap();
    written_reads_the_same(&header, &raw[..written], |b| {
        PduHeader::from_bytes(b).map(|r| r.0)
    });
    let len = header.pdu_len();
    cfdp_pdu_once(data, len);
    if data[0] & 0b10 != 0
        && let Some(data) = with_crc(data, header_len, len)
    {
        cfdp_pdu_once(&data, len);
    }
}

/// Checks a TLV or message that takes `len` bytes and can write itself.
///
/// Written as a macro because the `from_bytes` method is as associated constructor for each
/// individual type.
macro_rules! tlv {
    ($data:expr, $len:expr, $($kind:ty)*) => {$({
        read_both($data, $len, |b| <$kind>::from_bytes(b).ok().map(|t| format!("{t:?}")));
        if let Ok(tlv) = <$kind>::from_bytes($data) {
            let mut written = vec![0; 1024];
            let len = tlv.write_to_slice(&mut written).unwrap();
            written.truncate(len);
            written_reads_the_same(&tlv, &written, |b| <$kind>::from_bytes(b));
        }
    })*};
}

/// Fuzz target for CFDP LVs, TLVs and messages to user.
pub fn cfdp_tlv(data: &[u8]) {
    if let Ok(lv) = Lv::from_bytes(data) {
        let _ = lv.value_as_str();
        let mut written = vec![0; lv.len_full()];
        lv.write_to_slice(&mut written).unwrap();
        written_reads_the_same(&lv, &written, Lv::from_bytes);
    }
    let [_, len, ..] = *data else {
        return;
    };
    let len = 2 + usize::from(len);
    tlv!(data, len,
        Tlv EntityIdTlv FilestoreRequestTlv FilestoreResponseTlv MsgToUserTlv
        OriginatingTransactionIdMessage
        msg_to_user::ProxyPutResponseMessage msg_to_user::ProxyTransmissionModeMessage
        msg_to_user::ProxyClosureRequestMessage msg_to_user::ProxyPutCancelMessage
        msg_to_user::ProxyMessageToUserMessage msg_to_user::ProxyFilestoreRequestMessage
        msg_to_user::ProxyFaultHandlerOverrideMessage msg_to_user::ProxyFlowLabelMessage
        msg_to_user::ProxySegmentationControlMessage msg_to_user::ProxyFilestoreResponseMessage
        msg_to_user::RemoteStatusReportRequestMessage msg_to_user::RemoteStatusReportResponseMessage
        msg_to_user::RemoteSuspendRequestMessage msg_to_user::RemoteSuspendResponseMessage
        msg_to_user::RemoteResumeRequestMessage msg_to_user::RemoteResumeResponseMessage
    );
    read_both(data, len, |b| {
        let request = msg_to_user::ProxyPutRequestMessageReader::from_bytes(b).ok()?;
        Some(format!("{request:?}"))
    });
    if let Ok(message) = MsgToUserTlv::from_bytes(data) {
        let _ = format!(
            "{} {:?}",
            message.is_reserved_cfdp_msg(),
            message.reserved_cfdp_msg_type()
        );
    }
}

/// Fuzz target for USLP transfer frames, with and without a frame error control field.
pub fn uslp(data: &[u8]) {
    if let Ok(field) = TransferFrameDataFieldHeader::from_bytes(data) {
        let mut written = [0; 8];
        let len = field.write_to_slice(&mut written).unwrap();
        written_reads_the_same(
            &field,
            &written[..len],
            TransferFrameDataFieldHeader::from_bytes,
        );
    }
    let Ok(header) = PrimaryHeader::from_bytes(data) else {
        return;
    };
    let written = header.to_vec();
    written_reads_the_same(&header, &written, PrimaryHeader::from_bytes);
    let len = header.len_frame();
    let read = |has_fecf: bool| {
        move |b| {
            let frame = TransferFrameReader::from_bytes(b, has_fecf).ok()?;
            Some(format!(
                "{:?} {:?} {:?} {:?}",
                frame.primary_header(),
                frame.data_field_header(),
                frame.data(),
                frame.operational_control_field()
            ))
        }
    };
    read_both(data, len, read(false));
    if let Some(data) = with_crc(data, header.len_header(), len) {
        read_both(&data, len, read(true));
    }
}

fn use_time(time: &(impl CcsdsTimeProvider + Debug)) {
    let unix = time.unix_time();
    let _ = format!(
        "{unix:?} {} {} {} {:?} {:?} {:?}",
        time.unix_secs(),
        time.subsec_nanos(),
        time.subsec_millis(),
        time.p_field(),
        time.chrono_date_time(),
        time.timelib_date_time(),
    );
}

/// Fuzz target for CDS and CUC timestamps.
pub fn time(data: &[u8]) {
    if let Ok(time) = cds::CdsTime::from_bytes_with_u16_days(data) {
        written_reads_the_same(
            &time,
            &time.to_vec().unwrap(),
            cds::CdsTime::from_bytes_with_u16_days,
        );
        use_time(&time);
        assert_eq!(time.partial_cmp(&time), Some(std::cmp::Ordering::Equal));
        // The time types implement PartialEq by hand, which must be reflexive.
        #[allow(clippy::eq_op)]
        let equal = time == time;
        assert!(equal);
    }
    if let Ok(time) = cds::CdsTime::from_bytes_with_u24_days(data) {
        written_reads_the_same(
            &time,
            &time.to_vec().unwrap(),
            cds::CdsTime::from_bytes_with_u24_days,
        );
        use_time(&time);
        // The time types implement PartialEq by hand, which must be reflexive.
        #[allow(clippy::eq_op)]
        let equal = time == time;
        assert!(equal);
    }
    if let Ok(time) = cuc::CucTime::from_bytes(data) {
        written_reads_the_same(
            &time,
            &TimeWriter::to_vec(&time).unwrap(),
            cuc::CucTime::from_bytes,
        );
        use_time(&time.to_leap_sec_helper(37));
        let _ = format!("{} {}", time.unix_secs(37), time.subsec_millis());
    }
}

/// Takes values from the front of the input, and zeros once it has ended.
struct Take<'a>(&'a [u8]);

impl Take<'_> {
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut bytes = [0; N];
        let n = N.min(self.0.len());
        bytes[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        bytes
    }

    fn byte(&mut self) -> u8 {
        self.bytes::<1>()[0]
    }

    fn bool(&mut self) -> bool {
        self.byte() & 1 == 1
    }

    /// A length: small as a rule, at times near the 65536 bytes that a length field can state.
    fn len(&mut self) -> usize {
        match self.byte() {
            0xff => 65_500 + usize::from(self.byte()),
            n => usize::from(n),
        }
    }
}
