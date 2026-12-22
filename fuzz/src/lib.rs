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

use spacepackets::cfdp::CrcFlag;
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
use spacepackets::encap::{EncapsulationHeader, EncapsulationPacketReader};
use spacepackets::time::{CcsdsTimeProvider, TimeReader, TimeWriter, cds, cuc};
use spacepackets::uslp::{PrimaryHeader, TransferFrameDataFieldHeader, TransferFrameReader};
use spacepackets::util::UnsignedByteField;
use spacepackets::{
    CCSDS_HEADER_LEN, CcsdsPacket, CcsdsPacketReader, CcsdsZeroCopyWriter, ChecksumType, SpHeader,
};

const CRC16: crc::Crc<u16> = crc::Crc::<u16>::new(&crc::CRC_16_IBM_3740);
const CRC16_LEN: usize = 2;

/// A TLV has a type byte, a length byte and up to 255 value bytes.
const MAX_TLV_LEN: usize = 2 + 255;

/// TAI minus UTC since 2017.
const LEAP_SECONDS: u32 = 37;

/// A copy with a valid CRC16 in the last two bytes of the `len` byte packet. `None` if the packet
/// has no room for it behind its header.
fn with_valid_crc(data: &[u8], header_len: usize, len: usize) -> Option<Vec<u8>> {
    if len < header_len + CRC16_LEN || len > data.len() {
        return None;
    }
    let mut data = data.to_vec();
    let crc_start = len - CRC16_LEN;
    let crc = CRC16.checksum(&data[..crc_start]).to_be_bytes();
    data[crc_start..len].copy_from_slice(&crc);
    Some(data)
}

/// `read` must give the same for `data` and for `data` cut to the `len` bytes that the packet
/// states. It returns a string, because not every reader implements `PartialEq`.
#[track_caller]
fn check_trailing_bytes_are_ignored<'a>(
    data: &'a [u8],
    len: usize,
    read: impl Fn(&'a [u8]) -> Option<String>,
) {
    let whole = read(data);
    if len < data.len() {
        let cut = read(&data[..len]);
        assert_eq!(whole, cut, "bytes behind the packet change what is read");
    }
}

/// `written` was written from `value` and must read as `value` again.
#[track_caller]
fn check_reads_back_the_same<'a, T: Debug, E: Debug>(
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
    let mut header_bytes = [0; CCSDS_HEADER_LEN];
    header.write_to_slice(&mut header_bytes).unwrap();
    check_reads_back_the_same(&header, &header_bytes, |bytes| {
        SpHeader::from_be_bytes(bytes).map(|(header, _)| header)
    });
    let read = |checksum: Option<ChecksumType>| {
        move |bytes| {
            let packet = CcsdsPacketReader::new(bytes, checksum).ok()?;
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
        check_trailing_bytes_are_ignored(data, len, read(checksum));
        let mut data = data.to_vec();
        if let Ok(mut writer) = CcsdsZeroCopyWriter::new(&mut data, checksum) {
            let user_data = writer.user_data().to_vec();
            assert!(
                user_data.len() <= len - CCSDS_HEADER_LEN,
                "more user data than the packet has"
            );
            assert_eq!(user_data, writer.user_data_mut());
            writer.set_seq_count(header.seq_count());
            writer.finish();
            assert!(CcsdsPacketReader::new(&data, checksum).is_ok());
        }
    }
    if let Some(data) = with_valid_crc(data, CCSDS_HEADER_LEN, len) {
        check_trailing_bytes_are_ignored(&data, len, read(Some(ChecksumType::WithCrc16)));
    }
}

/// The length that the space packet at the start of `data` states.
fn space_packet_len(data: &[u8]) -> Option<usize> {
    SpHeader::from_be_bytes(data)
        .ok()
        .map(|(header, _)| header.packet_len())
}

/// Fuzz target for PUS C telecommands and telemetry. The first input byte chooses the timestamp
/// length.
pub fn pus_c(data: &[u8]) {
    let Some((timestamp_len, data)) = data.split_first() else {
        return;
    };
    // 0 to 15 bytes.
    let timestamp_len = usize::from(timestamp_len % 16);
    let Some(len) = space_packet_len(data) else {
        return;
    };
    let read_telecommand = |checksum: bool, verify: bool| {
        move |bytes| {
            let tc = match (checksum, verify) {
                (true, true) => {
                    let tc = tc::PusTcReader::new(bytes);
                    assert_eq!(tc, tc::PusTcReader::new_checksum_no_table(bytes));
                    tc
                }
                (true, false) => tc::PusTcReader::new_no_checksum_verification(bytes, true),
                (false, _) => tc::PusTcReader::new_no_checksum(bytes),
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
    let read_telemetry = |checksum: bool, verify: bool| {
        move |bytes| {
            let tm = match (checksum, verify) {
                (true, true) => {
                    let tm = tm::PusTmReader::new(bytes, timestamp_len);
                    assert_eq!(
                        tm,
                        tm::PusTmReader::new_checksum_no_table(bytes, timestamp_len)
                    );
                    tm
                }
                (has_checksum, _) => tm::PusTmReader::new_no_checksum_verification(
                    bytes,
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
        check_trailing_bytes_are_ignored(data, len, read_telecommand(checksum, verify));
        check_trailing_bytes_are_ignored(data, len, read_telemetry(checksum, verify));
    }
    if let Some(data) = with_valid_crc(data, CCSDS_HEADER_LEN, len) {
        check_trailing_bytes_are_ignored(&data, len, read_telecommand(true, true));
        check_trailing_bytes_are_ignored(&data, len, read_telemetry(true, true));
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
    let Some((&[layout, timestamp_len], data)) = data.split_first_chunk::<2>() else {
        return;
    };
    // The layout byte: bits 0 to 2 choose the width of the source or destination ID, bits 3 and 4
    // the number of spare bytes, and bit 7 whether there is a message counter.
    let id_widths = [None, Some(1), Some(2), Some(4), Some(8)];
    let id_len = id_widths[usize::from(layout & 0b111) % id_widths.len()];
    let spare_bytes = usize::from((layout >> 3) & 0b11);
    let has_msg_counter = layout & 0b1000_0000 != 0;
    let params = tm_pus_a::SecondaryHeaderParameters {
        // 0 to 15 bytes.
        timestamp_len: usize::from(timestamp_len % 16),
        has_msg_counter,
        opt_dest_id_len: id_len,
        spare_bytes,
    };
    let Some(len) = space_packet_len(data) else {
        return;
    };
    let read_telecommand = |verify: bool| {
        move |bytes| {
            let tc = if verify {
                tc_pus_a::PusTcReader::new(bytes, id_len, spare_bytes)
            } else {
                tc_pus_a::PusTcReader::new_no_crc_check(bytes, id_len, spare_bytes)
            }
            .ok()?;
            assert_eq!(tc.len_packed(), tc.raw_data().len());
            Some(format!("{tc:?} {:?}", tc.user_data()))
        }
    };
    let read_telemetry = |verify: bool| {
        move |bytes| {
            let tm = if verify {
                tm_pus_a::PusTmReader::new(bytes, &params)
            } else {
                tm_pus_a::PusTmReader::new_no_crc_check(bytes, &params)
            }
            .ok()?;
            assert_eq!(tm.len_packed(), tm.raw_data().len());
            Some(format!("{tm:?} {:?} {:?}", tm.timestamp(), tm.user_data()))
        }
    };
    check_trailing_bytes_are_ignored(data, len, read_telecommand(false));
    check_trailing_bytes_are_ignored(data, len, read_telemetry(false));
    if let Ok(tm) = tm_pus_a::PusTmReader::new_no_crc_check(data, &params) {
        check_pus_a_tm_writers_agree(&tm);
    }
    if let Some(data) = with_valid_crc(data, CCSDS_HEADER_LEN, len) {
        check_trailing_bytes_are_ignored(&data, len, read_telecommand(true));
        check_trailing_bytes_are_ignored(&data, len, read_telemetry(true));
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

/// Writes `tm` again with each PUS A telemetry writer.
fn check_pus_a_tm_writers_agree(tm: &tm_pus_a::PusTmReader) {
    let source_data = tm.source_data();
    let Ok(creator) = tm_pus_a::PusTmCreator::new(tm.sp_header, tm.sec_header, source_data, true)
    else {
        return;
    };
    let written = creator.to_vec().unwrap();
    assert_eq!(written.len(), creator.len_written());
    // A byte which is already in the vector must stay in front of the packet.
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

/// `accessors` calls what the `Debug` output does not cover, like iterators which only parse when
/// they are called. So these run on random data too, and their results are compared as well.
fn check_pdu_reader<'a, T: CfdpPdu + Debug + 'a>(
    data: &'a [u8],
    len: usize,
    read: impl Fn(&'a [u8]) -> Result<T, spacepackets::cfdp::pdu::PduError>,
    accessors: impl Fn(&T) -> String,
) {
    check_trailing_bytes_are_ignored(data, len, |bytes| {
        let pdu = read(bytes).ok()?;
        Some(format!("{pdu:?} {}", accessors(&pdu)))
    });
}

/// For a PDU whose `Debug` output covers all of it.
fn no_accessors<T>(_: &T) -> String {
    String::new()
}

/// `len` is the PDU length that the header states.
fn check_pdu_readers(data: &[u8], len: usize) {
    check_pdu_reader(data, len, AckPdu::from_bytes, no_accessors);
    check_pdu_reader(data, len, EofPdu::from_bytes, no_accessors);
    check_pdu_reader(data, len, FileDataPdu::from_bytes, |pdu: &FileDataPdu| {
        format!("{:?} {}", pdu.file_data(), pdu.offset())
    });
    check_pdu_reader(data, len, FinishedPduReader::from_bytes, |pdu| {
        let responses: Vec<_> = pdu.fs_responses_iter().collect();
        format!("{responses:?}")
    });
    check_pdu_reader(data, len, MetadataPduReader::from_bytes, |pdu| {
        let options: Vec<_> = pdu.options_iter().into_iter().flatten().collect();
        format!(
            "{options:?} {:?} {:?}",
            pdu.src_file_name(),
            pdu.dest_file_name()
        )
    });
    check_pdu_reader(data, len, NakPduReader::from_bytes, |pdu| {
        let requests: Vec<_> = pdu
            .get_segment_requests_iterator()
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(requests.len(), pdu.num_segment_reqs());
        format!("{requests:?}")
    });
    // These can write themselves.
    if let Ok(ack) = AckPdu::from_bytes(data) {
        check_reads_back_the_same(&ack, &ack.to_vec().unwrap(), AckPdu::from_bytes);
    }
    if let Ok(eof) = EofPdu::from_bytes(data) {
        check_reads_back_the_same(&eof, &eof.to_vec().unwrap(), EofPdu::from_bytes);
    }
    if let Ok(file_data) = FileDataPdu::from_bytes(data) {
        let written = WritablePduPacket::to_vec(&file_data).unwrap();
        check_reads_back_the_same(&file_data, &written, FileDataPdu::from_bytes);
    }
}

/// Fuzz target for CFDP PDUs, each once as given and once with a valid CRC.
pub fn cfdp_pdu(data: &[u8]) {
    let Ok((header, header_len)) = PduHeader::from_bytes(data) else {
        return;
    };
    assert_eq!(header.header_len(), header_len);
    let mut header_bytes = [0; 32];
    let written = header.write_to_slice(&mut header_bytes).unwrap();
    check_reads_back_the_same(&header, &header_bytes[..written], |bytes| {
        PduHeader::from_bytes(bytes).map(|(header, _)| header)
    });
    let len = header.pdu_len();
    check_pdu_readers(data, len);
    if header.common_pdu_conf().crc_flag == CrcFlag::WithCrc
        && let Some(data) = with_valid_crc(data, header_len, len)
    {
        check_pdu_readers(&data, len);
    }
}

/// Checks a TLV or message that takes `len` bytes and can write itself.
///
/// Written as a macro because `from_bytes` is an associated function of each type, not part of a
/// trait.
macro_rules! check_tlv_readers {
    ($data:expr, $len:expr, $($tlv_type:ty)*) => {$({
        check_trailing_bytes_are_ignored($data, $len, |bytes| <$tlv_type>::from_bytes(bytes).ok().map(|tlv| format!("{tlv:?}")));
        if let Ok(tlv) = <$tlv_type>::from_bytes($data) {
            let mut written = vec![0; MAX_TLV_LEN];
            let len = tlv.write_to_slice(&mut written).unwrap();
            written.truncate(len);
            check_reads_back_the_same(&tlv, &written, |bytes| <$tlv_type>::from_bytes(bytes));
        }
    })*};
}

/// Fuzz target for CFDP LVs, TLVs and messages to user.
pub fn cfdp_tlv(data: &[u8]) {
    if let Ok(lv) = Lv::from_bytes(data) {
        let _ = lv.value_as_str();
        let mut written = vec![0; lv.len_full()];
        lv.write_to_slice(&mut written).unwrap();
        check_reads_back_the_same(&lv, &written, Lv::from_bytes);
    }
    // A TLV starts with a type byte and the length of its value.
    let Some(&value_len) = data.get(1) else {
        return;
    };
    let len = 2 + usize::from(value_len);
    check_tlv_readers!(data, len,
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
    check_trailing_bytes_are_ignored(data, len, |bytes| {
        let request = msg_to_user::ProxyPutRequestMessageReader::from_bytes(bytes).ok()?;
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
    if let Ok(data_field_header) = TransferFrameDataFieldHeader::from_bytes(data) {
        let mut written = vec![0; data_field_header.len_header()];
        let len = data_field_header.write_to_slice(&mut written).unwrap();
        check_reads_back_the_same(
            &data_field_header,
            &written[..len],
            TransferFrameDataFieldHeader::from_bytes,
        );
    }
    let Ok(header) = PrimaryHeader::from_bytes(data) else {
        return;
    };
    let written = header.to_vec();
    check_reads_back_the_same(&header, &written, PrimaryHeader::from_bytes);
    let len = header.len_frame();
    let read = |has_fecf: bool| {
        move |bytes| {
            let frame = TransferFrameReader::from_bytes(bytes, has_fecf).ok()?;
            Some(format!(
                "{:?} {:?} {:?} {:?}",
                frame.primary_header(),
                frame.data_field_header(),
                frame.data(),
                frame.operational_control_field()
            ))
        }
    };
    check_trailing_bytes_are_ignored(data, len, read(false));
    if let Some(data) = with_valid_crc(data, header.len_header(), len) {
        check_trailing_bytes_are_ignored(&data, len, read(true));
    }
}

/// Fuzz target for encapsulation packets.
pub fn encap(data: &[u8]) {
    let Ok(header) = EncapsulationHeader::from_bytes(data) else {
        return;
    };
    let mut written = vec![0; header.header_len()];
    header.write_to_bytes(&mut written).unwrap();
    check_reads_back_the_same(&header, &written, EncapsulationHeader::from_bytes);
    assert_eq!(header.header_len() + header.data_len(), header.packet_len());
    check_trailing_bytes_are_ignored(data, header.packet_len(), |bytes| {
        let packet = EncapsulationPacketReader::new(bytes).ok()?;
        Some(format!("{:?} {:?}", packet.header(), packet.data()))
    });
}

/// So the accessors run on random times as well.
fn call_time_accessors(time: &(impl CcsdsTimeProvider + Debug)) {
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
        check_reads_back_the_same(
            &time,
            &time.to_vec().unwrap(),
            cds::CdsTime::from_bytes_with_u16_days,
        );
        call_time_accessors(&time);
        assert_eq!(time.partial_cmp(&time), Some(std::cmp::Ordering::Equal));
        // The time types implement PartialEq by hand, which must be reflexive.
        #[allow(clippy::eq_op)]
        let equal = time == time;
        assert!(equal);
    }
    if let Ok(time) = cds::CdsTime::from_bytes_with_u24_days(data) {
        check_reads_back_the_same(
            &time,
            &time.to_vec().unwrap(),
            cds::CdsTime::from_bytes_with_u24_days,
        );
        call_time_accessors(&time);
        // The time types implement PartialEq by hand, which must be reflexive.
        #[allow(clippy::eq_op)]
        let equal = time == time;
        assert!(equal);
    }
    if let Ok(time) = cuc::CucTime::from_bytes(data) {
        check_reads_back_the_same(
            &time,
            &TimeWriter::to_vec(&time).unwrap(),
            cuc::CucTime::from_bytes,
        );
        call_time_accessors(&time.to_leap_sec_helper(LEAP_SECONDS));
        let _ = format!("{} {}", time.unix_secs(LEAP_SECONDS), time.subsec_millis());
    }
}

/// Takes values from the front of the input, and zeros once it has ended. So every input is
/// valid, and the fuzzer learns which bytes lead to which values.
struct FuzzInput<'a> {
    remaining: &'a [u8],
}

impl<'a> FuzzInput<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { remaining: data }
    }

    fn take_bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut bytes = [0; N];
        let available = N.min(self.remaining.len());
        bytes[..available].copy_from_slice(&self.remaining[..available]);
        self.remaining = &self.remaining[available..];
        bytes
    }

    fn take_u8(&mut self) -> u8 {
        self.take_bytes::<1>()[0]
    }

    /// The lowest bit of the next byte.
    fn take_bool(&mut self) -> bool {
        self.take_u8() & 1 == 1
    }

    /// A length: small as a rule, at times near the 65536 bytes that a length field can state.
    fn take_len(&mut self) -> usize {
        match self.take_u8() {
            0xff => 65_500 + usize::from(self.take_u8()),
            small => usize::from(small),
        }
    }
}
