//! What the creators write must read as what they were given, or they must refuse it.
use arbitrary_int::{u3, u4, u6, u11};
use spacepackets::cfdp::lv::Lv;
use spacepackets::cfdp::pdu::{
    CfdpPdu, CommonPduConfig, PduHeader, WritablePduPacket,
    eof::EofPdu,
    file_data::{FileDataPdu, RecordContinuationState, SegmentMetadata},
    finished::{DeliveryCode, FileStatus, FinishedPduCreator, FinishedPduReader},
    metadata::{MetadataGenericParams, MetadataPduCreator, MetadataPduReader},
    nak::{NakPduCreator, NakPduReader, SegmentRequests},
};
use spacepackets::cfdp::tlv::{EntityIdTlv, FilestoreActionCode, FilestoreResponseTlv};
use spacepackets::cfdp::{ChecksumType, ConditionCode, CrcFlag, Direction, LargeFileFlag};
use spacepackets::ecss::{CreatorConfig, MessageTypeId, tc, tm};
use spacepackets::uslp::{
    ConstructionRule, PrimaryHeader, SourceOrDestField, TransferFrameCreator,
    TransferFrameDataFieldHeader, TransferFrameReader, UslpProtocolId,
};
use spacepackets::util::UnsignedByteField;
use spacepackets::{CcsdsPacketCreator, CcsdsPacketReader, PacketType, SpHeader};

use crate::Take;

fn pdu_header(data: &mut Take) -> PduHeader {
    let id = |data: &mut Take, width| {
        let value = u64::from_be_bytes(data.bytes()) >> (64 - 8 * width);
        UnsignedByteField::new(width, value)
    };
    let widths = [1, 2, 4, 8];
    let width = widths[usize::from(data.byte() % 4)];
    let seq_width = widths[usize::from(data.byte() % 4)];
    let conf = CommonPduConfig::new(
        id(data, width),
        id(data, width),
        id(data, seq_width),
        spacepackets::cfdp::TransmissionMode::Unacknowledged,
        if data.bool() {
            LargeFileFlag::Large
        } else {
            LargeFileFlag::Normal
        },
        if data.bool() {
            CrcFlag::WithCrc
        } else {
            CrcFlag::NoCrc
        },
        Direction::TowardsReceiver,
    )
    .unwrap();
    PduHeader::new_for_file_directive(conf, 0)
}

/// The longest space packet: the header and a data field of up to 65536 bytes.
const MAX_SPACE_PACKET_LEN: usize = 6 + 65_536;

/// The PDU data field length field has 16 bits.
const MAX_PDU_DATAFIELD_LEN: usize = u16::MAX as usize;

fn datafield_len(pdu: &impl CfdpPdu) -> usize {
    usize::from(pdu.pdu_header().pdu_datafield_len())
}

/// The frame length field holds the frame length minus one.
const MAX_FRAME_LEN: usize = u16::MAX as usize + 1;

/// Fuzz target for the creators. Builds a packet from parameters taken from the input, then
/// reads it back.
pub fn creators(data: &[u8]) {
    let mut data = Take(data);
    let kind = data.byte() % 9;
    let checksum = data.bool();
    // Only the length of the payload comes from the input, see `Take::len`.
    let payload = vec![0x5a; data.len()];
    let timestamp = vec![7; usize::from(data.byte() % 16)];
    let header = SpHeader::new_from_apid(u11::new(u16::from(data.byte())));
    let config = CreatorConfig {
        set_ccsds_len: true,
        has_checksum: checksum,
    };
    // Each arm builds one kind of packet, writes it and reads it back.
    match kind {
        0 => {
            // Space packet. The creator may refuse it only if it is too long, or empty without a
            // checksum.
            let kind = checksum.then_some(spacepackets::ChecksumType::WithCrc16);
            let fits = payload.len() + 2 * usize::from(checksum) <= 65_536;
            let Ok(packet) = CcsdsPacketCreator::new(header, PacketType::Tm, &payload, kind) else {
                assert!(!fits || (payload.is_empty() && !checksum));
                return;
            };
            let written = packet.to_vec();
            let read = CcsdsPacketReader::new(&written, kind).unwrap();
            assert_eq!(read.raw_data().len(), written.len());
            if !payload.is_empty() {
                assert_eq!(read.user_data(), payload);
            }
        }
        1 => {
            // PUS C telecommand.
            let id = MessageTypeId::new(data.byte(), data.byte());
            let empty = tc::PusTcCreator::new_simple(header, id, &[], config).unwrap();
            let fits = empty.len_written() + payload.len() <= MAX_SPACE_PACKET_LEN;
            let Ok(packet) = tc::PusTcCreator::new_simple(header, id, &payload, config) else {
                assert!(!fits);
                return;
            };
            assert!(fits);
            let written = packet.to_vec().unwrap();
            let read = tc::PusTcReader::new_no_checksum_verification(&written, checksum).unwrap();
            assert_eq!(read, packet);
        }
        2 => {
            // PUS C telemetry with a timestamp of 0 to 15 bytes.
            let id = MessageTypeId::new(data.byte(), data.byte());
            let sec = tm::PusTmSecondaryHeader::new(id, 1, 2, &timestamp);
            let empty = tm::PusTmCreator::new(header, sec, &[], config).unwrap();
            let fits = empty.len_written() + payload.len() <= MAX_SPACE_PACKET_LEN;
            let Ok(packet) = tm::PusTmCreator::new(header, sec, &payload, config) else {
                assert!(!fits);
                return;
            };
            assert!(fits);
            let written = packet.to_vec().unwrap();
            let config = tm::ReaderConfig {
                timestamp_len: timestamp.len(),
                has_checksum: checksum,
            };
            let read = tm::PusTmReader::new_no_checksum_verification(&written, config).unwrap();
            assert_eq!(read, packet);
        }
        3 => {
            // CFDP file data PDU, with or without segment metadata of 0 to 69 bytes.
            let header = pdu_header(&mut data);
            let metadata = vec![3; usize::from(data.byte() % 70)];
            let metadata = data
                .bool()
                .then(|| SegmentMetadata::new(RecordContinuationState::StartAndEnd, &metadata));
            let Some(metadata) = metadata.map_or(Some(None), |m| m.map(Some)) else {
                return;
            };
            let offset = u64::from(data.byte());
            let empty = FileDataPdu::new(header, metadata, offset, &[]).unwrap();
            let fits = datafield_len(&empty) + payload.len() <= MAX_PDU_DATAFIELD_LEN;
            let Ok(pdu) = FileDataPdu::new(header, metadata, offset, &payload) else {
                assert!(!fits);
                return;
            };
            assert!(fits);
            let written = WritablePduPacket::to_vec(&pdu).unwrap();
            assert_eq!(FileDataPdu::from_bytes(&written).unwrap(), pdu);
        }
        4 => {
            // CFDP metadata PDU. The payload becomes the options. The destination name reuses the
            // timestamp bytes.
            let names = vec![b'n'; usize::from(data.byte())];
            let (source, dest) = (Lv::new(&names).unwrap(), Lv::new(&timestamp).unwrap());
            let params = MetadataGenericParams::new(
                data.bool(),
                ChecksumType::NullChecksum,
                u64::from(data.byte()),
            );
            let header = pdu_header(&mut data);
            let empty = MetadataPduCreator::new_no_opts(header, params, source, dest);
            let fits = datafield_len(&empty) + payload.len() <= MAX_PDU_DATAFIELD_LEN;
            let Ok(pdu) = MetadataPduCreator::new(header, params, source, dest, &payload) else {
                assert!(!fits);
                return;
            };
            assert!(fits);
            let written = pdu.to_vec().unwrap();
            let read = MetadataPduReader::from_bytes(&written).unwrap();
            assert_eq!(read.src_file_name(), source);
            assert_eq!(read.dest_file_name(), dest);
            assert_eq!(read.options(), payload);
            assert_eq!(*read.metadata_params(), params);
        }
        5 => {
            // CFDP finished PDU with one filestore response per payload byte, with or without a
            // fault location.
            let name = vec![b'n'; usize::from(data.byte())];
            let response = FilestoreResponseTlv::new_no_filestore_message(
                FilestoreActionCode::CreateFile,
                0,
                Lv::new(&name).unwrap(),
                None,
            );
            let Ok(response) = response else {
                return;
            };
            let responses = vec![response; payload.len()];
            let fault = data
                .bool()
                .then(|| EntityIdTlv::new(UnsignedByteField::new(2, 9)));
            let header = pdu_header(&mut data);
            let new = |responses| {
                FinishedPduCreator::new(
                    header,
                    ConditionCode::FileSizeError,
                    DeliveryCode::Complete,
                    FileStatus::Retained,
                    responses,
                    fault,
                )
            };
            let responses_len = responses.len() * response.len_full();
            let fits = datafield_len(&new(&[]).unwrap()) + responses_len <= MAX_PDU_DATAFIELD_LEN;
            let Ok(pdu) = new(&responses) else {
                assert!(!fits);
                return;
            };
            assert!(fits);
            let written = pdu.to_vec().unwrap();
            let read = FinishedPduReader::from_bytes(&written).unwrap();
            assert_eq!(read.fs_responses_iter().count(), responses.len());
            assert_eq!(read.fault_location(), fault);
        }
        6 => {
            // CFDP NAK PDU with one segment request per payload byte, as 32 or 64 bit pairs, or
            // with none.
            let small = vec![(1, 2); payload.len()];
            let large = vec![(1, 2); payload.len()];
            let (requests, no_requests, pair_len) = match data.byte() % 3 {
                0 => (None, None, 0),
                1 => (
                    Some(SegmentRequests::U32Pairs(&small)),
                    Some(SegmentRequests::U32Pairs(&[])),
                    8,
                ),
                _ => (
                    Some(SegmentRequests::U64Pairs(&large)),
                    Some(SegmentRequests::U64Pairs(&[])),
                    16,
                ),
            };
            let end = u64::from(data.byte()) << (data.byte() % 40);
            let header = pdu_header(&mut data);
            let Ok(empty) = NakPduCreator::new(header, 0, end, no_requests) else {
                assert!(NakPduCreator::new(header, 0, end, requests).is_err());
                return;
            };
            let requests_len = requests.as_ref().map_or(0, |_| payload.len() * pair_len);
            let fits = datafield_len(&empty) + requests_len <= MAX_PDU_DATAFIELD_LEN;
            let Ok(pdu) = NakPduCreator::new(header, 0, end, requests) else {
                assert!(!fits);
                return;
            };
            assert!(fits);
            let written = pdu.to_vec().unwrap();
            let read = NakPduReader::from_bytes(&written).unwrap();
            assert_eq!(read.end_of_scope(), end);
            assert_eq!(read.num_segment_reqs(), pdu.num_segment_reqs());
        }
        7 => {
            // CFDP EOF PDU, with or without a fault location.
            let size = u64::from(data.byte()) << (data.byte() % 40);
            let fault = data
                .bool()
                .then(|| EntityIdTlv::new(UnsignedByteField::new(2, 9)));
            let code = ConditionCode::FileSizeError;
            let header = pdu_header(&mut data);
            let fits = header.common_pdu_conf().file_flag == LargeFileFlag::Large
                || size <= u64::from(u32::MAX);
            let pdu = match EofPdu::new_generic(header, code, 7, size, fault) {
                Ok(pdu) => {
                    assert!(fits);
                    pdu
                }
                Err(_) => {
                    assert!(!fits);
                    EofPdu::new_large_file_size(header, code, 7, size, fault)
                }
            };
            let written = pdu.to_vec().unwrap();
            assert_eq!(EofPdu::from_bytes(&written).unwrap(), pdu);
        }
        _ => {
            // USLP transfer frame, with or without an operational control field.
            let mut header = PrimaryHeader::new(
                u16::from_be_bytes(data.bytes()),
                SourceOrDestField::Dest,
                u6::new(data.byte() % 64),
                u4::new(data.byte() % 16),
                0,
            );
            let count = u64::from_be_bytes(data.bytes());
            let count_len = u3::new(data.byte() % 8);
            let _ = header.set_vc_frame_count(count_len, count);
            let field = TransferFrameDataFieldHeader::new(
                ConstructionRule::NoSegmentation,
                UslpProtocolId::UserDefinedOctetStream,
                None,
            )
            .unwrap();
            let control = data.bool().then_some(0x0102_0304);
            let new = |data| TransferFrameCreator::new(header, field, data, control, checksum);
            let empty = new(&[]).unwrap();
            let fits = empty.len_written() + payload.len() <= MAX_FRAME_LEN;
            let Ok(frame) = new(&payload) else {
                assert!(!fits);
                return;
            };
            assert!(fits);
            let written = frame.to_vec();
            let read = TransferFrameReader::from_bytes(&written, checksum).unwrap();
            assert_eq!(read.data(), payload);
            assert_eq!(read.operational_control_field(), control);
            assert_eq!(
                read.primary_header().vc_frame_count(),
                header.vc_frame_count()
            );
        }
    }
}
