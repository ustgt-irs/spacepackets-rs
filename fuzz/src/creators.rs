//! What the creators write must read back as what they were given, or they must refuse it.
use arbitrary_int::prelude::*;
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
use spacepackets::encap::{
    EncapsulationHeader, EncapsulationPacketCreator, EncapsulationPacketReader,
    EncapsulationProtocolId, LengthOfLength,
};
use spacepackets::uslp::{
    ConstructionRule, PrimaryHeader, SourceOrDestField, TransferFrameCreator,
    TransferFrameDataFieldHeader, TransferFrameReader, UslpProtocolId,
};
use spacepackets::util::UnsignedByteField;
use spacepackets::{CCSDS_HEADER_LEN, CcsdsPacketCreator, CcsdsPacketReader, PacketType, SpHeader};

use crate::FuzzInput;

fn pdu_header_from_input(data: &mut FuzzInput) -> PduHeader {
    let byte_field = |data: &mut FuzzInput, width| {
        UnsignedByteField::new_from_be_bytes(width, &data.take_bytes::<8>()).unwrap()
    };
    let widths = [1, 2, 4, 8];
    let width = widths[usize::from(data.take_u8()) % widths.len()];
    let seq_width = widths[usize::from(data.take_u8()) % widths.len()];
    let pdu_conf = CommonPduConfig::new(
        byte_field(data, width),
        byte_field(data, width),
        byte_field(data, seq_width),
        spacepackets::cfdp::TransmissionMode::Unacknowledged,
        if data.take_bool() {
            LargeFileFlag::Large
        } else {
            LargeFileFlag::Normal
        },
        if data.take_bool() {
            CrcFlag::WithCrc
        } else {
            CrcFlag::NoCrc
        },
        Direction::TowardsReceiver,
    )
    .unwrap();
    PduHeader::new_for_file_directive(pdu_conf, 0)
}

/// The space packet header and a data field of up to 65536 bytes.
const MAX_SPACE_PACKET_LEN: usize = CCSDS_HEADER_LEN + 65_536;

/// The PDU data field length field has 16 bits.
const MAX_PDU_DATAFIELD_LEN: usize = u16::MAX as usize;

fn pdu_datafield_len(pdu: &impl CfdpPdu) -> usize {
    pdu.pdu_header().pdu_datafield_len()
}

/// The frame length field holds the frame length minus one.
const MAX_FRAME_LEN: usize = u16::MAX as usize + 1;

/// A file size or scope of up to 47 bits, so also beyond the 32 bits of a normal file size.
fn file_size_from_input(data: &mut FuzzInput) -> u64 {
    u64::from(data.take_u8()) << (data.take_u8() % 40)
}

fn fault_location_from_input(data: &mut FuzzInput) -> Option<EntityIdTlv> {
    data.take_bool()
        .then(|| EntityIdTlv::new(UnsignedByteField::new(2, 9)))
}

fn encap_protocol_id_from_input(data: &mut FuzzInput) -> EncapsulationProtocolId {
    let protocol_ids = [
        EncapsulationProtocolId::Cfdp,
        EncapsulationProtocolId::Idle,
        EncapsulationProtocolId::Ltp,
        EncapsulationProtocolId::Ipe,
        EncapsulationProtocolId::Bundle,
        EncapsulationProtocolId::Extended,
        EncapsulationProtocolId::MissionSpecificOrPrivate,
    ];
    protocol_ids[usize::from(data.take_u8()) % protocol_ids.len()]
}

/// The header must be created exactly if the data fits, and only idle packets may be empty.
fn check_encap_header_with_fixed_size(
    protocol_id: EncapsulationProtocolId,
    len_of_len: LengthOfLength,
    data_len: usize,
) {
    let max_data_len = match len_of_len {
        LengthOfLength::Zero => 0,
        LengthOfLength::One => usize::from(u8::MAX) - 2,
        LengthOfLength::Two => usize::from(u16::MAX) - 4,
        // More than the fuzzer ever asks for.
        LengthOfLength::Four => usize::MAX,
    };
    let may_be_empty = protocol_id == EncapsulationProtocolId::Idle;
    let is_valid = data_len <= max_data_len && (data_len > 0 || may_be_empty);

    let result = EncapsulationHeader::new_with_len_of_len(protocol_id, len_of_len, data_len);
    assert_eq!(result.is_ok(), is_valid, "{result:?}");
    let Ok(header) = result else {
        return;
    };
    assert_eq!(header.protocol_id(), Ok(protocol_id));
    assert_eq!(header.len_of_len(), len_of_len);
    assert_eq!(header.data_len(), data_len);
    let mut written = vec![0; header.header_len()];
    header.write_to_bytes(&mut written).unwrap();
    assert_eq!(EncapsulationHeader::from_bytes(&written), Ok(header));
}

/// Fuzz target for the creators. Builds a packet from parameters taken from the input, then
/// reads it back.
pub fn creators(data: &[u8]) {
    let mut data = FuzzInput::new(data);
    // One of the 10 arms of the match below.
    let kind = data.take_u8() % 10;
    let checksum = data.take_bool();
    // Only the length of the payload comes from the input, see `FuzzInput::take_len`.
    let payload = vec![0x5a; data.take_len()];
    // 0 to 15 bytes.
    let timestamp = vec![7; usize::from(data.take_u8() % 16)];
    let header = SpHeader::new_from_apid(u11::new(u16::from(data.take_u8())));
    let config = CreatorConfig {
        set_ccsds_len: true,
        has_checksum: checksum,
    };
    // Each arm builds one kind of packet, writes it and reads it back.
    match kind {
        0 => {
            // Space packet. The creator may refuse it only if it is too long, or empty without a
            // checksum.
            let checksum_type = checksum.then_some(spacepackets::ChecksumType::WithCrc16);
            let crc_len = if checksum { 2 } else { 0 };
            let fits = payload.len() + crc_len <= MAX_SPACE_PACKET_LEN - CCSDS_HEADER_LEN;
            let Ok(packet) =
                CcsdsPacketCreator::new(header, PacketType::Tm, &payload, checksum_type)
            else {
                assert!(!fits || (payload.is_empty() && !checksum));
                return;
            };
            let written = packet.to_vec();
            let read_back = CcsdsPacketReader::new(&written, checksum_type).unwrap();
            assert_eq!(read_back.raw_data().len(), written.len());
            if !payload.is_empty() {
                assert_eq!(read_back.user_data(), payload);
            }
        }
        1 => {
            // PUS C telecommand.
            let message_type_id = MessageTypeId::new(data.take_u8(), data.take_u8());
            let empty = tc::PusTcCreator::new_simple(header, message_type_id, &[], config).unwrap();
            let fits = empty.len_written() + payload.len() <= MAX_SPACE_PACKET_LEN;
            let Ok(packet) =
                tc::PusTcCreator::new_simple(header, message_type_id, &payload, config)
            else {
                assert!(!fits);
                return;
            };
            assert!(fits);
            let written = packet.to_vec().unwrap();
            let read_back =
                tc::PusTcReader::new_no_checksum_verification(&written, checksum).unwrap();
            assert_eq!(read_back, packet);
        }
        2 => {
            // PUS C telemetry with a timestamp of 0 to 15 bytes.
            let message_type_id = MessageTypeId::new(data.take_u8(), data.take_u8());
            let (msg_counter, dest_id) = (1, 2);
            let sec_header =
                tm::PusTmSecondaryHeader::new(message_type_id, msg_counter, dest_id, &timestamp);
            let empty = tm::PusTmCreator::new(header, sec_header, &[], config).unwrap();
            let fits = empty.len_written() + payload.len() <= MAX_SPACE_PACKET_LEN;
            let Ok(packet) = tm::PusTmCreator::new(header, sec_header, &payload, config) else {
                assert!(!fits);
                return;
            };
            assert!(fits);
            let written = packet.to_vec().unwrap();
            let config = tm::ReaderConfig {
                timestamp_len: timestamp.len(),
                has_checksum: checksum,
            };
            let read_back =
                tm::PusTmReader::new_no_checksum_verification(&written, config).unwrap();
            assert_eq!(read_back, packet);
        }
        3 => {
            // CFDP file data PDU, with or without segment metadata of 0 to 69 bytes.
            let header = pdu_header_from_input(&mut data);
            // Up to 69 bytes, so also more than the 63 bytes which segment metadata can have.
            let metadata_bytes = vec![3; usize::from(data.take_u8() % 70)];
            let metadata = if data.take_bool() {
                let state = RecordContinuationState::StartAndEnd;
                let Some(metadata) = SegmentMetadata::new(state, &metadata_bytes) else {
                    assert!(metadata_bytes.len() > 63);
                    return;
                };
                Some(metadata)
            } else {
                None
            };
            let offset = u64::from(data.take_u8());
            let empty = FileDataPdu::new(header, metadata, offset, &[]).unwrap();
            let fits = pdu_datafield_len(&empty) + payload.len() <= MAX_PDU_DATAFIELD_LEN;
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
            let names = vec![b'n'; usize::from(data.take_u8())];
            let (source, dest) = (Lv::new(&names).unwrap(), Lv::new(&timestamp).unwrap());
            let params = MetadataGenericParams::new(
                data.take_bool(),
                ChecksumType::NullChecksum,
                u64::from(data.take_u8()),
            );
            let header = pdu_header_from_input(&mut data);
            let empty = MetadataPduCreator::new_no_opts(header, params, source, dest);
            let fits = pdu_datafield_len(&empty) + payload.len() <= MAX_PDU_DATAFIELD_LEN;
            let Ok(pdu) = MetadataPduCreator::new(header, params, source, dest, &payload) else {
                assert!(!fits);
                return;
            };
            assert!(fits);
            let written = pdu.to_vec().unwrap();
            let read_back = MetadataPduReader::from_bytes(&written).unwrap();
            assert_eq!(read_back.src_file_name(), source);
            assert_eq!(read_back.dest_file_name(), dest);
            assert_eq!(read_back.options(), payload);
            assert_eq!(*read_back.metadata_params(), params);
        }
        5 => {
            // CFDP finished PDU with one filestore response per payload byte, with or without a
            // fault location.
            let name = vec![b'n'; usize::from(data.take_u8())];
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
            let fault_location = fault_location_from_input(&mut data);
            let header = pdu_header_from_input(&mut data);
            let create = |responses| {
                FinishedPduCreator::new(
                    header,
                    ConditionCode::FileSizeError,
                    DeliveryCode::Complete,
                    FileStatus::Retained,
                    responses,
                    fault_location,
                )
            };
            let responses_len = responses.len() * response.len_full();
            let fits =
                pdu_datafield_len(&create(&[]).unwrap()) + responses_len <= MAX_PDU_DATAFIELD_LEN;
            let Ok(pdu) = create(&responses) else {
                assert!(!fits);
                return;
            };
            assert!(fits);
            let written = pdu.to_vec().unwrap();
            let read_back = FinishedPduReader::from_bytes(&written).unwrap();
            assert_eq!(read_back.fs_responses_iter().count(), responses.len());
            assert_eq!(read_back.fault_location(), fault_location);
        }
        6 => {
            // CFDP NAK PDU with one segment request per payload byte, as 32 or 64 bit pairs, or
            // with none.
            let u32_pairs = vec![(1, 2); payload.len()];
            let u64_pairs = vec![(1, 2); payload.len()];
            // The segment requests, the same kind without any requests to get the length of the
            // rest, and the bytes per request.
            let (requests, no_requests, pair_len) = match data.take_u8() % 3 {
                0 => (None, None, 0),
                1 => (
                    Some(SegmentRequests::U32Pairs(&u32_pairs)),
                    Some(SegmentRequests::U32Pairs(&[])),
                    8,
                ),
                _ => (
                    Some(SegmentRequests::U64Pairs(&u64_pairs)),
                    Some(SegmentRequests::U64Pairs(&[])),
                    16,
                ),
            };
            let end_of_scope = file_size_from_input(&mut data);
            let header = pdu_header_from_input(&mut data);
            let Ok(empty) = NakPduCreator::new(header, 0, end_of_scope, no_requests) else {
                assert!(NakPduCreator::new(header, 0, end_of_scope, requests).is_err());
                return;
            };
            let requests_len = requests.as_ref().map_or(0, |_| payload.len() * pair_len);
            let fits = pdu_datafield_len(&empty) + requests_len <= MAX_PDU_DATAFIELD_LEN;
            let Ok(pdu) = NakPduCreator::new(header, 0, end_of_scope, requests) else {
                assert!(!fits);
                return;
            };
            assert!(fits);
            let written = pdu.to_vec().unwrap();
            let read_back = NakPduReader::from_bytes(&written).unwrap();
            assert_eq!(read_back.end_of_scope(), end_of_scope);
            assert_eq!(read_back.num_segment_reqs(), pdu.num_segment_reqs());
        }
        7 => {
            // CFDP EOF PDU, with or without a fault location.
            let file_size = file_size_from_input(&mut data);
            let fault_location = fault_location_from_input(&mut data);
            let condition_code = ConditionCode::FileSizeError;
            let file_checksum = 7;
            let header = pdu_header_from_input(&mut data);
            let fits = header.common_pdu_conf().file_flag == LargeFileFlag::Large
                || file_size <= u64::from(u32::MAX);
            let pdu = match EofPdu::new_generic(
                header,
                condition_code,
                file_checksum,
                file_size,
                fault_location,
            ) {
                Ok(pdu) => {
                    assert!(fits);
                    pdu
                }
                Err(_) => {
                    assert!(!fits);
                    EofPdu::new_large_file_size(
                        header,
                        condition_code,
                        file_checksum,
                        file_size,
                        fault_location,
                    )
                }
            };
            let written = pdu.to_vec().unwrap();
            assert_eq!(EofPdu::from_bytes(&written).unwrap(), pdu);
        }
        8 => {
            // USLP transfer frame, with or without an operational control field.
            let mut header = PrimaryHeader::new(
                u16::from_be_bytes(data.take_bytes()),
                SourceOrDestField::Dest,
                u6::masked_new(data.take_u8()),
                u4::masked_new(data.take_u8()),
                0,
            );
            let frame_count = u64::from_be_bytes(data.take_bytes());
            let count_len = u3::masked_new(data.take_u8());
            let _ = header.set_vc_frame_count(count_len, frame_count);
            let data_field_header = TransferFrameDataFieldHeader::new(
                ConstructionRule::NoSegmentation,
                UslpProtocolId::UserDefinedOctetStream,
                None,
            )
            .unwrap();
            let control = data.take_bool().then_some(0x0102_0304);
            let create = |data| {
                TransferFrameCreator::new(header, data_field_header, data, control, checksum)
            };
            let empty = create(&[]).unwrap();
            let fits = empty.len_written() + payload.len() <= MAX_FRAME_LEN;
            let Ok(frame) = create(&payload) else {
                assert!(!fits);
                return;
            };
            assert!(fits);
            let written = frame.to_vec();
            let read_back = TransferFrameReader::from_bytes(&written, checksum).unwrap();
            assert_eq!(read_back.data(), payload);
            assert_eq!(read_back.operational_control_field(), control);
            assert_eq!(
                read_back.primary_header().vc_frame_count(),
                header.vc_frame_count()
            );
        }
        9 => {
            // Encapsulation packet.
            let protocol_id = encap_protocol_id_from_input(&mut data);
            let len_of_len = LengthOfLength::new_with_raw_value(u2::new(data.take_u8() % 4));
            check_encap_header_with_fixed_size(protocol_id, len_of_len, payload.len());
            // The payload always fits a four octet length field, so the creator may only refuse an
            // empty non-idle packet.
            let Ok(packet) = EncapsulationPacketCreator::new(protocol_id, &payload) else {
                assert!(payload.is_empty() && protocol_id != EncapsulationProtocolId::Idle);
                return;
            };
            let written = packet.to_vec();
            assert_eq!(written.len(), packet.packet_len());
            let read_back = EncapsulationPacketReader::new(&written).unwrap();
            assert_eq!(read_back.header(), packet.header());
            assert_eq!(read_back.data(), payload);
        }
        _ => unreachable!(),
    }
}
