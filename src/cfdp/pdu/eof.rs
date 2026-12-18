//! # End-of-File (EOF) PDU packet implementation.
use crate::ByteConversionError;
use crate::cfdp::pdu::{
    FileDirectiveType, FileSizeTooLargeError, PduError, PduHeader, add_pdu_crc,
    generic_length_checks_pdu_deserialization, read_fss_field, write_fss_field,
};
use crate::cfdp::tlv::EntityIdTlv;
use crate::cfdp::{ConditionCode, CrcFlag, Direction, LargeFileFlag};
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::{CfdpPdu, WritablePduPacket};

/// Finished PDU abstraction.
///
/// For more information, refer to CFDP chapter 5.2.2.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct EofPdu {
    pdu_header: PduHeader,
    condition_code: ConditionCode,
    file_checksum: u32,
    file_size: u64,
    fault_location: Option<EntityIdTlv>,
}

impl EofPdu {
    /// Constructor. The file size fits into the file size field for both file flags.
    pub fn new(
        pdu_header: PduHeader,
        condition_code: ConditionCode,
        file_checksum: u32,
        file_size: u32,
        fault_location: Option<EntityIdTlv>,
    ) -> Self {
        Self::new_unchecked(
            pdu_header,
            condition_code,
            file_checksum,
            file_size.into(),
            fault_location,
        )
    }

    /// Constructor for a file size larger than 4 bytes. It sets the large file flag of the PDU
    /// header.
    pub fn new_large_file_size(
        mut pdu_header: PduHeader,
        condition_code: ConditionCode,
        file_checksum: u32,
        file_size: u64,
        fault_location: Option<EntityIdTlv>,
    ) -> Self {
        pdu_header.pdu_conf.file_flag = LargeFileFlag::Large;
        Self::new_unchecked(
            pdu_header,
            condition_code,
            file_checksum,
            file_size,
            fault_location,
        )
    }

    /// Constructor for no error EOF PDUs.
    pub fn new_no_error(pdu_header: PduHeader, file_checksum: u32, file_size: u32) -> Self {
        Self::new(
            pdu_header,
            ConditionCode::NoError,
            file_checksum,
            file_size,
            None,
        )
    }

    /// Constructor which keeps the file flag of the PDU header. The file size must fit into 4
    /// bytes for the normal file flag.
    pub fn new_generic(
        pdu_header: PduHeader,
        condition_code: ConditionCode,
        file_checksum: u32,
        file_size: u64,
        fault_location: Option<EntityIdTlv>,
    ) -> Result<Self, FileSizeTooLargeError> {
        if pdu_header.pdu_conf.file_flag == LargeFileFlag::Normal && file_size > u64::from(u32::MAX)
        {
            return Err(FileSizeTooLargeError(file_size));
        }
        Ok(Self::new_unchecked(
            pdu_header,
            condition_code,
            file_checksum,
            file_size,
            fault_location,
        ))
    }

    fn new_unchecked(
        mut pdu_header: PduHeader,
        condition_code: ConditionCode,
        file_checksum: u32,
        file_size: u64,
        fault_location: Option<EntityIdTlv>,
    ) -> Self {
        // Force correct direction flag.
        pdu_header.pdu_conf.direction = Direction::TowardsReceiver;
        let mut eof_pdu = Self {
            pdu_header,
            condition_code,
            file_checksum,
            file_size,
            fault_location,
        };
        eof_pdu.pdu_header.pdu_datafield_len = eof_pdu.calc_pdu_datafield_len() as u16;
        eof_pdu
    }

    /// PDU header.
    #[inline]
    pub fn pdu_header(&self) -> &PduHeader {
        &self.pdu_header
    }

    /// Condition code.
    #[inline]
    pub fn condition_code(&self) -> ConditionCode {
        self.condition_code
    }

    /// File checksum.
    #[inline]
    pub fn file_checksum(&self) -> u32 {
        self.file_checksum
    }

    /// File size.
    #[inline]
    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    fn calc_pdu_datafield_len(&self) -> usize {
        // One directive type octet, 4 bits condition code, 4 spare bits.
        let mut len = 2 + core::mem::size_of::<u32>() + 4;
        if self.pdu_header.pdu_conf.file_flag == LargeFileFlag::Large {
            len += 4;
        }
        if let Some(fault_location) = self.fault_location {
            len += fault_location.len_full();
        }
        if self.crc_flag() == CrcFlag::WithCrc {
            len += 2;
        }
        len
    }

    /// Construct [Self] from the provided byte slice.
    pub fn from_bytes(buf: &[u8]) -> Result<EofPdu, PduError> {
        let (pdu_header, mut current_idx) = PduHeader::from_bytes(buf)?;
        let full_len_without_crc = pdu_header.verify_length_and_checksum(buf)?;
        let is_large_file = pdu_header.pdu_conf.file_flag == LargeFileFlag::Large;
        let mut min_expected_len = current_idx + 2 + 4 + 4;
        if is_large_file {
            min_expected_len += 4;
        }
        generic_length_checks_pdu_deserialization(buf, min_expected_len, full_len_without_crc)?;
        let directive_type = FileDirectiveType::try_from(buf[current_idx]).map_err(|_| {
            PduError::InvalidDirectiveType {
                found: buf[current_idx],
                expected: Some(FileDirectiveType::Eof),
            }
        })?;
        if directive_type != FileDirectiveType::Eof {
            return Err(PduError::WrongDirectiveType {
                found: directive_type,
                expected: FileDirectiveType::Eof,
            });
        }
        current_idx += 1;
        let condition_code = ConditionCode::try_from((buf[current_idx] >> 4) & 0b1111)
            .map_err(|_| PduError::InvalidConditionCode((buf[current_idx] >> 4) & 0b1111))?;
        current_idx += 1;
        let file_checksum =
            u32::from_be_bytes(buf[current_idx..current_idx + 4].try_into().unwrap());
        current_idx += 4;
        let (fss_field_len, file_size) =
            read_fss_field(pdu_header.pdu_conf.file_flag, &buf[current_idx..]);
        current_idx += fss_field_len;
        let mut fault_location = None;
        if condition_code != ConditionCode::NoError && current_idx < full_len_without_crc {
            fault_location = Some(EntityIdTlv::from_bytes(
                &buf[current_idx..full_len_without_crc],
            )?);
        }
        let mut eof_pdu = Self {
            pdu_header,
            condition_code,
            file_checksum,
            file_size,
            fault_location,
        };
        // Bytes behind the known fields are not kept, so they do not count for the length.
        eof_pdu.pdu_header.pdu_datafield_len = eof_pdu.calc_pdu_datafield_len() as u16;
        Ok(eof_pdu)
    }

    /// Write [Self] to the provided buffer and returns the written size.
    pub fn write_to_slice(&self, buf: &mut [u8]) -> Result<usize, PduError> {
        let expected_len = self.len_written();
        if buf.len() < expected_len {
            return Err(ByteConversionError::ToSliceTooSmall {
                found: buf.len(),
                expected: expected_len,
            }
            .into());
        }
        let mut current_idx = self.pdu_header.write_to_slice(buf)?;
        buf[current_idx] = FileDirectiveType::Eof as u8;
        current_idx += 1;
        buf[current_idx] = (self.condition_code as u8) << 4;
        current_idx += 1;
        buf[current_idx..current_idx + 4].copy_from_slice(&self.file_checksum.to_be_bytes());
        current_idx += 4;
        current_idx += write_fss_field(
            self.pdu_header.pdu_conf.file_flag,
            self.file_size,
            &mut buf[current_idx..],
        )?;
        if let Some(fault_location) = self.fault_location {
            current_idx += fault_location.write_to_slice(&mut buf[current_idx..])?;
        }
        if self.crc_flag() == CrcFlag::WithCrc {
            current_idx = add_pdu_crc(buf, current_idx);
        }
        Ok(current_idx)
    }

    /// Deprecated alias for [Self::write_to_slice].
    #[deprecated(since = "0.19.0", note = "use write_to_slice instead")]
    pub fn write_to_bytes(&self, buf: &mut [u8]) -> Result<usize, PduError> {
        self.write_to_slice(buf)
    }

    /// Length of the written PDU in bytes.
    pub fn len_written(&self) -> usize {
        self.pdu_header.header_len() + self.calc_pdu_datafield_len()
    }

    /// Write the PDU to an owned [alloc::vec::Vec].
    #[cfg(feature = "alloc")]
    pub fn to_vec(&self) -> Result<alloc::vec::Vec<u8>, PduError> {
        WritablePduPacket::to_vec(self)
    }
}

impl CfdpPdu for EofPdu {
    #[inline]
    fn pdu_header(&self) -> &PduHeader {
        self.pdu_header()
    }

    #[inline]
    fn file_directive_type(&self) -> Option<FileDirectiveType> {
        Some(FileDirectiveType::Eof)
    }
}

impl WritablePduPacket for EofPdu {
    fn write_to_slice(&self, buf: &mut [u8]) -> Result<usize, PduError> {
        self.write_to_slice(buf)
    }

    fn len_written(&self) -> usize {
        self.len_written()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfdp::pdu::tests::{
        TEST_DEST_ID, TEST_SEQ_NUM, TEST_SRC_ID, common_pdu_conf, verify_raw_header,
    };
    use crate::cfdp::pdu::{FileDirectiveType, PduHeader};
    use crate::cfdp::{ConditionCode, CrcFlag, LargeFileFlag, PduType, TransmissionMode};
    #[cfg(feature = "serde")]
    use crate::tests::generic_serde_test;
    use crate::util::UnsignedByteFieldU16;

    fn verify_state_no_error_no_crc(eof_pdu: &EofPdu, file_flag: LargeFileFlag) {
        verify_state(eof_pdu, CrcFlag::NoCrc, file_flag, ConditionCode::NoError);
    }

    fn verify_state(
        eof_pdu: &EofPdu,
        crc_flag: CrcFlag,
        file_flag: LargeFileFlag,
        cond_code: ConditionCode,
    ) {
        assert_eq!(eof_pdu.file_checksum(), 0x01020304);
        assert_eq!(eof_pdu.file_size(), 12);
        assert_eq!(eof_pdu.condition_code(), cond_code);

        assert_eq!(eof_pdu.crc_flag(), crc_flag);
        assert_eq!(eof_pdu.file_flag(), file_flag);
        assert_eq!(eof_pdu.pdu_type(), PduType::FileDirective);
        assert_eq!(eof_pdu.file_directive_type(), Some(FileDirectiveType::Eof));
        assert_eq!(eof_pdu.transmission_mode(), TransmissionMode::Acknowledged);
        assert_eq!(eof_pdu.direction(), Direction::TowardsReceiver);
        assert_eq!(eof_pdu.source_id(), TEST_SRC_ID.into());
        assert_eq!(eof_pdu.dest_id(), TEST_DEST_ID.into());
        assert_eq!(eof_pdu.transaction_seq_num(), TEST_SEQ_NUM.into());
    }

    #[test]
    fn test_basic() {
        let pdu_conf = common_pdu_conf(CrcFlag::NoCrc, LargeFileFlag::Normal);
        let pdu_header = PduHeader::new_for_file_directive(pdu_conf, 0);
        let eof_pdu = EofPdu::new_no_error(pdu_header, 0x01020304, 12);
        assert_eq!(eof_pdu.len_written(), pdu_header.header_len() + 2 + 4 + 4);
        verify_state_no_error_no_crc(&eof_pdu, LargeFileFlag::Normal);
    }

    #[test]
    fn test_serialization() {
        let pdu_conf = common_pdu_conf(CrcFlag::NoCrc, LargeFileFlag::Normal);
        let pdu_header = PduHeader::new_for_file_directive(pdu_conf, 0);
        let eof_pdu = EofPdu::new_no_error(pdu_header, 0x01020304, 12);
        let mut buf: [u8; 64] = [0; 64];
        let res = eof_pdu.write_to_slice(&mut buf);
        assert!(res.is_ok());
        let written = res.unwrap();
        assert_eq!(written, eof_pdu.len_written());
        verify_raw_header(eof_pdu.pdu_header(), &buf);
        let mut current_idx = eof_pdu.pdu_header().header_len();
        buf[current_idx] = FileDirectiveType::Eof as u8;
        current_idx += 1;
        assert_eq!(
            (buf[current_idx] >> 4) & 0b1111,
            ConditionCode::NoError as u8
        );
        current_idx += 1;
        assert_eq!(
            u32::from_be_bytes(buf[current_idx..current_idx + 4].try_into().unwrap()),
            0x01020304
        );
        current_idx += 4;
        assert_eq!(
            u32::from_be_bytes(buf[current_idx..current_idx + 4].try_into().unwrap()),
            12
        );
        current_idx += 4;
        assert_eq!(current_idx, written);
    }

    #[test]
    fn test_deserialization() {
        let pdu_conf = common_pdu_conf(CrcFlag::NoCrc, LargeFileFlag::Normal);
        let pdu_header = PduHeader::new_for_file_directive(pdu_conf, 0);
        let eof_pdu = EofPdu::new_no_error(pdu_header, 0x01020304, 12);
        let mut buf: [u8; 64] = [0; 64];
        eof_pdu.write_to_slice(&mut buf).unwrap();
        let eof_read_back = EofPdu::from_bytes(&buf);
        if let Err(e) = eof_read_back {
            panic!("deserialization failed with: {e}")
        }
        let eof_read_back = eof_read_back.unwrap();
        assert_eq!(eof_read_back, eof_pdu);
    }

    #[test]
    fn test_write_to_vec() {
        let pdu_conf = common_pdu_conf(CrcFlag::NoCrc, LargeFileFlag::Normal);
        let pdu_header = PduHeader::new_for_file_directive(pdu_conf, 0);
        let eof_pdu = EofPdu::new_no_error(pdu_header, 0x01020304, 12);
        let mut buf: [u8; 64] = [0; 64];
        let written = eof_pdu.write_to_slice(&mut buf).unwrap();
        let pdu_vec = eof_pdu.to_vec().unwrap();
        assert_eq!(buf[0..written], pdu_vec);
    }

    #[test]
    fn test_with_crc() {
        let pdu_conf = common_pdu_conf(CrcFlag::WithCrc, LargeFileFlag::Normal);
        let pdu_header = PduHeader::new_for_file_directive(pdu_conf, 0);
        let eof_pdu = EofPdu::new_no_error(pdu_header, 0x01020304, 12);
        let mut buf: [u8; 64] = [0; 64];
        let written = eof_pdu.write_to_slice(&mut buf).unwrap();
        assert_eq!(written, eof_pdu.len_written());
        let eof_from_raw = EofPdu::from_bytes(&buf).expect("creating EOF PDU failed");
        assert_eq!(eof_from_raw, eof_pdu);
        buf[written - 1] -= 1;
        let crc: u16 = ((buf[written - 2] as u16) << 8) | buf[written - 1] as u16;
        let error = EofPdu::from_bytes(&buf).unwrap_err();
        if let PduError::Checksum(e) = error {
            assert_eq!(e, crc);
        } else {
            panic!("expected crc error");
        }
    }

    #[test]
    fn test_with_large_file_flag() {
        let pdu_conf = common_pdu_conf(CrcFlag::NoCrc, LargeFileFlag::Large);
        let pdu_header = PduHeader::new_for_file_directive(pdu_conf, 0);
        let eof_pdu = EofPdu::new_no_error(pdu_header, 0x01020304, 12);
        verify_state_no_error_no_crc(&eof_pdu, LargeFileFlag::Large);
        assert_eq!(eof_pdu.len_written(), pdu_header.header_len() + 2 + 8 + 4);
    }

    #[test]
    #[cfg(feature = "serde")]
    fn test_eof_serde() {
        let pdu_conf = common_pdu_conf(CrcFlag::NoCrc, LargeFileFlag::Normal);
        let pdu_header = PduHeader::new_for_file_directive(pdu_conf, 0);
        let eof_pdu = EofPdu::new_no_error(pdu_header, 0x01020304, 12);
        generic_serde_test(eof_pdu);
    }

    fn generic_test_with_fault_location_and_error(crc: CrcFlag) {
        let pdu_conf = common_pdu_conf(crc, LargeFileFlag::Normal);
        let pdu_header = PduHeader::new_for_file_directive(pdu_conf, 0);
        let eof_pdu = EofPdu::new(
            pdu_header,
            ConditionCode::FileChecksumFailure,
            0x01020304,
            12,
            Some(EntityIdTlv::new(UnsignedByteFieldU16::new(5).into())),
        );
        let mut expected_len = pdu_header.header_len() + 2 + 4 + 4 + 4;
        if crc == CrcFlag::WithCrc {
            expected_len += 2;
        }
        // Entity ID TLV increaes length by 4.
        assert_eq!(eof_pdu.len_written(), expected_len);
        verify_state(
            &eof_pdu,
            crc,
            LargeFileFlag::Normal,
            ConditionCode::FileChecksumFailure,
        );
        let eof_vec = eof_pdu.to_vec().unwrap();
        let eof_read_back = EofPdu::from_bytes(&eof_vec);
        if let Err(e) = eof_read_back {
            panic!("deserialization failed with: {e}")
        }
        let eof_read_back = eof_read_back.unwrap();
        assert_eq!(eof_read_back, eof_pdu);
        assert!(eof_read_back.fault_location.is_some());
        assert_eq!(eof_read_back.fault_location.unwrap().entity_id().value(), 5);
        assert_eq!(eof_read_back.fault_location.unwrap().entity_id().size(), 2);
    }

    #[test]
    fn test_with_fault_location_and_error() {
        generic_test_with_fault_location_and_error(CrcFlag::NoCrc);
    }

    #[test]
    fn test_with_fault_location_and_error_and_crc() {
        generic_test_with_fault_location_and_error(CrcFlag::WithCrc);
    }

    #[test]
    fn eof_without_a_checksum_too_small() {
        let eof_raw_without_cksum = &[0x20, 0, 3, 0, 1, 0, 2, 4, 0, 0];
        let maybe_eof = EofPdu::from_bytes(eof_raw_without_cksum);
        assert!(maybe_eof.is_err());
        assert_eq!(
            maybe_eof.unwrap_err(),
            PduError::ByteConversion(ByteConversionError::FromSliceTooSmall {
                found: 10,
                expected: 17
            })
        );
    }

    #[test]
    fn eof_without_file_size_too_small() {
        let eof_without_file_size = &[0x20, 0, 7, 0, 1, 0, 2, 4, 0, 0, 0, 0, 0, 0];
        let maybe_eof = EofPdu::from_bytes(eof_without_file_size);
        assert!(maybe_eof.is_err());
        assert_eq!(
            maybe_eof.unwrap_err(),
            PduError::ByteConversion(ByteConversionError::FromSliceTooSmall {
                found: 14,
                expected: 17
            })
        );
    }

    #[test]
    fn eof_entity_id_tlv_too_small() {
        let eof_with_truncated_tlv = &[
            0x20, 0, 12, 0, 1, 0, 2, 4, 0xF0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 8,
        ];
        assert!(EofPdu::from_bytes(eof_with_truncated_tlv).is_err());
    }

    #[test]
    fn eof_entity_id_tlv_value_in_trailing_bytes() {
        let eof_with_tlv_value_outside_pdu = &[
            0x20, 0, 12, 0, 1, 0, 2, 4, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 6, 1, 5,
        ];
        assert_eq!(
            EofPdu::from_bytes(eof_with_tlv_value_outside_pdu).unwrap_err(),
            PduError::TlvLv(crate::cfdp::TlvLvError::ByteConversion(
                ByteConversionError::FromSliceTooSmall {
                    found: 2,
                    expected: 3
                }
            ))
        );
    }

    #[test]
    fn test_read_with_bytes_behind_the_fields_and_write_again() {
        // The data field states 12 bytes: 9 bytes of fields and 3 more.
        let buf = [0x20, 0, 12, 0, 1, 0, 2, 4, 0, 1, 2, 3, 4, 0, 0, 0, 9, 0, 0];
        let eof = EofPdu::from_bytes(&buf).unwrap();
        assert_eq!(EofPdu::from_bytes(&eof.to_vec().unwrap()), Ok(eof));
    }

    #[test]
    fn test_large_file_size() {
        let normal = PduHeader::new_for_file_directive(
            common_pdu_conf(CrcFlag::NoCrc, LargeFileFlag::Normal),
            0,
        );
        let file_size = u64::from(u32::MAX) + 1;
        let eof_pdu =
            EofPdu::new_large_file_size(normal, ConditionCode::NoError, 0, file_size, None);
        assert_eq!(eof_pdu.file_flag(), LargeFileFlag::Large);
        let read_back = EofPdu::from_bytes(&eof_pdu.to_vec().unwrap()).unwrap();
        assert_eq!(read_back.file_size(), file_size);
        assert_eq!(read_back, eof_pdu);
    }

    #[test]
    fn test_normal_file_size_keeps_large_file_flag() {
        let large = PduHeader::new_for_file_directive(
            common_pdu_conf(CrcFlag::NoCrc, LargeFileFlag::Large),
            0,
        );
        let eof_pdu = EofPdu::new_no_error(large, 0, u32::MAX);
        assert_eq!(eof_pdu.file_flag(), LargeFileFlag::Large);
        let read_back = EofPdu::from_bytes(&eof_pdu.to_vec().unwrap()).unwrap();
        assert_eq!(read_back, eof_pdu);
    }

    #[test]
    fn test_generic_ctor_checks_file_size() {
        let normal = PduHeader::new_for_file_directive(
            common_pdu_conf(CrcFlag::NoCrc, LargeFileFlag::Normal),
            0,
        );
        let large = PduHeader::new_for_file_directive(
            common_pdu_conf(CrcFlag::NoCrc, LargeFileFlag::Large),
            0,
        );
        let max = u64::from(u32::MAX);
        let new = |header, file_size| {
            EofPdu::new_generic(header, ConditionCode::NoError, 0, file_size, None)
        };
        let eof_pdu = new(normal, max).unwrap();
        assert_eq!(eof_pdu.file_flag(), LargeFileFlag::Normal);
        assert_eq!(
            EofPdu::from_bytes(&eof_pdu.to_vec().unwrap()).unwrap(),
            eof_pdu
        );
        assert_eq!(
            new(normal, max + 1).unwrap_err(),
            FileSizeTooLargeError(max + 1)
        );
        let eof_pdu = new(large, max + 1).unwrap();
        assert_eq!(
            EofPdu::from_bytes(&eof_pdu.to_vec().unwrap()).unwrap(),
            eof_pdu
        );
    }
}
