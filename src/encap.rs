//! Encapsulation Packet Protocol (EPP) support according to
//! [CCSDS 133.1-B-3](https://ccsds.org/publications/bluebooks/entry/3268/).
//!
//! The header size depends on the length of length (LoL) field:
//!
//! | LoL  | Header size | Fields after the first octet                                  |
//! |------|-------------|---------------------------------------------------------------|
//! | 0b00 | 1 octet     | None, used for one octet idle packets                         |
//! | 0b01 | 2 octets    | Packet length (1 octet)                                       |
//! | 0b10 | 4 octets    | User defined (4 bits), EPI extension (4 bits), length (2)     |
//! | 0b11 | 8 octets    | User defined, EPI extension, CCSDS defined (2), length (4)    |
//!
//! The packet length always includes the header.
use arbitrary_int::{prelude::*, u2, u3, u4};

use crate::ByteConversionError;

/// Packet version number of encapsulation packets.
pub const ENCAPSULATION_PACKET_VERSION: u3 = u3::new(0b111);

/// Encapsulation protocol ID (EPI).
///
/// See the [SANA registry](https://sanaregistry.org/r/protocol_id/).
#[derive(Debug, PartialEq, Eq, num_enum::TryFromPrimitive, num_enum::IntoPrimitive)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[bitbybit::bitenum(u3, exhaustive = false)]
#[repr(u8)]
#[non_exhaustive]
pub enum EncapsulationProtocolId {
    /// Encapsulation idle packet.
    Idle = 0b000,
    /// Licklider Transmission Protocol.
    Ltp = 0b001,
    /// Internet Protocol Extension.
    Ipe = 0b010,
    /// CCSDS File Delivery Protocol.
    Cfdp = 0b011,
    /// Bundle Protocol.
    Bundle = 0b100,
    /// The actual protocol is specified by the EPI extension field.
    Extended = 0b110,
    /// Mission specific or private use.
    MissionSpecificOrPrivate = 0b111,
}

/// Length of length field values.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[bitbybit::bitenum(u2, exhaustive = true)]
pub enum LengthOfLength {
    /// One octet header without a length field.
    Zero = 0b00,
    /// One octet length field.
    One = 0b01,
    /// Two octet length field.
    Two = 0b10,
    /// Four octet length field.
    Four = 0b11,
}

impl LengthOfLength {
    /// Header length in octets for this LoL value.
    pub const fn header_len(&self) -> usize {
        match self {
            LengthOfLength::Zero => 1,
            LengthOfLength::One => 2,
            LengthOfLength::Two => 4,
            LengthOfLength::Four => 8,
        }
    }
}

/// Header fields which depend on the [LengthOfLength].
///
/// Modelled as an enum so that invalid field combinations can not be represented.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum FieldsForLength {
    /// One octet packet. Only valid for idle packets.
    None,
    /// One octet packet length field.
    One {
        /// Total packet length including the header.
        packet_len: u8,
    },
    /// Two octet packet length field.
    Two {
        /// User defined field.
        user_defined: u4,
        /// Protocol ID extension.
        epi_ext: u4,
        /// Total packet length including the header.
        packet_len: u16,
    },
    /// Four octet packet length field.
    Four {
        /// User defined field.
        user_defined: u4,
        /// Protocol ID extension.
        epi_ext: u4,
        /// CCSDS defined field.
        ccsds_defined: u16,
        /// Total packet length including the header.
        packet_len: u32,
    },
}

impl FieldsForLength {
    /// The [LengthOfLength] value for these fields.
    pub const fn len_of_len(&self) -> LengthOfLength {
        match self {
            FieldsForLength::None => LengthOfLength::Zero,
            FieldsForLength::One { .. } => LengthOfLength::One,
            FieldsForLength::Two { .. } => LengthOfLength::Two,
            FieldsForLength::Four { .. } => LengthOfLength::Four,
        }
    }
}

/// Header field combinations forbidden by the standard.
#[derive(Debug, Copy, Clone, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum InvalidHeaderError {
    /// A one octet header must have the idle protocol ID (4.1.2.4.4).
    #[error("one octet header with non-idle protocol ID {0}")]
    OneOctetHeaderNotIdle(u8),
    /// The EPI extension must be zero unless the EPI is [EncapsulationProtocolId::Extended]
    /// (4.1.2.6.3).
    #[error("EPI extension {epi_ext} set for protocol ID {epi}")]
    EpiExtensionNotZero {
        /// Protocol ID.
        epi: u8,
        /// EPI extension.
        epi_ext: u8,
    },
    /// The packet length includes the header (4.1.2.8.2).
    #[error("packet length {packet_len} smaller than header length {header_len}")]
    PacketLenTooSmall {
        /// Packet length field value.
        packet_len: usize,
        /// Header length.
        header_len: usize,
    },
    /// A packet without data must have the idle protocol ID (4.1.3.1.5).
    #[error("packet without data with non-idle protocol ID {0}")]
    EmptyPacketNotIdle(u8),
    /// The packet length does not fit into the length field.
    #[error("packet data length {0} too large")]
    DataTooLarge(usize),
}

/// Encapsulation packet reading errors.
#[derive(Debug, Copy, Clone, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum EncapsulationError {
    /// Byte conversion error.
    #[error("byte conversion error: {0}")]
    ByteConversion(#[from] ByteConversionError),
    /// Packet version number is not 0b111.
    #[error("invalid packet version number: {0}")]
    InvalidVersion(u8),
    /// Invalid header field combination.
    #[error("invalid header: {0}")]
    InvalidHeader(#[from] InvalidHeaderError),
}

/// Encapsulation packet primary header.
///
/// The fields are only accessible through [Self::new], which enforces the field rules of the
/// standard.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct EncapsulationHeader {
    epi: u3,
    fields: FieldsForLength,
}

impl EncapsulationHeader {
    /// One octet idle packet header.
    pub const IDLE_ONE_OCTET: Self = Self {
        epi: u3::new(EncapsulationProtocolId::Idle as u8),
        fields: FieldsForLength::None,
    };

    /// Creates a header from a raw protocol ID.
    ///
    /// The protocol ID is raw because the SANA registry may be extended.
    pub const fn new(epi: u3, fields: FieldsForLength) -> Result<Self, InvalidHeaderError> {
        let header = Self { epi, fields };
        let is_idle = epi.value() == EncapsulationProtocolId::Idle as u8;
        if matches!(fields, FieldsForLength::None) && !is_idle {
            return Err(InvalidHeaderError::OneOctetHeaderNotIdle(epi.value()));
        }
        if let Some(epi_ext) = header.epi_ext()
            && epi_ext.value() != 0
            && epi.value() != EncapsulationProtocolId::Extended as u8
        {
            return Err(InvalidHeaderError::EpiExtensionNotZero {
                epi: epi.value(),
                epi_ext: epi_ext.value(),
            });
        }
        if header.packet_len() < header.header_len() {
            return Err(InvalidHeaderError::PacketLenTooSmall {
                packet_len: header.packet_len(),
                header_len: header.header_len(),
            });
        }
        if header.data_len() == 0 && !is_idle {
            return Err(InvalidHeaderError::EmptyPacketNotIdle(epi.value()));
        }
        Ok(header)
    }

    /// Creates a header with the smallest possible header size for the given data length.
    ///
    /// The user defined and EPI extension fields are set to zero if they are present.
    pub fn new_with_data_len(
        epi: EncapsulationProtocolId,
        data_len: usize,
    ) -> Result<Self, InvalidHeaderError> {
        let len_of_len = if data_len <= u8::MAX as usize - 2 {
            LengthOfLength::One
        } else if data_len <= u16::MAX as usize - 4 {
            LengthOfLength::Two
        } else {
            LengthOfLength::Four
        };
        Self::new_with_len_of_len(epi, len_of_len, data_len)
    }

    /// Creates a header with a fixed header size for the given data length.
    ///
    /// Useful if the receiver only supports one header size. The user defined, EPI extension and
    /// CCSDS defined fields are set to zero if they are present.
    pub fn new_with_len_of_len(
        epi: EncapsulationProtocolId,
        len_of_len: LengthOfLength,
        data_len: usize,
    ) -> Result<Self, InvalidHeaderError> {
        let too_large = InvalidHeaderError::DataTooLarge(data_len);
        let packet_len = data_len
            .checked_add(len_of_len.header_len())
            .ok_or(too_large)?;
        let fields = match len_of_len {
            LengthOfLength::Zero if data_len > 0 => return Err(too_large),
            LengthOfLength::Zero => FieldsForLength::None,
            LengthOfLength::One => FieldsForLength::One {
                packet_len: packet_len.try_into().map_err(|_| too_large)?,
            },
            LengthOfLength::Two => FieldsForLength::Two {
                user_defined: u4::ZERO,
                epi_ext: u4::ZERO,
                packet_len: packet_len.try_into().map_err(|_| too_large)?,
            },
            LengthOfLength::Four => FieldsForLength::Four {
                user_defined: u4::ZERO,
                epi_ext: u4::ZERO,
                ccsds_defined: 0,
                packet_len: packet_len.try_into().map_err(|_| too_large)?,
            },
        };
        Self::new(u3::new(epi as u8), fields)
    }

    /// Raw protocol ID.
    #[inline]
    pub const fn epi(&self) -> u3 {
        self.epi
    }

    /// Protocol ID as an enum. Returns the raw value if it is not a known protocol ID.
    pub fn protocol_id(&self) -> Result<EncapsulationProtocolId, u3> {
        EncapsulationProtocolId::new_with_raw_value(self.epi)
    }

    /// Fields depending on the length of length value.
    #[inline]
    pub const fn fields(&self) -> &FieldsForLength {
        &self.fields
    }

    /// EPI extension, if present.
    pub const fn epi_ext(&self) -> Option<u4> {
        match self.fields {
            FieldsForLength::Two { epi_ext, .. } | FieldsForLength::Four { epi_ext, .. } => {
                Some(epi_ext)
            }
            _ => None,
        }
    }

    /// Length of length field.
    #[inline]
    pub const fn len_of_len(&self) -> LengthOfLength {
        self.fields.len_of_len()
    }

    /// Header length in octets.
    #[inline]
    pub const fn header_len(&self) -> usize {
        self.len_of_len().header_len()
    }

    /// Total packet length including the header.
    pub const fn packet_len(&self) -> usize {
        match self.fields {
            FieldsForLength::None => 1,
            FieldsForLength::One { packet_len } => packet_len as usize,
            FieldsForLength::Two { packet_len, .. } => packet_len as usize,
            FieldsForLength::Four { packet_len, .. } => packet_len as usize,
        }
    }

    /// Length of the encapsulated data field.
    pub const fn data_len(&self) -> usize {
        // Saturating because [Self::new] uses this before checking the packet length.
        self.packet_len().saturating_sub(self.header_len())
    }

    /// Writes the header to the buffer and returns the number of written bytes.
    pub fn write_to_bytes(&self, buf: &mut [u8]) -> Result<usize, ByteConversionError> {
        let header_len = self.header_len();
        if buf.len() < header_len {
            return Err(ByteConversionError::ToSliceTooSmall {
                found: buf.len(),
                expected: header_len,
            });
        }
        buf[0] = (ENCAPSULATION_PACKET_VERSION.as_u8() << 5)
            | (self.epi.as_u8() << 2)
            | self.len_of_len().raw_value().as_u8();
        match self.fields {
            FieldsForLength::None => (),
            FieldsForLength::One { packet_len } => buf[1] = packet_len,
            FieldsForLength::Two {
                user_defined,
                epi_ext,
                packet_len,
            } => {
                buf[1] = (user_defined.as_u8() << 4) | epi_ext.as_u8();
                buf[2..4].copy_from_slice(&packet_len.to_be_bytes());
            }
            FieldsForLength::Four {
                user_defined,
                epi_ext,
                ccsds_defined,
                packet_len,
            } => {
                buf[1] = (user_defined.as_u8() << 4) | epi_ext.as_u8();
                buf[2..4].copy_from_slice(&ccsds_defined.to_be_bytes());
                buf[4..8].copy_from_slice(&packet_len.to_be_bytes());
            }
        }
        Ok(header_len)
    }

    /// Reads the header from the buffer.
    ///
    /// Only the header is checked against the buffer length, the packet data might be truncated.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, EncapsulationError> {
        let first = *buf.first().ok_or(ByteConversionError::FromSliceTooSmall {
            found: 0,
            expected: 1,
        })?;
        let version = first >> 5;
        if version != ENCAPSULATION_PACKET_VERSION.as_u8() {
            return Err(EncapsulationError::InvalidVersion(version));
        }
        let epi = u3::new((first >> 2) & 0b111);
        let len_of_len = LengthOfLength::new_with_raw_value(u2::new(first & 0b11));
        let header_len = len_of_len.header_len();
        if buf.len() < header_len {
            return Err(ByteConversionError::FromSliceTooSmall {
                found: buf.len(),
                expected: header_len,
            }
            .into());
        }
        let fields = match len_of_len {
            LengthOfLength::Zero => FieldsForLength::None,
            LengthOfLength::One => FieldsForLength::One { packet_len: buf[1] },
            LengthOfLength::Two => FieldsForLength::Two {
                user_defined: u4::new(buf[1] >> 4),
                epi_ext: u4::new(buf[1] & 0b1111),
                packet_len: u16::from_be_bytes([buf[2], buf[3]]),
            },
            LengthOfLength::Four => FieldsForLength::Four {
                user_defined: u4::new(buf[1] >> 4),
                epi_ext: u4::new(buf[1] & 0b1111),
                ccsds_defined: u16::from_be_bytes([buf[2], buf[3]]),
                packet_len: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            },
        };
        Ok(Self::new(epi, fields)?)
    }
}

/// Encapsulation packet reader which borrows the packet data.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct EncapsulationPacketReader<'buf> {
    header: EncapsulationHeader,
    data: &'buf [u8],
}

impl<'buf> EncapsulationPacketReader<'buf> {
    /// Reads a full encapsulation packet. Trailing bytes after the packet are ignored.
    pub fn new(buf: &'buf [u8]) -> Result<Self, EncapsulationError> {
        let header = EncapsulationHeader::from_bytes(buf)?;
        let packet_len = header.packet_len();
        if buf.len() < packet_len {
            return Err(ByteConversionError::FromSliceTooSmall {
                found: buf.len(),
                expected: packet_len,
            }
            .into());
        }
        Ok(Self {
            header,
            data: &buf[header.header_len()..packet_len],
        })
    }

    /// Packet header.
    #[inline]
    pub fn header(&self) -> &EncapsulationHeader {
        &self.header
    }

    /// Packet data zone.
    #[inline]
    pub fn data(&self) -> &'buf [u8] {
        self.data
    }

    /// Total packet length including the header.
    #[inline]
    pub fn packet_len(&self) -> usize {
        self.header.packet_len()
    }
}

/// Encapsulation packet creator which borrows the packet data.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct EncapsulationPacketCreator<'data> {
    header: EncapsulationHeader,
    data: &'data [u8],
}

impl<'data> EncapsulationPacketCreator<'data> {
    /// Creates a packet with the smallest possible header.
    pub fn new(
        epi: EncapsulationProtocolId,
        data: &'data [u8],
    ) -> Result<Self, InvalidHeaderError> {
        Ok(Self {
            header: EncapsulationHeader::new_with_data_len(epi, data.len())?,
            data,
        })
    }

    /// Packet header.
    #[inline]
    pub fn header(&self) -> &EncapsulationHeader {
        &self.header
    }

    /// Total packet length including the header.
    #[inline]
    pub fn packet_len(&self) -> usize {
        self.header.packet_len()
    }

    /// Writes the full packet to the buffer and returns the number of written bytes.
    pub fn write_to_bytes(&self, buf: &mut [u8]) -> Result<usize, ByteConversionError> {
        let packet_len = self.packet_len();
        if buf.len() < packet_len {
            return Err(ByteConversionError::ToSliceTooSmall {
                found: buf.len(),
                expected: packet_len,
            });
        }
        let header_len = self.header.write_to_bytes(buf)?;
        buf[header_len..packet_len].copy_from_slice(self.data);
        Ok(packet_len)
    }

    /// Writes the full packet to a new vector.
    #[cfg(feature = "alloc")]
    pub fn to_vec(&self) -> alloc::vec::Vec<u8> {
        let mut vec = alloc::vec![0; self.packet_len()];
        self.write_to_bytes(&mut vec).unwrap();
        vec
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_one_octet() {
        let mut buf = [0; 1];
        assert_eq!(
            EncapsulationHeader::IDLE_ONE_OCTET
                .write_to_bytes(&mut buf)
                .unwrap(),
            1
        );
        assert_eq!(buf[0], 0b1110_0000);
        let header = EncapsulationHeader::from_bytes(&buf).unwrap();
        assert_eq!(header, EncapsulationHeader::IDLE_ONE_OCTET);
        assert_eq!(header.packet_len(), 1);
        assert_eq!(header.data_len(), 0);
        assert_eq!(header.protocol_id(), Ok(EncapsulationProtocolId::Idle));
    }

    #[test]
    fn smallest_header_selection() {
        let check = |data_len: usize, lol: LengthOfLength| {
            let header =
                EncapsulationHeader::new_with_data_len(EncapsulationProtocolId::Cfdp, data_len)
                    .unwrap();
            assert_eq!(header.len_of_len(), lol);
            assert_eq!(header.data_len(), data_len);
        };
        check(1, LengthOfLength::One);
        check(253, LengthOfLength::One);
        check(254, LengthOfLength::Two);
        check(u16::MAX as usize - 4, LengthOfLength::Two);
        check(u16::MAX as usize - 3, LengthOfLength::Four);
    }

    #[test]
    fn fixed_header_size() {
        let new = |len_of_len, data_len| {
            EncapsulationHeader::new_with_len_of_len(
                EncapsulationProtocolId::Ipe,
                len_of_len,
                data_len,
            )
        };
        for (len_of_len, max_data_len) in [
            (LengthOfLength::One, u8::MAX as usize - 2),
            (LengthOfLength::Two, u16::MAX as usize - 4),
        ] {
            for data_len in [1, max_data_len] {
                let header = new(len_of_len, data_len).unwrap();
                assert_eq!(header.len_of_len(), len_of_len);
                assert_eq!(header.data_len(), data_len);
            }
            assert_eq!(
                new(len_of_len, max_data_len + 1),
                Err(InvalidHeaderError::DataTooLarge(max_data_len + 1))
            );
        }
        let header = new(LengthOfLength::Four, 1).unwrap();
        assert_eq!(header.packet_len(), 9);
        assert_eq!(
            new(LengthOfLength::Four, usize::MAX),
            Err(InvalidHeaderError::DataTooLarge(usize::MAX))
        );
    }

    // On 32-bit targets, the packet length overflows usize before it exceeds the length field.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn four_octet_len_upper_limit() {
        let max_data_len = u32::MAX as usize - 8;
        let new = |data_len| {
            EncapsulationHeader::new_with_len_of_len(
                EncapsulationProtocolId::Ipe,
                LengthOfLength::Four,
                data_len,
            )
        };
        let header = new(max_data_len).unwrap();
        assert_eq!(header.packet_len(), u32::MAX as usize);
        assert_eq!(header.data_len(), max_data_len);
        assert_eq!(
            new(max_data_len + 1),
            Err(InvalidHeaderError::DataTooLarge(max_data_len + 1))
        );
    }

    #[test]
    fn fixed_header_size_without_data() {
        for len_of_len in [
            LengthOfLength::One,
            LengthOfLength::Two,
            LengthOfLength::Four,
        ] {
            let idle = EncapsulationHeader::new_with_len_of_len(
                EncapsulationProtocolId::Idle,
                len_of_len,
                0,
            )
            .unwrap();
            assert_eq!(idle.len_of_len(), len_of_len);
            assert_eq!(idle.packet_len(), len_of_len.header_len());
            assert_eq!(
                EncapsulationHeader::new_with_len_of_len(
                    EncapsulationProtocolId::Cfdp,
                    len_of_len,
                    0
                ),
                Err(InvalidHeaderError::EmptyPacketNotIdle(0b011))
            );
        }
    }

    #[test]
    fn fixed_one_octet_header() {
        let new = |epi, data_len| {
            EncapsulationHeader::new_with_len_of_len(epi, LengthOfLength::Zero, data_len)
        };
        assert_eq!(
            new(EncapsulationProtocolId::Idle, 0),
            Ok(EncapsulationHeader::IDLE_ONE_OCTET)
        );
        assert_eq!(
            new(EncapsulationProtocolId::Idle, 1),
            Err(InvalidHeaderError::DataTooLarge(1))
        );
        assert_eq!(
            new(EncapsulationProtocolId::Cfdp, 0),
            Err(InvalidHeaderError::OneOctetHeaderNotIdle(0b011))
        );
    }

    #[test]
    fn one_octet_len_roundtrip() {
        let data = [1, 2, 3];
        let creator = EncapsulationPacketCreator::new(EncapsulationProtocolId::Ltp, &data).unwrap();
        let mut buf = [0; 16];
        assert_eq!(creator.write_to_bytes(&mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], &[0b1110_0101, 5, 1, 2, 3]);
        let reader = EncapsulationPacketReader::new(&buf).unwrap();
        assert_eq!(reader.header(), creator.header());
        assert_eq!(reader.data(), &data);
    }

    #[test]
    fn two_octet_len_roundtrip() {
        let header = EncapsulationHeader::new(
            u3::new(EncapsulationProtocolId::Extended as u8),
            FieldsForLength::Two {
                user_defined: u4::new(0xA),
                epi_ext: u4::new(0x5),
                packet_len: 0x1234,
            },
        )
        .unwrap();
        let mut buf = [0; 4];
        assert_eq!(header.write_to_bytes(&mut buf).unwrap(), 4);
        assert_eq!(buf, [0b1111_1010, 0xA5, 0x12, 0x34]);
        assert_eq!(EncapsulationHeader::from_bytes(&buf).unwrap(), header);
    }

    #[test]
    fn four_octet_len_roundtrip() {
        let header = EncapsulationHeader::new(
            u3::new(EncapsulationProtocolId::MissionSpecificOrPrivate as u8),
            FieldsForLength::Four {
                user_defined: u4::new(0x1),
                epi_ext: u4::ZERO,
                ccsds_defined: 0xBEEF,
                packet_len: 0x0102_0304,
            },
        )
        .unwrap();
        let mut buf = [0; 8];
        assert_eq!(header.write_to_bytes(&mut buf).unwrap(), 8);
        assert_eq!(buf, [0b1111_1111, 0x10, 0xBE, 0xEF, 1, 2, 3, 4]);
        assert_eq!(EncapsulationHeader::from_bytes(&buf).unwrap(), header);
    }

    #[test]
    fn invalid_version() {
        assert_eq!(
            EncapsulationHeader::from_bytes(&[0b0000_0001, 2]),
            Err(EncapsulationError::InvalidVersion(0))
        );
    }

    #[test]
    fn packet_len_smaller_than_header() {
        assert_eq!(
            EncapsulationHeader::from_bytes(&[0b1110_0010, 0, 0, 3]),
            Err(InvalidHeaderError::PacketLenTooSmall {
                packet_len: 3,
                header_len: 4
            }
            .into())
        );
    }

    #[test]
    fn one_octet_header_must_be_idle() {
        assert_eq!(
            EncapsulationHeader::new(u3::new(0b011), FieldsForLength::None),
            Err(InvalidHeaderError::OneOctetHeaderNotIdle(0b011))
        );
        assert_eq!(
            EncapsulationHeader::from_bytes(&[0b1110_1100]),
            Err(InvalidHeaderError::OneOctetHeaderNotIdle(0b011).into())
        );
    }

    #[test]
    fn epi_ext_only_for_extended_epi() {
        assert_eq!(
            EncapsulationHeader::from_bytes(&[0b1110_1110, 0x01, 0, 8]),
            Err(InvalidHeaderError::EpiExtensionNotZero { epi: 3, epi_ext: 1 }.into())
        );
    }

    #[test]
    fn empty_packet_must_be_idle() {
        assert_eq!(
            EncapsulationPacketCreator::new(EncapsulationProtocolId::Cfdp, &[]),
            Err(InvalidHeaderError::EmptyPacketNotIdle(0b011))
        );
        let idle = EncapsulationPacketCreator::new(EncapsulationProtocolId::Idle, &[]).unwrap();
        assert_eq!(idle.to_vec(), [0b1110_0001, 2]);
    }

    #[test]
    fn truncated() {
        assert_eq!(
            EncapsulationHeader::from_bytes(&[0b1110_0011, 0, 0]),
            Err(ByteConversionError::FromSliceTooSmall {
                found: 3,
                expected: 8
            }
            .into())
        );
        assert_eq!(
            EncapsulationPacketReader::new(&[0b1110_0001, 5, 0]),
            Err(ByteConversionError::FromSliceTooSmall {
                found: 3,
                expected: 5
            }
            .into())
        );
    }

    #[test]
    fn write_buf_too_small() {
        let creator =
            EncapsulationPacketCreator::new(EncapsulationProtocolId::Ipe, &[1, 2]).unwrap();
        assert_eq!(
            creator.write_to_bytes(&mut [0; 3]),
            Err(ByteConversionError::ToSliceTooSmall {
                found: 3,
                expected: 4
            })
        );
    }
}
