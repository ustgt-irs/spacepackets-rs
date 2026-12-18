//! # CRC checksum support.
//!
//! Thin wrapper around the [crc] crate, and [PACKET_CRC], the CRC with which this crate writes and
//! checks all packets, PDUs and frames.

/// CRC algorithm used by the PUS standard, the CCSDS TC standard and the CFDP standard, using
/// a [crc::NoTable] as the CRC implementation.
pub const CRC_CCITT_FALSE_NO_TABLE: crc::Crc<u16, crc::NoTable> =
    crc::Crc::<u16, crc::NoTable>::new(&crc::CRC_16_IBM_3740);
/// CRC algorithm used by the PUS standard, the CCSDS TC standard and the CFDP standard, using
/// [crc::Table<1>] as the CRC implementation.
pub const CRC_CCITT_FALSE: crc::Crc<u16> = crc::Crc::<u16>::new(&crc::CRC_16_IBM_3740);
/// CRC algorithm used by the PUS standard, the CCSDS TC standard and the CFDP standard, using
/// a [crc::Table<16>] large table as the CRC implementation.
pub const CRC_CCITT_FALSE_BIG_TABLE: crc::Crc<u16, crc::Table<16>> =
    crc::Crc::<u16, crc::Table<16>>::new(&crc::CRC_16_IBM_3740);

/// The CRC with which this crate writes and checks all packets, PDUs and frames: CRC-16/CCITT-FALSE,
/// as used by the PUS standard, the CCSDS TC standard, the CFDP standard and USLP.
///
/// Without the `crc-slicing` feature, this is [CRC_CCITT_FALSE]: one table of 512 bytes, one byte
/// per step. With it, `SLICES` tables of 512 bytes each take `SLICES` bytes per step: 16 tables
/// on 64-bit targets, 4 on others. On an x86-64 processor, 16 tables were 7 times as fast as
/// [CRC_CCITT_FALSE] for 1 KiB and 3 times for 8 bytes, and 4 tables 3 times for 1 KiB. The checksum
/// is the same either way.
pub const PACKET_CRC: PacketCrc = PacketCrc;

/// The tables of [PACKET_CRC] with the `crc-slicing` feature: 16 (8 KiB) on 64-bit targets,
/// 4 (2 KiB) on others, which tend to have little memory and small caches.
#[cfg(feature = "crc-slicing")]
pub const SLICES: usize = if cfg!(target_pointer_width = "64") {
    16
} else {
    4
};

/// The type of [PACKET_CRC].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PacketCrc;

impl PacketCrc {
    /// The CRC of `bytes`.
    #[inline]
    pub fn checksum(&self, bytes: &[u8]) -> u16 {
        let mut digest = self.digest();
        digest.update(bytes);
        digest.finalize()
    }

    /// A digest for a CRC over bytes that come in parts.
    #[inline]
    pub const fn digest(&self) -> PacketCrcDigest {
        PacketCrcDigest {
            register: crc::CRC_16_IBM_3740.init,
        }
    }
}

/// A CRC of [PACKET_CRC] over bytes that come in parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketCrcDigest {
    /// CRC-16/CCITT-FALSE neither reflects nor inverts, so its register is its value.
    register: u16,
}

impl PacketCrcDigest {
    /// Adds `bytes` to the CRC.
    #[inline]
    pub fn update(&mut self, bytes: &[u8]) {
        #[cfg(feature = "crc-slicing")]
        {
            self.register = sliced::update(&sliced::TABLES, self.register, bytes);
        }
        #[cfg(not(feature = "crc-slicing"))]
        {
            let mut digest = CRC_CCITT_FALSE.digest_with_initial(self.register);
            digest.update(bytes);
            self.register = digest.finalize();
        }
    }

    /// The CRC of all bytes added.
    #[inline]
    pub const fn finalize(self) -> u16 {
        self.register
    }
}

/// CRC-16/CCITT-FALSE by slicing: `N` tables take `N` bytes per step.
#[cfg(any(feature = "crc-slicing", test))]
mod sliced {
    const POLY: u16 = crc::CRC_16_IBM_3740.poly;

    #[cfg(feature = "crc-slicing")]
    pub(super) static TABLES: [[u16; 256]; super::SLICES] = tables();

    /// `tables[k][b]` is the register after the byte `b` and `k` zero bytes, from a register of 0.
    pub(super) const fn tables<const N: usize>() -> [[u16; 256]; N] {
        let mut tables = [[0; 256]; N];
        let mut b = 0;
        while b < 256 {
            let mut register = (b as u16) << 8;
            let mut bit = 0;
            while bit < 8 {
                register = if register & 0x8000 != 0 {
                    (register << 1) ^ POLY
                } else {
                    register << 1
                };
                bit += 1;
            }
            tables[0][b] = register;
            b += 1;
        }
        let mut k = 1;
        while k < N {
            let mut b = 0;
            while b < 256 {
                let before = tables[k - 1][b];
                tables[k][b] = (before << 8) ^ tables[0][(before >> 8) as usize];
                b += 1;
            }
            k += 1;
        }
        tables
    }

    /// The register `register` after `bytes`: `N` bytes per step, what is left of them 4 per step
    /// where `N` is more than 4, and the last ones one per step.
    #[inline]
    pub(super) fn update<const N: usize>(
        tables: &[[u16; 256]; N],
        mut register: u16,
        bytes: &[u8],
    ) -> u16 {
        const { assert!(N >= 4, "the steps of 4 bytes take 4 tables") };
        let (blocks, mut rest) = bytes.as_chunks::<N>();
        for block in blocks {
            register = step(tables, register, block);
        }
        if N > 4 {
            // The first 4 tables are those of slicing by 4.
            let (blocks, last) = rest.as_chunks::<4>();
            for block in blocks {
                register = step(tables, register, block);
            }
            rest = last;
        }
        for byte in rest {
            register = (register << 8) ^ tables[0][usize::from((register >> 8) as u8 ^ byte)];
        }
        register
    }

    /// The register `register` after the `M` bytes of `block`, by the first `M` of the `N` tables.
    #[inline(always)]
    fn step<const N: usize, const M: usize>(
        tables: &[[u16; 256]; N],
        register: u16,
        block: &[u8; M],
    ) -> u16 {
        const { assert!(2 <= M && M <= N, "a step takes 2 to N bytes") };
        // The bytes that the register does not reach first, so that they need not wait for it.
        let mut next = 0;
        for (i, byte) in block.iter().enumerate().skip(2) {
            next ^= tables[M - 1 - i][usize::from(*byte)];
        }
        let [high, low] = register.to_be_bytes();
        next ^ tables[M - 1][usize::from(block[0] ^ high)]
            ^ tables[M - 2][usize::from(block[1] ^ low)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Bytes that are neither zero nor repeat in short cycles.
    fn noise(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + 7 + i / 256) as u8).collect()
    }

    /// The lengths around each step of 4 and 16 bytes, and longer ones.
    fn lengths() -> impl Iterator<Item = usize> {
        (0..=300).chain([1023, 1024, 1025, 4096, 65535, 65542])
    }

    #[test]
    fn check_value() {
        assert_eq!(
            PACKET_CRC.checksum(b"123456789"),
            crc::CRC_16_IBM_3740.check
        );
    }

    #[test]
    fn packet_crc_is_the_reference_s() {
        for len in lengths() {
            let bytes = noise(len);
            assert_eq!(
                PACKET_CRC.checksum(&bytes),
                CRC_CCITT_FALSE.checksum(&bytes),
                "{len} bytes"
            );
        }
    }

    #[test]
    fn every_slicing_is_the_reference_s() {
        let (four, sixteen) = (sliced::tables::<4>(), sliced::tables::<16>());
        let init = crc::CRC_16_IBM_3740.init;
        for len in lengths() {
            let bytes = noise(len);
            let reference = CRC_CCITT_FALSE.checksum(&bytes);
            assert_eq!(
                sliced::update(&four, init, &bytes),
                reference,
                "{len} bytes, 4"
            );
            assert_eq!(
                sliced::update(&sixteen, init, &bytes),
                reference,
                "{len} bytes, 16"
            );
        }
    }

    #[test]
    fn parts_give_the_crc_of_the_whole() {
        let bytes = noise(100);
        let whole = CRC_CCITT_FALSE.checksum(&bytes);
        for cut in 0..=bytes.len() {
            let (first, second) = bytes.split_at(cut);
            let mut digest = PACKET_CRC.digest();
            digest.update(first);
            digest.update(second);
            assert_eq!(digest.finalize(), whole, "cut at {cut}");
        }
    }

    #[test]
    fn a_packet_with_its_crc_gives_zero() {
        let mut bytes = noise(77);
        let crc = PACKET_CRC.checksum(&bytes);
        bytes.extend_from_slice(&crc.to_be_bytes());
        assert_eq!(PACKET_CRC.checksum(&bytes), 0);
    }
}
