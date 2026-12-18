//! Throughput of the packet paths that flight and ground software run for every packet.
//!
//! In `bench/`, `cargo bench` runs them all; a filter after `--` picks some, for example
//! `cargo bench -- cfdp/file_data`. Byte-sized groups report bytes per second of the whole packet,
//! CRC included; the directive PDUs report PDUs per second. `--features crc-slicing` measures the
//! crate with that feature: `cargo bench -- --save-baseline table1`, then
//! `cargo bench --features crc-slicing -- --baseline table1` shows what it changes.
//!
//! The sizes are those of a typical deployment: PUS telemetry with a 6-byte CUC stamp, from a
//! 12-byte verification report up to a 2 KiB memory dump; telecommands of up to 1 KiB; CFDP file
//! data in 1 KiB segments, with 256 bytes and 4 KiB around it.
//!
//! Each creator that appends a CRC-16 is measured three ways where the API allows:
//! - `crc`: as the crate writes it, with [`PACKET_CRC`]: one table, or more with the `crc-slicing`
//!   feature.
//! - `no_crc`: without the CRC, the cost of the packet's fields alone.
//! - `crc_table16`: without the CRC, which the caller then adds with
//!   [`CRC_CCITT_FALSE_BIG_TABLE`] (16 tables, 16 bytes at a time), as an application does that
//!   brings its own CRC.

use std::hint::black_box;
use std::time::Duration;

use arbitrary_int::{u11, u14};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use spacepackets::cfdp::lv::Lv;
use spacepackets::cfdp::pdu::ack::AckPdu;
use spacepackets::cfdp::pdu::eof::EofPdu;
use spacepackets::cfdp::pdu::file_data::{FileDataPdu, FileDataPduCreatorWithReservedDatafield};
use spacepackets::cfdp::pdu::finished::{
    DeliveryCode, FileStatus, FinishedPduCreator, FinishedPduReader,
};
use spacepackets::cfdp::pdu::metadata::{
    MetadataGenericParams, MetadataPduCreator, MetadataPduReader,
};
use spacepackets::cfdp::pdu::nak::{NakPduCreator, NakPduReader, SegmentRequests};
use spacepackets::cfdp::pdu::{CommonPduConfig, FileDirectiveType, PduHeader};
use spacepackets::cfdp::{
    ChecksumType as FileChecksum, ConditionCode, CrcFlag, Direction, LargeFileFlag,
    TransactionStatus, TransmissionMode,
};
use spacepackets::crc::{
    CRC_CCITT_FALSE, CRC_CCITT_FALSE_BIG_TABLE, CRC_CCITT_FALSE_NO_TABLE, PACKET_CRC,
};
use spacepackets::ecss::tc::{PusTcCreator, PusTcReader, PusTcSecondaryHeader};
use spacepackets::ecss::tm::{PusTmCreator, PusTmReader, PusTmSecondaryHeader};
use spacepackets::ecss::{CreatorConfig, MessageTypeId};
use spacepackets::util::UnsignedByteField;
use spacepackets::{CcsdsPacketCreator, CcsdsPacketReader, ChecksumType, PacketType, SpHeader};

/// Room for the largest packet of any benchmark.
const BUF: usize = 70_000;

/// A CUC stamp of 4 bytes of seconds and 2 of fraction, without a P-field.
static STAMP: [u8; 6] = [0x5a, 0x0b, 0x1c, 0x2d, 0x80, 0x00];

/// Bytes that are neither zero nor repeat in short cycles, so that no CRC table entry is
/// favoured.
fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 7) as u8).collect()
}

/// Puts the CRC-16 of `buf[..n]` behind it with the 16-table CRC, and gives the full length.
fn seal(buf: &mut [u8], n: usize) -> usize {
    let crc = CRC_CCITT_FALSE_BIG_TABLE.checksum(&buf[..n]);
    buf[n..n + 2].copy_from_slice(&crc.to_be_bytes());
    n + 2
}

fn space_packet_creator(data: &[u8], checksum: Option<ChecksumType>) -> CcsdsPacketCreator<'_> {
    CcsdsPacketCreator::new(SpHeader::default(), PacketType::Tm, data, checksum).unwrap()
}

/// Housekeeping of `data`.
fn tm(data: &[u8]) -> PusTmCreator<'static, '_> {
    PusTmCreator::new(
        SpHeader::new_for_unseg_tm(u11::new(0x42), u14::new(7), 0),
        PusTmSecondaryHeader::new(MessageTypeId::new(3, 25), 0, 0, &STAMP),
        data,
        CreatorConfig::default(),
    )
    .unwrap()
}

/// A telecommand of service 17 (test) with `data`.
fn tc(data: &[u8]) -> PusTcCreator<'_> {
    PusTcCreator::new(
        SpHeader::new_for_unseg_tc(u11::new(0x42), u14::new(7), 0),
        PusTcSecondaryHeader::new_simple(MessageTypeId::new(17, 1)),
        data,
        CreatorConfig::default(),
    )
    .unwrap()
}

fn crc16(c: &mut Criterion) {
    let mut group = c.benchmark_group("crc16_ccitt_false");
    for len in [8, 16, 33, 64, 256, 1024, 4096, 65536] {
        let data = bytes(len);
        group.throughput(Throughput::Bytes(len as u64));
        group.bench_with_input(BenchmarkId::new("no_table", len), &data, |b, d| {
            b.iter(|| CRC_CCITT_FALSE_NO_TABLE.checksum(black_box(d)))
        });
        group.bench_with_input(BenchmarkId::new("table1", len), &data, |b, d| {
            b.iter(|| CRC_CCITT_FALSE.checksum(black_box(d)))
        });
        group.bench_with_input(BenchmarkId::new("table16", len), &data, |b, d| {
            b.iter(|| CRC_CCITT_FALSE_BIG_TABLE.checksum(black_box(d)))
        });
        // The CRC the crate writes and checks packets with.
        group.bench_with_input(BenchmarkId::new("packet_crc", len), &data, |b, d| {
            b.iter(|| PACKET_CRC.checksum(black_box(d)))
        });
    }
    group.finish();
}

fn space_packet(c: &mut Criterion) {
    let mut group = c.benchmark_group("space_packet");
    let header = SpHeader::new_for_unseg_tm(u11::new(0x42), u14::new(1234), 99);
    let mut raw = [0; 6];
    header.write_to_slice(&mut raw).unwrap();
    group.throughput(Throughput::Elements(1));
    group.bench_function("header/write", |b| {
        let mut buf = [0; 6];
        b.iter(|| black_box(header).write_to_slice(&mut buf).unwrap())
    });
    group.bench_function("header/read", |b| {
        b.iter(|| SpHeader::from_be_bytes(black_box(&raw)).unwrap().0)
    });

    let mut buf = vec![0; BUF];
    for len in [16, 256, 1024, 4096] {
        let data = bytes(len);
        for (name, checksum) in [("no_crc", None), ("crc", Some(ChecksumType::WithCrc16))] {
            let packet = space_packet_creator(&data, checksum).to_vec();
            group.throughput(Throughput::Bytes(packet.len() as u64));
            group.bench_with_input(
                BenchmarkId::new(format!("write/{name}"), len),
                &data,
                |b, d| {
                    b.iter(|| {
                        space_packet_creator(black_box(d), checksum)
                            .write_to_slice(&mut buf)
                            .unwrap()
                    })
                },
            );
            group.bench_with_input(
                BenchmarkId::new(format!("read/{name}"), len),
                &packet,
                |b, p| b.iter(|| CcsdsPacketReader::new(black_box(p), checksum).unwrap()),
            );
        }
    }
    group.finish();
}

fn pus_tm(c: &mut Criterion) {
    let mut group = c.benchmark_group("pus_tm");
    let mut buf = vec![0; BUF];
    // From a verification report's 12 bytes to a memory dump that fills 2 KiB.
    for len in [12, 64, 256, 1024, 2027] {
        let data = bytes(len);
        let creator = tm;
        let packet = creator(&data).to_vec().unwrap();
        group.throughput(Throughput::Bytes(packet.len() as u64));
        group.bench_with_input(BenchmarkId::new("write/crc", len), &data, |b, d| {
            b.iter(|| creator(black_box(d)).write_to_slice(&mut buf).unwrap())
        });
        group.bench_with_input(BenchmarkId::new("write/no_crc", len), &data, |b, d| {
            b.iter(|| {
                creator(black_box(d))
                    .write_to_slice_no_crc(&mut buf)
                    .unwrap()
            })
        });
        group.bench_with_input(BenchmarkId::new("write/crc_table16", len), &data, |b, d| {
            b.iter(|| {
                let n = creator(black_box(d))
                    .write_to_slice_no_crc(&mut buf)
                    .unwrap();
                seal(&mut buf, n)
            })
        });
        group.bench_with_input(BenchmarkId::new("read/crc", len), &packet, |b, p| {
            b.iter(|| PusTmReader::new(black_box(p), STAMP.len()).unwrap())
        });
    }
    group.finish();
}

fn pus_tc(c: &mut Criterion) {
    let mut group = c.benchmark_group("pus_tc");
    let mut buf = vec![0; BUF];
    for len in [0, 16, 256, 1024] {
        let data = bytes(len);
        let creator = tc;
        let packet = creator(&data).to_vec().unwrap();
        group.throughput(Throughput::Bytes(packet.len() as u64));
        group.bench_with_input(BenchmarkId::new("write/crc", len), &data, |b, d| {
            b.iter(|| creator(black_box(d)).write_to_slice(&mut buf).unwrap())
        });
        group.bench_with_input(BenchmarkId::new("write/crc_table16", len), &data, |b, d| {
            b.iter(|| {
                let n = creator(black_box(d))
                    .write_to_slice_no_crc(&mut buf)
                    .unwrap();
                seal(&mut buf, n)
            })
        });
        // A telecommand's way in: checked before anything else is done with it.
        group.bench_with_input(BenchmarkId::new("read/crc", len), &packet, |b, p| {
            b.iter(|| PusTcReader::new(black_box(p)).unwrap())
        });
        group.bench_with_input(
            BenchmarkId::new("read/crc_no_table", len),
            &packet,
            |b, p| b.iter(|| PusTcReader::new_checksum_no_table(black_box(p)).unwrap()),
        );
    }
    group.finish();
}

/// A class 2 transaction between entities of 2-byte IDs, with 2-byte sequence numbers.
fn pdu_conf(crc: CrcFlag) -> CommonPduConfig {
    CommonPduConfig::new(
        UnsignedByteField::new(2, 1),
        UnsignedByteField::new(2, 2),
        UnsignedByteField::new(2, 42),
        TransmissionMode::Acknowledged,
        LargeFileFlag::Normal,
        crc,
        Direction::TowardsReceiver,
    )
    .unwrap()
}

fn cfdp_file_data(c: &mut Criterion) {
    let mut group = c.benchmark_group("cfdp/file_data");
    let mut buf = vec![0; BUF];
    let offset = 1 << 20;
    for len in [256, 1024, 4096] {
        let data = bytes(len);
        for (name, crc) in [("crc", CrcFlag::WithCrc), ("no_crc", CrcFlag::NoCrc)] {
            let header = PduHeader::new_for_file_data_default(pdu_conf(crc), 0);
            let pdu = FileDataPdu::new_no_seg_metadata(header, offset, &data)
                .unwrap()
                .to_vec()
                .unwrap();
            group.throughput(Throughput::Bytes(pdu.len() as u64));
            // The file's bytes go straight into the PDU, as read from the file.
            group.bench_with_input(
                BenchmarkId::new(format!("write_reserved/{name}"), len),
                &data,
                |b, d| {
                    b.iter(|| {
                        let creator = FileDataPduCreatorWithReservedDatafield::new_no_seg_metadata(
                            header,
                            offset,
                            d.len() as u16,
                        )
                        .unwrap();
                        let mut unwritten = creator.write_to_slice_partially(&mut buf).unwrap();
                        unwritten
                            .file_data_field_mut()
                            .copy_from_slice(black_box(d));
                        unwritten.finish()
                    })
                },
            );
            group.bench_with_input(
                BenchmarkId::new(format!("write/{name}"), len),
                &data,
                |b, d| {
                    b.iter(|| {
                        FileDataPdu::new_no_seg_metadata(header, offset, black_box(d))
                            .unwrap()
                            .write_to_slice(&mut buf)
                            .unwrap()
                    })
                },
            );
            group.bench_with_input(
                BenchmarkId::new(format!("read/{name}"), len),
                &pdu,
                |b, p| b.iter(|| FileDataPdu::from_bytes(black_box(p)).unwrap()),
            );
        }
        let header = PduHeader::new_for_file_data_default(pdu_conf(CrcFlag::WithCrc), 0);
        group.bench_with_input(
            BenchmarkId::new("write_reserved/crc_table16", len),
            &data,
            |b, d| {
                b.iter(|| {
                    let creator = FileDataPduCreatorWithReservedDatafield::new_no_seg_metadata(
                        header,
                        offset,
                        d.len() as u16,
                    )
                    .unwrap();
                    let n = creator.len_written() - 2;
                    let mut unwritten = creator.write_to_slice_partially(&mut buf).unwrap();
                    unwritten
                        .file_data_field_mut()
                        .copy_from_slice(black_box(d));
                    // Not `finish`: the CRC is the caller's.
                    seal(&mut buf, n)
                })
            },
        );
    }
    group.finish();
}

fn cfdp_directives(c: &mut Criterion) {
    let mut group = c.benchmark_group("cfdp/directive");
    group.throughput(Throughput::Elements(1));
    let mut buf = vec![0; BUF];
    let conf = pdu_conf(CrcFlag::WithCrc);
    let header = PduHeader::new_for_file_directive(conf, 0);

    let metadata = || {
        MetadataPduCreator::new(
            header,
            MetadataGenericParams::new(false, FileChecksum::Crc32, 10_000_000),
            Lv::new_from_str("/ram/science/2026-12-18T08-00.bin").unwrap(),
            Lv::new_from_str("/ground/incoming/2026-12-18T08-00.bin").unwrap(),
            &[],
        )
        .unwrap()
    };
    let eof = || {
        EofPdu::new(
            header,
            ConditionCode::NoError,
            0xdead_beef,
            10_000_000,
            None,
        )
    };
    let ack = || {
        AckPdu::new(
            header,
            FileDirectiveType::Eof,
            ConditionCode::NoError,
            TransactionStatus::Active,
        )
        .unwrap()
    };
    // A receiver that missed 8 segments of 1 KiB.
    let missing: Vec<(u32, u32)> = (0..8).map(|i| (i * 8192, i * 8192 + 1024)).collect();
    let nak =
        || NakPduCreator::new(header, 0, 65536, Some(SegmentRequests::U32Pairs(&missing))).unwrap();
    let finished = || {
        FinishedPduCreator::new(
            header,
            ConditionCode::NoError,
            DeliveryCode::Complete,
            FileStatus::Retained,
            &[],
            None,
        )
        .unwrap()
    };

    macro_rules! directive {
        ($name:literal, $creator:expr, $read:expr) => {{
            let raw = $creator().to_vec().unwrap();
            group.bench_function(concat!("write/", $name), |b| {
                b.iter(|| black_box($creator()).write_to_slice(&mut buf).unwrap())
            });
            group.bench_function(concat!("read/", $name), |b| {
                b.iter(|| $read(black_box(&raw[..])).unwrap())
            });
        }};
    }
    directive!("metadata", metadata, MetadataPduReader::new);
    directive!("eof", eof, EofPdu::from_bytes);
    directive!("ack", ack, AckPdu::from_bytes);
    directive!("nak", nak, NakPduReader::new);
    directive!("finished", finished, FinishedPduReader::new);
    group.finish();
}

fn config() -> Criterion {
    // Short enough to run every group in a few minutes; `--measurement-time` and
    // `--warm-up-time` lengthen it for a comparison that has to be exact.
    Criterion::default()
        .warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs(2))
}

criterion_group! {
    name = benches;
    config = config();
    targets = crc16, space_packet, pus_tm, pus_tc, cfdp_file_data, cfdp_directives
}
criterion_main!(benches);
