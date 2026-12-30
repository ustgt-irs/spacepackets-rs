//! Two CFDP transfers that start at the same time take their transaction sequence numbers from
//! one counter shared by two threads.
//!
//! A receiving entity knows a transaction only by the source entity ID and the transaction
//! sequence number. If the counter hands out a number twice, the receiver puts the file data of
//! both transfers into one file: one file arrives as garbage and the other one is lost. Every PDU
//! still has a valid CRC, so nothing on the link shows the mix-up.
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};

use spacepackets::cfdp::lv::Lv;
use spacepackets::cfdp::pdu::eof::EofPdu;
use spacepackets::cfdp::pdu::file_data::FileDataPdu;
use spacepackets::cfdp::pdu::metadata::{
    MetadataGenericParams, MetadataPduCreator, MetadataPduReader,
};
use spacepackets::cfdp::pdu::{CommonPduConfig, FileDirectiveType, PduHeader};
use spacepackets::cfdp::{
    ChecksumType, CrcFlag, Direction, LargeFileFlag, PduType, TransmissionMode,
};
use spacepackets::seq_count::{SequenceCounter, SequenceCounterSyncCustomWrapU16};
use spacepackets::util::UbfU16;

const SOURCE_ENTITY: u16 = 1;
const DEST_ENTITY: u16 = 2;
/// Each of the two senders sends this many files, one per round, both starting together.
const ROUNDS: usize = 1000;
const SEGMENT_LEN: usize = 64;

fn file_name(sender: usize, round: usize) -> String {
    format!("/out/sender{sender}/file{round}.bin")
}

fn file_content(sender: usize, round: usize) -> Vec<u8> {
    format!("sender {sender} round {round:04};")
        .repeat(12)
        .into_bytes()
}

/// The PDUs of one unacknowledged transfer: Metadata, File Data and EOF.
fn transfer_pdus(seq_num: u16, name: &str, content: &[u8]) -> Vec<Vec<u8>> {
    let conf = CommonPduConfig::new(
        UbfU16::new(SOURCE_ENTITY),
        UbfU16::new(DEST_ENTITY),
        UbfU16::new(seq_num),
        TransmissionMode::Unacknowledged,
        LargeFileFlag::Normal,
        CrcFlag::WithCrc,
        Direction::TowardsReceiver,
    )
    .unwrap();
    let mut pdus = Vec::new();
    let params =
        MetadataGenericParams::new(false, ChecksumType::NullChecksum, content.len() as u64);
    let name_lv = Lv::new_from_str(name).unwrap();
    pdus.push(
        MetadataPduCreator::new_no_opts(
            PduHeader::new_for_file_directive(conf, 0),
            params,
            name_lv,
            name_lv,
        )
        .to_vec()
        .unwrap(),
    );
    for (idx, segment) in content.chunks(SEGMENT_LEN).enumerate() {
        pdus.push(
            FileDataPdu::new_no_seg_metadata(
                PduHeader::new_for_file_data_default(conf, 0),
                (idx * SEGMENT_LEN) as u64,
                segment,
            )
            .unwrap()
            .to_vec()
            .unwrap(),
        );
    }
    pdus.push(
        EofPdu::new_no_error(
            PduHeader::new_for_file_directive(conf, 0),
            0,
            content.len() as u32,
        )
        .to_vec()
        .unwrap(),
    );
    pdus
}

/// A minimal receiving entity: it tells transactions apart only by the source entity ID and the
/// transaction sequence number, which is all that CFDP gives it.
#[derive(Default)]
struct Receiver {
    open: HashMap<(u64, u64), (String, Vec<u8>)>,
    delivered: HashMap<String, Vec<u8>>,
}

impl Receiver {
    fn handle(&mut self, pdu: &[u8]) {
        let (header, header_len) = PduHeader::from_bytes(pdu).unwrap();
        let key = (
            header.common_pdu_conf().source_id().value(),
            header.common_pdu_conf().transaction_seq_num.value(),
        );
        if header.pdu_type() == PduType::FileData {
            let fd = FileDataPdu::from_bytes(pdu).unwrap();
            if let Some((_, data)) = self.open.get_mut(&key) {
                let start = fd.offset() as usize;
                let end = start + fd.file_data().len();
                if data.len() < end {
                    data.resize(end, 0);
                }
                data[start..end].copy_from_slice(fd.file_data());
            }
            return;
        }
        match FileDirectiveType::try_from(pdu[header_len]).unwrap() {
            FileDirectiveType::Metadata => {
                let md = MetadataPduReader::new(pdu).unwrap();
                let name = md
                    .dest_file_name()
                    .value_as_str()
                    .unwrap()
                    .unwrap()
                    .to_string();
                // A second Metadata PDU of an open transaction is a repetition: keep the first.
                self.open.entry(key).or_insert((name, Vec::new()));
            }
            FileDirectiveType::Eof => {
                let eof = EofPdu::from_bytes(pdu).unwrap();
                if let Some((name, mut data)) = self.open.remove(&key) {
                    data.resize(eof.file_size() as usize, 0);
                    self.delivered.insert(name, data);
                }
            }
            other => panic!("unexpected directive {other:?}"),
        }
    }
}

/// Lets both senders start a round at the same instant. [std::sync::Barrier] wakes the waiting
/// thread only after the last one has arrived, so that one would already be ahead.
struct StartLine {
    arrived: AtomicUsize,
    round: AtomicUsize,
}

impl StartLine {
    fn wait(&self) {
        let round = self.round.load(Ordering::Acquire);
        if self.arrived.fetch_add(1, Ordering::AcqRel) == 1 {
            self.arrived.store(0, Ordering::Relaxed);
            self.round.fetch_add(1, Ordering::Release);
        } else {
            while self.round.load(Ordering::Acquire) == round {
                std::hint::spin_loop();
            }
        }
    }
}

/// Two threads send [ROUNDS] files each, a pair at a time, with transaction sequence numbers from
/// one shared counter. Returns the files that did not arrive as they were sent.
fn send_two_files_at_once<C: SequenceCounter<Raw = u16> + Sync>(counter: &C) -> Vec<String> {
    let link = Mutex::new(Vec::new());
    let seq_nums_used = Mutex::new(Vec::new());
    let start = StartLine {
        arrived: AtomicUsize::new(0),
        round: AtomicUsize::new(0),
    };
    std::thread::scope(|s| {
        for sender in 0..2 {
            let (link, seq_nums_used, start) = (&link, &seq_nums_used, &start);
            s.spawn(move || {
                for round in 0..ROUNDS {
                    start.wait();
                    let seq_num = counter.get_and_increment();
                    seq_nums_used.lock().unwrap().push(seq_num);
                    let name = file_name(sender, round);
                    for pdu in transfer_pdus(seq_num, &name, &file_content(sender, round)) {
                        link.lock().unwrap().push(pdu);
                        std::thread::yield_now();
                    }
                }
            });
        }
    });

    let mut receiver = Receiver::default();
    for pdu in link.into_inner().unwrap() {
        receiver.handle(&pdu);
    }

    let mut seen = HashSet::new();
    let duplicates = seq_nums_used
        .into_inner()
        .unwrap()
        .into_iter()
        .filter(|seq_num| !seen.insert(*seq_num))
        .count();
    let mut bad_files = Vec::new();
    for sender in 0..2 {
        for round in 0..ROUNDS {
            let name = file_name(sender, round);
            match receiver.delivered.get(&name) {
                None => bad_files.push(format!("{name}: lost")),
                Some(data) if *data != file_content(sender, round) => {
                    let start = data
                        .iter()
                        .zip(file_content(sender, round))
                        .position(|(got, sent)| *got != sent)
                        .unwrap_or(0);
                    let end = data.len().min(start + 40);
                    bad_files.push(format!(
                        "{name}: garbage from byte {start}: {:?}",
                        String::from_utf8_lossy(&data[start..end])
                    ));
                }
                Some(_) => (),
            }
        }
    }
    if !bad_files.is_empty() {
        bad_files.insert(
            0,
            format!(
                "{} of {} files bad, {duplicates} transaction sequence numbers handed out twice",
                bad_files.len(),
                2 * ROUNDS
            ),
        );
    }
    bad_files
}

#[test]
fn shared_atomic_counter_two_files_at_once() {
    let counter = AtomicU16::new(0);
    let bad_files = send_two_files_at_once(&counter);
    assert!(
        bad_files.is_empty(),
        "{}",
        bad_files[..bad_files.len().min(6)].join("\n")
    );
}

/// The same transfers with a counter that increments in one atomic step: every file arrives.
#[test]
fn sync_custom_wrap_counter_two_files_at_once() {
    let counter = SequenceCounterSyncCustomWrapU16::new(u16::MAX);
    let bad_files = send_two_files_at_once(&counter);
    assert!(
        bad_files.is_empty(),
        "{}",
        bad_files[..bad_files.len().min(6)].join("\n")
    );
}
