#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| spacepackets_fuzz::cfdp_pdu(data));
