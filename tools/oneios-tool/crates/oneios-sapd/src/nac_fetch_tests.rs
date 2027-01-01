use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use oneios_common::bytes::{u32_le, u64_le};
use oneios_common::sha256_hex;
use oneios_image::aea_decrypt::testkit::{encrypt as aea_test_encrypt, service_key as aea_test_service_key, Spec};
use oneios_image::aea_decrypt::unwrap_key;
use oneios_image::remotezip::RemoteZip;

use crate::nac_fetch::{
    aes256_ctr_apply, aes256_encrypt_block, apfs_fletcher64, apfs_verify_object, check_cached_pin,
    decode_slide_v5_pointer, export_image, fetch_with_pin, hkdf_sha256, install_atomic_0600, locate_pinned_entry,
    lzbitmap_decompress, main as nac_main, parse, read_aea_header, read_reexports, read_uleb128, usage,
    verify_appleaccount, AeaReader, ApfsFileExtent, ApfsForkReader, ArchiveEntry, LzBitmapForkReader, MemberHeader,
    MemorySource, Opts, PrimaryIndex, RandomAccess, SystemOsCache, WindowedSource, APPLE_ACCOUNT_CACHE_NAME,
    APPLE_ACCOUNT_SIZE,
};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oneios-nac-fetch-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn s(v: &str) -> String {
    v.to_string()
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
}

/// Minimal stored ZIP builder for offline `RemoteZip` + `WindowedSource` tests.
fn make_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let lho = out.len() as u32;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // crc
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // stored
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&lho.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn cli_parse_and_usage() {
    assert!(usage().contains("oneios-tool sapd nac-fetch --out DIR"));
    assert_eq!(
        parse(&[s("--out"), s("/tmp/out")]).unwrap(),
        Opts { out: PathBuf::from("/tmp/out"), ipsw: None, key_cache: None }
    );
    assert_eq!(
        parse(&[s("--out"), s("/tmp/out"), s("--ipsw"), s("/tmp/a.ipsw"), s("--key-cache"), s("/tmp/keys")]).unwrap(),
        Opts {
            out: PathBuf::from("/tmp/out"),
            ipsw: Some(s("/tmp/a.ipsw")),
            key_cache: Some(PathBuf::from("/tmp/keys")),
        }
    );
    assert!(parse(&[]).is_err());
    assert!(parse(&[s("--out")]).is_err());
    assert!(parse(&[s("--out"), s("")]).is_err());
    assert!(parse(&[s("--out"), s("/tmp/out"), s("--ipsw")]).is_err());
    assert!(parse(&[s("--out"), s("/tmp/out"), s("--key-cache")]).is_err());
    assert!(parse(&[s("--out"), s("/tmp/out"), s("--bogus")]).is_err());

    assert_eq!(nac_main(&[s("--help")]), 0);
    assert_eq!(nac_main(&[s("-h")]), 0);
    assert_eq!(nac_main(&[]), 3);
    assert_eq!(nac_main(&[s("--unknown")]), 3);
}

#[test]
fn cache_hit_zero_network_and_tamper_rejection() {
    let dir = temp_dir("cache");
    let dest = dir.join(APPLE_ACCOUNT_CACHE_NAME);
    let payload = b"synthetic-verified-appleaccount-macho-bytes".to_vec();
    let expected_sha = sha256_hex(&payload);
    let expected_size = payload.len() as u64;

    // Absent cache returns Ok(false).
    assert!(!check_cached_pin(&dest, expected_size, &expected_sha).unwrap());

    // Atomic install sets mode 0600 and writes exact contents.
    install_atomic_0600(&dest, &payload).unwrap();
    let mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(check_cached_pin(&dest, expected_size, &expected_sha).unwrap());

    // Cache hit returns immediately without touching `--ipsw` (even when it points to a nonexistent path).
    let opts = Opts { out: dir.clone(), ipsw: Some(s("/nonexistent/should-not-be-opened.ipsw")), key_cache: None };
    let got = fetch_with_pin(&opts, expected_size, &expected_sha).unwrap();
    assert_eq!(got, dest);

    // Tamper 1 byte -> rejected by both `check_cached_pin` and `fetch_with_pin`.
    let mut tampered = payload.clone();
    tampered[0] ^= 0x01;
    fs::write(&dest, &tampered).unwrap();
    assert!(check_cached_pin(&dest, expected_size, &expected_sha).is_err());
    assert!(fetch_with_pin(&opts, expected_size, &expected_sha).is_err());

    // Wrong size -> rejected.
    fs::write(&dest, b"short").unwrap();
    assert!(check_cached_pin(&dest, expected_size, &expected_sha).is_err());

    // Production pin rejects wrong size and wrong digest.
    assert!(verify_appleaccount(&[]).is_err());
    assert!(verify_appleaccount(&vec![0u8; APPLE_ACCOUNT_SIZE as usize]).is_err());

    // Missing IPSW exits 1 via `main`.
    let empty_dir = temp_dir("missing-ipsw");
    let rc = nac_main(&[
        s("--out"),
        empty_dir.to_string_lossy().into_owned(),
        s("--ipsw"),
        s("/nonexistent/UniversalMac_27.0.1_26A434_Restore.ipsw"),
    ]);
    assert_eq!(rc, 1);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&empty_dir);
}

#[test]
fn crypto_aes256_and_hkdf_match_standard_vectors() {
    // FIPS 197 Appendix C.3 (AES-256)
    let key: [u8; 32] =
        hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").try_into().unwrap();
    let pt: [u8; 16] = hex_to_bytes("00112233445566778899aabbccddeeff").try_into().unwrap();
    let expected_ct: [u8; 16] = hex_to_bytes("8ea2b7ca516745bfeafc49904b496089").try_into().unwrap();
    // Expand key via CTR on 16 zero bytes with IV = pt: keystream == AES(key, pt).
    let mut zero = [0u8; 16];
    aes256_ctr_apply(&key, &pt, &mut zero);
    assert_eq!(zero, expected_ct);

    // CTR round-trip across multiple blocks.
    let iv = [0xa5u8; 16];
    let orig: Vec<u8> = (0..100u8).collect();
    let mut buf = orig.clone();
    aes256_ctr_apply(&key, &iv, &mut buf);
    assert_ne!(buf, orig);
    aes256_ctr_apply(&key, &iv, &mut buf);
    assert_eq!(buf, orig);

    // Direct block sanity (all-zero round keys produces known permutation, just ensure aes256_encrypt_block works).
    let _ = aes256_encrypt_block(&[0u32; 60], &[0u8; 16]);

    // RFC 5869 Test Case 1 (HKDF-SHA256)
    let ikm = [0x0bu8; 22];
    let salt = hex_to_bytes("000102030405060708090a0b0c");
    let info = hex_to_bytes("f0f1f2f3f4f5f6f7f8f9");
    let expected_okm =
        hex_to_bytes("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    let mut okm = vec![0u8; 42];
    hkdf_sha256(&ikm, &salt, &[&info], &mut okm);
    assert_eq!(okm, expected_okm);
}

#[test]
fn aea_random_access_stored_and_lzfse_via_local_zip() {
    let dir = temp_dir("aea");
    let raw_key = [0x3cu8; 32];
    let (pem, fcs_response) = aea_test_service_key(11, &raw_key);

    // Repetitive + varied data across 2 clusters (6 segments × 4 KiB) to exercise LZFSE bvx2/bvxn/bvx-.
    let mut plain = Vec::with_capacity(24_000);
    for i in 0..24_000usize {
        if (i / 1024) % 2 == 0 {
            plain.push(b"OneiOS-AppleAccount-26A434-LZFSE-Test!"[i % 38]);
        } else {
            plain.push(((i * 31 + 17) & 0xff) as u8);
        }
    }

    for compression in [b'-', b'e'] {
        let spec = Spec {
            segment: 4096,
            per_cluster: 4,
            compression,
            checksum: 2,
            padding: 128,
            fields: vec![
                (s("com.apple.wkms.fcs-key-url"), b"https://wkms-public.apple.com/test/key".to_vec()),
                (s("com.apple.wkms.fcs-response"), fcs_response.clone()),
            ],
        };
        let aea_bytes = aea_test_encrypt(&plain, &raw_key, &spec);
        let zip_bytes = make_stored_zip(&[("043-70701-651.dmg.aea", &aea_bytes)]);
        let zip_path = dir.join(format!("restore-{compression}.ipsw"));
        fs::write(&zip_path, &zip_bytes).unwrap();

        let zip = RemoteZip::open(&zip_path.to_string_lossy()).unwrap();
        let entry = locate_pinned_entry(&zip, "043-70701-651.dmg.aea", aea_bytes.len() as u64).unwrap();
        let remote: Arc<dyn RandomAccess> = Arc::new(WindowedSource::new(zip.source));

        let header = read_aea_header(&*remote, entry).unwrap();
        let unwrapped = unwrap_key(&pem, &header.metadata["com.apple.wkms.fcs-response"]).unwrap();
        assert_eq!(unwrapped, raw_key);

        let reader = AeaReader::open_with_key(Arc::clone(&remote), entry, &header, &unwrapped).unwrap();
        assert_eq!(reader.size(), plain.len() as u64);

        // Random-access reads crossing segment and cluster boundaries.
        assert_eq!(reader.read_bytes_at(0, 100).unwrap(), &plain[0..100]);
        assert_eq!(reader.read_bytes_at(4000, 300).unwrap(), &plain[4000..4300]);
        assert_eq!(reader.read_bytes_at(15_900, 1200).unwrap(), &plain[15_900..17_100]);
        assert_eq!(reader.read_bytes_at(0, plain.len()).unwrap(), plain);

        // Tamper 1 byte near the end of segment 0 payload -> MAC authentication must fail.
        let mut bad_aea = aea_bytes.clone();
        let mid = bad_aea.len() / 2;
        bad_aea[mid] ^= 0x80;
        let bad_mem: Arc<dyn RandomAccess> = Arc::new(MemorySource(bad_aea));
        let bad_entry = ArchiveEntry { offset: 0, size: bad_mem.size() };
        let bad_hdr = read_aea_header(&*bad_mem, bad_entry).unwrap();
        let opened = AeaReader::open_with_key(bad_mem, bad_entry, &bad_hdr, &raw_key);
        let failed = match opened {
            Err(_) => true,
            Ok(r) => r.read_bytes_at(0, plain.len()).is_err(),
        };
        assert!(failed, "tampered AEA archive must fail authentication");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lzbitmap_and_apfs_fork_primitives() {
    // Stored LZBITMAP chunk ("hello") + end chunk (0 bytes).
    let zbm_hello = b"ZBM\x09\x0b\x00\x00\x05\x00\x00hello\x06\x00\x00\x00\x00\x00";
    assert_eq!(lzbitmap_decompress(zbm_hello, 5).unwrap(), b"hello");
    assert!(lzbitmap_decompress(b"NOPE", 5).is_err());

    // Build a 2-block LZBITMAP resource fork (block 0: 65536 bytes via 0xff raw, block 1: 5 bytes via ZBM).
    let block0: Vec<u8> = (0..65536usize).map(|i| (i % 251) as u8).collect();
    let mut fork = Vec::new();
    let table_size = 12u32; // (2 + 1) * 4
    let b0_end = table_size + 1 + block0.len() as u32;
    let b1_end = b0_end + zbm_hello.len() as u32;
    fork.extend_from_slice(&table_size.to_le_bytes());
    fork.extend_from_slice(&b0_end.to_le_bytes());
    fork.extend_from_slice(&b1_end.to_le_bytes());
    fork.push(0xff);
    fork.extend_from_slice(&block0);
    fork.extend_from_slice(zbm_hello);

    let reader = LzBitmapForkReader::new(Arc::new(MemorySource(fork)), 65536 + 5).unwrap();
    let cross = reader.read_bytes_at(65530, 11).unwrap();
    assert_eq!(&cross[..6], &block0[65530..65536]);
    assert_eq!(&cross[6..], b"hello");

    // APFS Fletcher-64 checksum round-trip.
    let mut blk = vec![0u8; 4096];
    blk[32..36].copy_from_slice(b"NXSB");
    let sum = apfs_fletcher64(&blk[8..]);
    blk[0..8].copy_from_slice(&sum.to_le_bytes());
    assert!(apfs_verify_object(&blk));
    blk[40] ^= 1;
    assert!(!apfs_verify_object(&blk));

    // ApfsForkReader: two physical extents separated by a sparse zero-filled hole.
    let mut backing = vec![0u8; 4 * 4096];
    backing[4096..4096 + 16].copy_from_slice(b"EXTENT-ONE-BYTES");
    backing[3 * 4096..3 * 4096 + 16].copy_from_slice(b"EXTENT-TWO-BYTES");
    let extents = vec![
        ApfsFileExtent { logical_addr: 0, length: 4096, phys_block_num: 1 },
        ApfsFileExtent { logical_addr: 8192, length: 4096, phys_block_num: 3 },
    ];
    let apfs_fork = ApfsForkReader::new(Arc::new(MemorySource(backing)), 4096, &extents, 12288).unwrap();
    assert_eq!(apfs_fork.read_bytes_at(0, 16).unwrap(), b"EXTENT-ONE-BYTES");
    assert_eq!(apfs_fork.read_bytes_at(4096, 16).unwrap(), &[0u8; 16]);
    assert_eq!(apfs_fork.read_bytes_at(8192, 16).unwrap(), b"EXTENT-TWO-BYTES");
}

#[test]
fn slide_v5_pointer_decode_and_uleb_export_trie() {
    let value_add = 0x1_8000_0000u64;
    // Zero pointer stays zero.
    assert_eq!(decode_slide_v5_pointer(0, value_add), (0, 0));

    // Non-authenticated pointer (bit 63 == 0): low 34 bits target offset, bits 34..42 high tag, bits 52..63 next.
    let raw_non_auth = 0x1234_5678u64 | (0xab_u64 << 34) | (3u64 << 52);
    let (target, next) = decode_slide_v5_pointer(raw_non_auth, value_add);
    assert_eq!(next, 3);
    assert_eq!(target, value_add.wrapping_add(0x1234_5678u64 | (0xab_u64 << 56)));

    // Authenticated pointer (bit 63 == 1): ignores bits 34..42 high tag, keeps low 34 bits + value_add.
    let raw_auth = (1u64 << 63) | 0x0040_2000u64 | (0xcd_u64 << 34) | (1u64 << 52);
    let (target_auth, next_auth) = decode_slide_v5_pointer(raw_auth, value_add);
    assert_eq!(next_auth, 1);
    assert_eq!(target_auth, value_add.wrapping_add(0x0040_2000));

    // ULEB128 decoding.
    let mut cursor = 0usize;
    assert_eq!(read_uleb128(&[0xe5, 0x8e, 0x26], &mut cursor).unwrap(), 624_485);
    assert_eq!(cursor, 3);
    let mut bad_cur = 0usize;
    assert!(read_uleb128(&[0x80], &mut bad_cur).is_err());

    // Export trie with: regular export (skipped), absolute export (flags=2), re-export (flags=8).
    let mut trie = Vec::new();
    // Root node at 0: term=0, 3 children: "_reg\0" -> 19, "_abs\0" -> 24, "_re\0" -> 29
    trie.push(0); // terminal_size = 0
    trie.push(3); // children = 3
    trie.extend_from_slice(b"_reg\0");
    trie.push(19);
    trie.extend_from_slice(b"_abs\0");
    trie.push(24);
    trie.extend_from_slice(b"_re\0");
    trie.push(29);
    assert_eq!(trie.len(), 19);

    // Node @19: regular export (flags=0, addr=0x20), children=0
    trie.extend_from_slice(&[2, 0x00, 0x20, 0x00, 0x00]); // len 5 -> next @24
    assert_eq!(trie.len(), 24);

    // Node @24: absolute export (flags=2, val=0x1234 -> uleb [0xb4, 0x24]), children=0
    trie.extend_from_slice(&[3, 0x02, 0xb4, 0x24, 0x00]); // len 5 -> next @29
    assert_eq!(trie.len(), 29);

    // Node @29: re-export (flags=8, ordinal=1, imported="_orig\0"), children=0
    trie.extend_from_slice(&[8, 0x08, 0x01, b'_', b'o', b'r', b'i', b'g', 0, 0x00]);

    let syms = read_reexports(&trie, 0x1_8000_0000).unwrap();
    assert_eq!(syms.len(), 2);
    assert_eq!(syms[0].name, b"_abs\0");
    assert_eq!(syms[0].kind, 0x0b);
    assert_eq!(syms[0].value, 0x1234);
    assert_eq!(syms[1].name, b"_re\0_orig");
    assert_eq!(syms[1].kind, 0x0b);
    assert_eq!(syms[1].value, 0);

    // Cycle in export trie must be rejected.
    let cyclic = [0u8, 1, b'a', 0, 0];
    assert!(read_reexports(&cyclic, 0).is_err());
}

#[test]
fn dyld_header_lookup_and_synthetic_macho_export_roundtrip() {
    // Build a synthetic split dyld shared cache:
    // - Primary member (""): maps base 0x1_8000_0000..0x1_8001_0000 (header, mappings, subcache table, image table)
    // - Subcache ".01": maps:
    //     * __TEXT at 0x1_8001_0000 (file_off 0x4000, size 0x4000, no slide)
    //     * __DATA at 0x1_8001_4000 (file_off 0x8000, size 0x4000, slide v5 at 0xc000)
    //     * __LINKEDIT at 0x1_8001_8000 (file_off 0x10000, size 0x4000, no slide)
    let primary_uuid = [0x11u8; 16];
    let sub_uuid = [0x22u8; 16];
    let base_addr = 0x1_8000_0000u64;
    let img_addr = 0x1_8001_0000u64;
    let data_addr = 0x1_8001_4000u64;
    let linkedit_addr = 0x1_8001_8000u64;
    let target_path = "/System/Library/PrivateFrameworks/AppleAccount.framework/Versions/A/AppleAccount";

    // --- Build primary member ---
    let mut primary = vec![0u8; 0x4000];
    primary[..15].copy_from_slice(b"dyld_v1  arm64e");
    primary[88..104].copy_from_slice(&primary_uuid);
    // mappingWithSlideOffset=0x400, count=1
    primary[312..316].copy_from_slice(&0x400u32.to_le_bytes());
    primary[316..320].copy_from_slice(&1u32.to_le_bytes());
    primary[0x400..0x408].copy_from_slice(&base_addr.to_le_bytes());
    primary[0x408..0x410].copy_from_slice(&0x4000u64.to_le_bytes());
    primary[0x410..0x418].copy_from_slice(&0u64.to_le_bytes());
    // subCacheArrayOffset=0x500, count=1
    primary[392..396].copy_from_slice(&0x500u32.to_le_bytes());
    primary[396..400].copy_from_slice(&1u32.to_le_bytes());
    primary[0x500..0x510].copy_from_slice(&sub_uuid);
    primary[0x510..0x518].copy_from_slice(&0x1_0000u64.to_le_bytes()); // vm_offset relative to base
    primary[0x518..0x51c].copy_from_slice(b".01\0");
    // imagesOffset=0x600, count=1; path string at 0x700
    primary[448..452].copy_from_slice(&0x600u32.to_le_bytes());
    primary[452..456].copy_from_slice(&1u32.to_le_bytes());
    primary[0x600..0x608].copy_from_slice(&img_addr.to_le_bytes());
    primary[0x618..0x61c].copy_from_slice(&0x700u32.to_le_bytes());
    primary[0x700..0x700 + target_path.len()].copy_from_slice(target_path.as_bytes());
    primary[0x700 + target_path.len()] = 0;

    // Verify PrimaryIndex & MemberHeader directly.
    let prim_src: Arc<dyn RandomAccess> = Arc::new(MemorySource(primary));
    let mh = MemberHeader::read(&*prim_src).unwrap();
    assert_eq!(mh.uuid, primary_uuid);
    assert!(mh.mapping_for_address(base_addr + 0x100).is_some());
    assert!(mh.mapping_for_address(img_addr).is_none());
    let idx = PrimaryIndex::read(&*prim_src).unwrap();
    assert_eq!(idx.image_address(target_path).unwrap(), Some(img_addr));
    assert_eq!(idx.candidate_for_address(base_addr, img_addr).unwrap().suffix, ".01");

    // --- Build subcache ".01" ---
    let mut sub = vec![0u8; 0x14000];
    sub[..15].copy_from_slice(b"dyld_v1  arm64e");
    sub[88..104].copy_from_slice(&sub_uuid);
    sub[312..316].copy_from_slice(&0x400u32.to_le_bytes());
    sub[316..320].copy_from_slice(&3u32.to_le_bytes());
    let write_map = |buf: &mut [u8], i: usize, addr: u64, size: u64, foff: u64, soff: u64, ssize: u64| {
        let at = 0x400 + i * 56;
        buf[at..at + 8].copy_from_slice(&addr.to_le_bytes());
        buf[at + 8..at + 16].copy_from_slice(&size.to_le_bytes());
        buf[at + 16..at + 24].copy_from_slice(&foff.to_le_bytes());
        buf[at + 24..at + 32].copy_from_slice(&soff.to_le_bytes());
        buf[at + 32..at + 40].copy_from_slice(&ssize.to_le_bytes());
    };
    write_map(&mut sub, 0, img_addr, 0x4000, 0x4000, 0, 0);
    write_map(&mut sub, 1, data_addr, 0x4000, 0x8000, 0xc000, 26); // 24-byte hdr + 1 u16 start
    write_map(&mut sub, 2, linkedit_addr, 0x4000, 0x10000, 0, 0);

    // Populate __LINKEDIT payloads inside subcache ".01" at file offset 0x10000:
    // - Exports trie at 0x10000 (len 16): root -> "_re\0" -> re-export "_orig\0"
    let trie: &[u8] = &[
        0, 1, b'_', b'r', b'e', 0, 7, // root @0..7
        8, 0x08, 0x01, b'_', b'o', b'r', b'i', b'g', 0, 0, // node @7..17
    ];
    let trie_off = 0x10000u32;
    sub[trie_off as usize..trie_off as usize + trie.len()].copy_from_slice(trie);

    // - Function starts at 0x10040 (len 4)
    let fnstarts_off = 0x10040u32;
    sub[fnstarts_off as usize..fnstarts_off as usize + 4].copy_from_slice(&[0x04, 0x10, 0x20, 0x00]);

    // - String table at 0x10200: "\0<redacted>\0_local_fn\0_objc.stub\0_undef_fn\0"
    let strtab_off = 0x10200u32;
    let strtab = b"\0<redacted>\0_local_fn\0_objc.stub\0_undef_fn\0";
    sub[strtab_off as usize..strtab_off as usize + strtab.len()].copy_from_slice(strtab);

    // - Symbol table at 0x10100: 4 symbols (1 redacted, 1 local, 1 extdef with dot, 1 undef)
    let symtab_off = 0x10100u32;
    let push_sym = |buf: &mut [u8], idx: usize, strx: u32, kind: u8, sect: u8, desc: u16, val: u64| {
        let at = symtab_off as usize + idx * 16;
        buf[at..at + 4].copy_from_slice(&strx.to_le_bytes());
        buf[at + 4] = kind;
        buf[at + 5] = sect;
        buf[at + 6..at + 8].copy_from_slice(&desc.to_le_bytes());
        buf[at + 8..at + 16].copy_from_slice(&val.to_le_bytes());
    };
    push_sym(&mut sub, 0, 1, 0x0e, 1, 0, img_addr + 0x400); // "<redacted>" -> dropped
    push_sym(&mut sub, 1, 12, 0x0e, 1, 0, img_addr + 0x410); // "_local_fn" (kind&1==0 -> local)
    push_sym(&mut sub, 2, 22, 0x0f, 1, 0, img_addr + 0x420); // "_objc.stub" -> "objc.stub" (extdef)
    push_sym(&mut sub, 3, 33, 0x01, 0, 0, 0); // "_undef_fn" (kind&1!=0, kind&0xe==0 -> undef)

    // - Indirect symbols at 0x10300 (2 entries)
    let indirect_off = 0x10300u32;
    sub[indirect_off as usize..indirect_off as usize + 4].copy_from_slice(&1u32.to_le_bytes());
    sub[indirect_off as usize + 4..indirect_off as usize + 8].copy_from_slice(&2u32.to_le_bytes());

    // - Slide v5 info at 0xc000 for __DATA (1 page of 0x4000 bytes, start at offset 0x10)
    let slide_off = 0xc000usize;
    sub[slide_off..slide_off + 4].copy_from_slice(&5u32.to_le_bytes()); // version 5
    sub[slide_off + 4..slide_off + 8].copy_from_slice(&0x4000u32.to_le_bytes()); // page_size
    sub[slide_off + 8..slide_off + 12].copy_from_slice(&1u32.to_le_bytes()); // page_count
    sub[slide_off + 16..slide_off + 24].copy_from_slice(&base_addr.to_le_bytes()); // value_add
    sub[slide_off + 24..slide_off + 26].copy_from_slice(&0x10u16.to_le_bytes()); // page 0 start = 0x10

    // Two chained pointers in __DATA (file offset 0x8000): at +0x10 (next=2 -> +0x20) and +0x20 (next=0).
    let ptr0 = 0x1_0400u64 | (2u64 << 52); // non-auth -> base_addr + 0x1_0400
    let ptr1 = (1u64 << 63) | 0x1_0420u64; // auth -> base_addr + 0x1_0420, end of chain
    sub[0x8010..0x8018].copy_from_slice(&ptr0.to_le_bytes());
    sub[0x8020..0x8028].copy_from_slice(&ptr1.to_le_bytes());

    // --- Build Mach-O header + load commands at __TEXT (subcache file offset 0x4000) ---
    let mut cmds = Vec::new();
    let push_seg =
        |out: &mut Vec<u8>, name: &str, vmaddr: u64, vmsize: u64, foff: u64, fsize: u64, sect: Option<(u64, u32)>| {
            let cmdsize = 72u32 + if sect.is_some() { 80 } else { 0 };
            out.extend_from_slice(&0x19u32.to_le_bytes());
            out.extend_from_slice(&cmdsize.to_le_bytes());
            let mut nm = [0u8; 16];
            nm[..name.len()].copy_from_slice(name.as_bytes());
            out.extend_from_slice(&nm);
            out.extend_from_slice(&vmaddr.to_le_bytes());
            out.extend_from_slice(&vmsize.to_le_bytes());
            out.extend_from_slice(&foff.to_le_bytes());
            out.extend_from_slice(&fsize.to_le_bytes());
            out.extend_from_slice(&7u32.to_le_bytes()); // maxprot
            out.extend_from_slice(&5u32.to_le_bytes()); // initprot
            out.extend_from_slice(&(if sect.is_some() { 1u32 } else { 0u32 }).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            if let Some((sec_addr, sec_off)) = sect {
                let mut sec = [0u8; 80];
                sec[..6].copy_from_slice(b"__text");
                sec[16..22].copy_from_slice(b"__TEXT");
                sec[32..40].copy_from_slice(&sec_addr.to_le_bytes());
                sec[40..48].copy_from_slice(&0x100u64.to_le_bytes());
                sec[48..52].copy_from_slice(&sec_off.to_le_bytes());
                out.extend_from_slice(&sec);
            }
        };
    push_seg(&mut cmds, "__TEXT", img_addr, 0x4000, 0x4000, 0x4000, Some((img_addr + 0x400, 0x4400)));
    push_seg(&mut cmds, "__DATA", data_addr, 0x4000, 0x8000, 0x4000, None);
    push_seg(&mut cmds, "__LINKEDIT", linkedit_addr, 0x4000, 0x10000, 0x4000, None);

    // LC_DYLD_EXPORTS_TRIE (0x80000033)
    cmds.extend_from_slice(&0x8000_0033u32.to_le_bytes());
    cmds.extend_from_slice(&16u32.to_le_bytes());
    cmds.extend_from_slice(&trie_off.to_le_bytes());
    cmds.extend_from_slice(&(trie.len() as u32).to_le_bytes());

    // LC_DATA_IN_CODE (0x29) with size 0 -> offset must be rewritten to new_sym_offset!
    cmds.extend_from_slice(&0x29u32.to_le_bytes());
    cmds.extend_from_slice(&16u32.to_le_bytes());
    cmds.extend_from_slice(&0x10080u32.to_le_bytes());
    cmds.extend_from_slice(&0u32.to_le_bytes());

    // LC_FUNCTION_STARTS (0x26)
    cmds.extend_from_slice(&0x26u32.to_le_bytes());
    cmds.extend_from_slice(&16u32.to_le_bytes());
    cmds.extend_from_slice(&fnstarts_off.to_le_bytes());
    cmds.extend_from_slice(&4u32.to_le_bytes());

    // LC_SYMTAB (0x2)
    cmds.extend_from_slice(&2u32.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&symtab_off.to_le_bytes());
    cmds.extend_from_slice(&4u32.to_le_bytes());
    cmds.extend_from_slice(&strtab_off.to_le_bytes());
    cmds.extend_from_slice(&(strtab.len() as u32).to_le_bytes());

    // LC_DYSYMTAB (0xb)
    let mut dysym = [0u8; 80];
    dysym[0..4].copy_from_slice(&0xbu32.to_le_bytes());
    dysym[4..8].copy_from_slice(&80u32.to_le_bytes());
    dysym[56..60].copy_from_slice(&indirect_off.to_le_bytes());
    dysym[60..64].copy_from_slice(&2u32.to_le_bytes());
    cmds.extend_from_slice(&dysym);

    // Mach-O 64-bit header with MH_DYLIB_IN_CACHE (0x8000_0000) set.
    let mut macho_hdr = [0u8; 32];
    macho_hdr[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    macho_hdr[16..20].copy_from_slice(&8u32.to_le_bytes()); // ncmds
    macho_hdr[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    macho_hdr[24..28].copy_from_slice(&0x8000_0085u32.to_le_bytes()); // flags with MH_DYLIB_IN_CACHE
    sub[0x4000..0x4020].copy_from_slice(&macho_hdr);
    sub[0x4020..0x4020 + cmds.len()].copy_from_slice(&cmds);
    // Code marker inside __TEXT.__text at offset 0x400.
    sub[0x4400..0x4408].copy_from_slice(b"ARM64E!!");

    let mut subcaches: BTreeMap<String, Arc<dyn RandomAccess>> = BTreeMap::new();
    subcaches.insert(s(".01"), Arc::new(MemorySource(sub)));
    let mut cache = SystemOsCache::from_members(prim_src, subcaches).unwrap();

    let exported = export_image(&mut cache, target_path).unwrap();

    // 1. Mach-O magic intact and MH_DYLIB_IN_CACHE cleared.
    assert_eq!(u32_le(&exported, 0), Some(0xfeed_facf));
    assert_eq!(u32_le(&exported, 24), Some(0x0000_0085));
    // 2. __TEXT.__text code preserved at file offset 0x400.
    assert_eq!(&exported[0x400..0x408], b"ARM64E!!");
    // 3. __DATA slide-v5 pointers rebased at output file offsets 0x4010 and 0x4020.
    assert_eq!(u64_le(&exported, 0x4010), Some(base_addr + 0x1_0400));
    assert_eq!(u64_le(&exported, 0x4020), Some(base_addr + 0x1_0420));

    // 4. Parse rebuilt load commands to verify LC_SYMTAB, LC_DYSYMTAB, LC_DATA_IN_CODE, and string table.
    let ncmds = u32_le(&exported, 16).unwrap() as usize;
    let mut cur = 32usize;
    let mut sym_info = None;
    let mut dysym_info = None;
    let mut dic_off = None;
    let mut text_sec_off = None;
    for _ in 0..ncmds {
        let kind = u32_le(&exported, cur).unwrap();
        let size = u32_le(&exported, cur + 4).unwrap() as usize;
        match kind {
            0x19 => {
                if &exported[cur + 8..cur + 14] == b"__TEXT" {
                    text_sec_off = u32_le(&exported, cur + 72 + 48);
                }
            }
            2 => {
                sym_info = Some((
                    u32_le(&exported, cur + 8).unwrap() as usize,
                    u32_le(&exported, cur + 12).unwrap() as usize,
                    u32_le(&exported, cur + 16).unwrap() as usize,
                    u32_le(&exported, cur + 20).unwrap() as usize,
                ));
            }
            0xb => {
                dysym_info = Some((
                    u32_le(&exported, cur + 12).unwrap(),
                    u32_le(&exported, cur + 20).unwrap(),
                    u32_le(&exported, cur + 28).unwrap(),
                ));
            }
            0x29 => {
                dic_off = Some(u32_le(&exported, cur + 8).unwrap() as usize);
            }
            _ => {}
        }
        cur += size;
    }
    assert_eq!(text_sec_off, Some(0x400));
    // 4 original - 1 <redacted> + 1 re-export = 4 exported symbols (1 local, 2 extdefs, 1 undef).
    let (symoff, nsyms, stroff, strsize) = sym_info.unwrap();
    assert_eq!(nsyms, 4);
    assert_eq!(dysym_info, Some((1, 2, 1)));
    assert_eq!(dic_off, Some(symoff));

    let pool = &exported[stroff..stroff + strsize];
    let sym_name = |i: usize| -> Vec<u8> {
        let strx = u32_le(&exported, symoff + i * 16).unwrap() as usize;
        let tail = &pool[strx..];
        let nul = tail.iter().position(|&b| b == 0).unwrap();
        tail[..nul].to_vec()
    };
    assert_eq!(sym_name(0), b"_local_fn");
    assert_eq!(sym_name(1), b"objc.stub"); // leading '_' stripped because name contains '.'
    assert_eq!(sym_name(2), b"_re"); // re-export followed by NUL + "_orig\0"
    assert_eq!(sym_name(3), b"_undef_fn");
    assert!(!pool.windows(10).any(|w| w == b"<redacted>"));
}
