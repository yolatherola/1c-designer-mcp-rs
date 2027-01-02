//! Guard tests on synthetic packets only. No Designer process or library is used.
use super::*;

fn uuid(g: &GUID) -> u128 {
    (u128::from(g.data1) << 96)
        | (u128::from(g.data2) << 80)
        | (u128::from(g.data3) << 64)
        | u128::from(u64::from_be_bytes(g.data4))
}

unsafe extern "system" fn allow(ticket: u32) -> u32 {
    u32::from(ticket == 7)
}
unsafe extern "system" fn refuse(_: u32) -> u32 {
    0
}
unsafe extern "system" fn unknown(_: u32) -> u32 {
    2
}

fn fill(words: &mut [u32], start: usize, s: &str) {
    for (i, u) in s.encode_utf16().enumerate() {
        let n = start + i;
        words[n / 2] |= u32::from(u) << (16 * (n % 2));
    }
}

fn packet(i: usize, op: u32) -> Vec<u32> {
    let mut p = vec![0; 1_049_100 / 4];
    p[..5].copy_from_slice(&[1_049_100, 0x31454441, 2, op, 7]);
    p[14] = 1;
    let uuid = [
        "1018d9df-0585-5998-bde4-f8f96fbcaebb",
        "a65b2bcd-f102-5884-a6c7-f799a793c84b",
    ][i];
    fill(&mut p, 48, uuid);
    fill(&mut p, 85, &"a".repeat(64));
    let meta = 262_219;
    p[meta] = 2;
    fill(
        &mut p,
        (meta + 1) * 2,
        "0fe48980-252d-11d6-a3c7-0050bae0a776",
    );
    fill(
        &mut p,
        (meta + 19) * 2,
        "d5963243-262e-4398-b4d7-fb16d06484f6",
    );
    fill(
        &mut p,
        (meta + 37) * 2,
        "00000000-0000-0000-0000-000000000000",
    );
    p
}

fn check(p: &mut [u32], permit: Option<Permit>) -> Res<Request> {
    assert_eq!(p.len() * 4, SIZE as usize);
    unsafe { authorize(p.as_mut_ptr(), permit) }
}

#[test]
fn only_two_compile_time_targets() {
    assert_eq!(TARGETS.len(), 2);
    for i in 0..2 {
        for op in [1, 2] {
            let req = check(&mut packet(i, op), Some(allow)).unwrap();
            assert!(ptr::eq(req.target, &TARGETS[i]));
            assert_eq!(req.op, op);
            assert_eq!(
                uuid(&req.target.id),
                [
                    0x1018d9df05855998bde4f8f96fbcaebb,
                    0xa65b2bcdf1025884a6c7f799a793c84b
                ][i]
            );
            assert_eq!(
                uuid(&req.target.property),
                0xd5963243262e4398b4d7fb16d06484f6
            );
        }
    }
}

#[test]
fn refuse_bad_packet_or_metadata() {
    let mut p = packet(0, 1);
    assert_eq!(
        unsafe { authorize(ptr::null_mut(), Some(allow)) }.err(),
        Some(790)
    );
    for field in [
        0,
        1,
        2,
        24,
        41,
        42,
        META,
        META + 1,
        META + 18,
        META + 19,
        META + 36,
        META + 37,
        META + 54,
    ] {
        p[field] ^= 1;
        assert_eq!(
            check(&mut p, Some(allow)).err(),
            Some(if field <= 2 { 790 } else { 104 })
        );
        p[field] ^= 1;
    }
}

#[test]
fn no_open_save_compiler_selection_or_other_command() {
    let mut p = packet(1, 1);
    for op in [0, 3, 4, 5, 6, 7, 8, u32::MAX] {
        p[3] = op;
        assert_eq!(check(&mut p, Some(allow)).err(), Some(DENIED));
    }
    assert_eq!(p[13], 0);
}

#[test]
fn permit_must_be_explicit_and_current() {
    for op in [1, 2] {
        let mut p = packet(1, op);
        assert_eq!(check(&mut p, None).err(), Some(DENIED));
        assert_eq!(check(&mut p, Some(refuse)).err(), Some(DENIED));
        assert_eq!(check(&mut p, Some(unknown)).err(), Some(UNKNOWN));
        let req = check(&mut p, Some(allow)).unwrap();
        p[4] = 8;
        assert_eq!(unsafe { req.check(p.as_mut_ptr()) }, Err(DENIED));
        p[4] = 0;
        assert_eq!(check(&mut p, Some(allow)).err(), Some(DENIED));
        p[4] = 7;
        p[13] = 1;
        assert_eq!(check(&mut p, Some(allow)).err(), Some(UNKNOWN));
    }
}

#[test]
fn revision_hash_and_range_are_checked_before_access() {
    for (field, value, reason) in [
        (14, 2, 109),
        (43, 0, 109),
        (74, 0x10000, 109),
        (6, 2, 110),
        (7, 524289, 110),
        (8, 524289, 110),
    ] {
        let mut p = packet(0, 2);
        p[field] = value;
        assert_eq!(check(&mut p, Some(allow)).err(), Some(reason));
    }
}

#[test]
fn in_flight_and_indeterminate_operations_block_access() {
    let state = AtomicU32::new(IDLE);
    {
        let mut first = Reservation::acquire(&state).unwrap();
        assert_eq!(Reservation::acquire(&state).err(), Some(DENIED));
        assert_eq!(first.finish(false, Err(109)), 109);
    }
    assert_eq!(
        Reservation::acquire(&state).unwrap().finish(true, Ok(())),
        0
    );
    for (attempted, code) in [(true, 113), (true, 114), (true, DENIED), (false, UNKNOWN)] {
        let local = AtomicU32::new(IDLE);
        assert_eq!(
            Reservation::acquire(&local)
                .unwrap()
                .finish(attempted, Err(code)),
            code
        );
        assert_eq!(Reservation::acquire(&local).err(), Some(UNKNOWN));
        assert_eq!(Reservation::acquire(&local).err(), Some(UNKNOWN));
    }
}

#[test]
fn offsets_preserve_utf16_and_crlf_boundaries() {
    let text: Vec<u16> = "А😀\r\nБ".encode_utf16().collect();
    for (n, (line, col)) in [
        (0, (1, 1)),
        (1, (1, 2)),
        (3, (1, 4)),
        (5, (2, 1)),
        (6, (2, 2)),
    ] {
        assert_eq!(position(&text, n), Ok((line, col)));
        assert_eq!(offset(&text, &Pos { v: NIL, line, col }), Ok(n));
    }
    for i in [2, 4, 7] {
        assert_eq!(position(&text, i), Err(110));
    }
    assert_eq!(moved(6, 1, 3, 1), 5);
    assert_eq!(moved(2, 1, 3, 1), 2);
}

#[cfg(target_arch = "x86")]
#[test]
fn exported_function_rejects_non_designer_and_missing_owner() {
    let mut p = packet(0, 1);
    assert_eq!(unsafe { native::lab(p.as_mut_ptr(), None) }, DENIED);
    assert_eq!(unsafe { native::lab(p.as_mut_ptr(), Some(refuse)) }, DENIED);
    // No DLL lookup or window activation in the test. Process name alone can
    // only refuse a call; it never grants access.
    assert_eq!(unsafe { native::lab(p.as_mut_ptr(), Some(allow)) }, DENIED);
    assert_eq!(&p[10..=13], &[0; 4]);
}
