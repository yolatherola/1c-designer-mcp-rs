//! Test profile only. The GUI thread owns all temporary references during dispatch.
use super::*;
use core::{mem::size_of, slice};
link!("ucrtbase.dll" "C" fn malloc(bytes:usize)->Ptr);
link!("bcrypt.dll" "system" fn BCryptOpenAlgorithmProvider(h:*mut Ptr,id:*const u16,impl_name:Ptr,flags:u32)->i32);
link!("bcrypt.dll" "system" fn BCryptCloseAlgorithmProvider(h:Ptr,flags:u32)->i32);
link!("bcrypt.dll" "system" fn BCryptHash(h:Ptr,key:Ptr,len:u32,data:*const u8,n:u32,out:*mut u8,size:u32)->i32);

const MAX: usize = 524288;
type Permit = unsafe extern "system" fn(u32) -> u32;
struct Target {
    uuid: &'static [u8],
    id: GUID,
    property: GUID,
    adapter: u32,
    class_text: &'static [u8],
    property_text: &'static [u8],
    parent: &'static [u8],
    dll: &'static [u8],
    helper: usize,
    module: usize,
    version: AtomicU32,
}

impl Target {
    const fn common(i: usize, uuid: &'static [u8; 36]) -> Self {
        Self {
            uuid,
            id: MODULES[i],
            property: PROP,
            adapter: 2,
            class_text: b"0fe48980-252d-11d6-a3c7-0050bae0a776",
            property_text: b"d5963243-262e-4398-b4d7-fb16d06484f6",
            parent: b"00000000-0000-0000-0000-000000000000",
            dll: b"frntend.dll\0",
            helper: 12846188,
            module: 12846124,
            version: AtomicU32::new(1),
        }
    }
}

static TARGETS: [Target; 2] = [
    Target::common(0, b"1018d9df-0585-5998-bde4-f8f96fbcaebb"),
    Target::common(1, b"a65b2bcd-f102-5884-a6c7-f799a793c84b"),
];

const SIZE: u32 = 1_049_100;
const META: usize = 75 + MAX / 2;
const UNKNOWN: u32 = 798;
const DENIED: u32 = 760;
const IDLE: u32 = 0;
const ACTIVE: u32 = 1;
const BLOCKED: u32 = 2;
static STATE: AtomicU32 = AtomicU32::new(IDLE);

// No retry or reset through this API after an indeterminate edit.
struct Reservation<'a> {
    state: &'a AtomicU32,
    unknown: bool,
}
impl<'a> Reservation<'a> {
    fn acquire(state: &'a AtomicU32) -> Res<Self> {
        state
            .compare_exchange(IDLE, ACTIVE, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|s| if s == BLOCKED { UNKNOWN } else { DENIED })?;
        Ok(Self {
            state,
            unknown: false,
        })
    }
    fn finish(&mut self, attempted: bool, result: Res<()>) -> u32 {
        self.unknown = result == Err(UNKNOWN) || (attempted && result.is_err());
        result.err().unwrap_or(0)
    }
}
impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.state
            .store(if self.unknown { BLOCKED } else { IDLE }, Ordering::Release);
    }
}

#[derive(Clone, Copy)]
struct Request {
    op: u32,
    ticket: u32,
    target: &'static Target,
    permit: Permit,
}
impl Request {
    unsafe fn check(&self, p: *mut u32) -> Res<()> {
        if *p.add(3) != self.op || *p.add(4) != self.ticket {
            return Err(DENIED);
        }
        match (self.permit)(self.ticket) {
            1 => Ok(()),
            0 => Err(DENIED),
            _ => Err(UNKNOWN),
        }
    }
}

unsafe fn authorize(p: *mut u32, permit: Option<Permit>) -> Res<Request> {
    if p.is_null() || !p.is_aligned() || *p != SIZE || *p.add(1) != 0x31454441 || *p.add(2) != 2 {
        return Err(790);
    }
    let op = *p.add(3);
    let ticket = *p.add(4);
    if *p.add(13) != 0 {
        return Err(UNKNOWN);
    }
    if !matches!(op, 1 | 2) || ticket == 0 {
        return Err(DENIED);
    }
    let uuid = p.add(24).cast::<u16>();
    let meta = p.add(META);
    let target = TARGETS
        .iter()
        .find(|t| equals(uuid, t.uuid))
        .ok_or(104u32)?;
    if *uuid.add(36) != 0
        || *meta != target.adapter
        || !equals(meta.add(1).cast(), target.class_text)
        || !equals(meta.add(19).cast(), target.property_text)
        || !equals(meta.add(37).cast(), target.parent)
    {
        return Err(104);
    }
    if op == 2 {
        if *p.add(6) > *p.add(7) || *p.add(7) > MAX as u32 || *p.add(8) > MAX as u32 {
            return Err(110);
        }
        let hash = p.add(42).cast::<u16>().add(1);
        if *p.add(14) != target.version.load(Ordering::Acquire)
            || *hash.add(64) != 0
            || !(0..64).all(|i| matches!(*hash.add(i), 48..=57 | 97..=102))
        {
            return Err(109);
        }
    }
    let request = Request {
        op,
        ticket,
        target,
        permit: permit.ok_or(DENIED)?,
    };
    request.check(p)?;
    Ok(request)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

fn boundary(s: &[u16], i: usize) -> bool {
    i <= s.len()
        && (i == 0
            || i == s.len()
            || !((s[i - 1] == 13 && s[i] == 10)
                || ((0xd800..=0xdbff).contains(&s[i - 1]) && (0xdc00..=0xdfff).contains(&s[i]))))
}
fn position(s: &[u16], i: usize) -> Res<(u32, u32)> {
    if !boundary(s, i) {
        return Err(110);
    }
    let (mut row, mut col) = (1, 1);
    for j in 0..i {
        match s[j] {
            13 => {
                row += 1;
                col = 1
            }
            10 => {
                if j == 0 || s[j - 1] != 13 {
                    row += 1
                }
                col = 1
            }
            _ => col += 1,
        }
    }
    Ok((row, col))
}
fn offset(s: &[u16], p: &Pos) -> Res<usize> {
    let mut line = 1;
    let mut start = 0;
    while start < s.len() && line < p.line {
        if s[start] == 13 || s[start] == 10 {
            if s[start] == 13 && s.get(start + 1) == Some(&10) {
                start += 1
            }
            line += 1;
        }
        start += 1;
    }
    if line != p.line || p.col == 0 || p.col > MAX as u32 + 1 {
        return Err(111);
    }
    let at = start + p.col as usize - 1;
    if position(s, at)? != (p.line, p.col) {
        return Err(111);
    }
    Ok(at)
}
fn moved(old: usize, a: usize, z: usize, units: usize) -> usize {
    if old <= a {
        old
    } else if old >= z {
        old - (z - a) + units
    } else {
        a + units
    }
}

#[cfg(target_arch = "x86")]
mod native {
    use super::*;
    struct Heap(Ptr);
    impl Heap {
        unsafe fn new(size: usize) -> Res<Self> {
            Ok(Heap(nonnull(malloc(size), 791)?))
        }
        unsafe fn words(&mut self, n: usize) -> &mut [u16] {
            slice::from_raw_parts_mut(self.0.cast(), n)
        }
    }
    impl Drop for Heap {
        fn drop(&mut self) {
            unsafe { free(self.0) }
        }
    }

    unsafe fn source_matches(src: &[u16], expected: *const u16) -> Res<bool> {
        let bytes = Heap::new(3 * src.len() + 1)?;
        let mut n = 0;
        for ch in char::decode_utf16(src.iter().copied()) {
            let mut encoded = [0u8; 4];
            for &v in ch.map_err(|_| 110u32)?.encode_utf8(&mut encoded).as_bytes() {
                *bytes.0.cast::<u8>().add(n) = v;
                n += 1;
            }
        }
        let mut provider = NIL;
        let alg = [83u16, 72, 65, 50, 53, 54, 0];
        if BCryptOpenAlgorithmProvider(&mut provider, alg.as_ptr(), NIL, 0) != 0 {
            return Err(792);
        }
        let mut hash = [0u8; 32];
        let rc = BCryptHash(
            provider,
            NIL,
            0,
            bytes.0.cast(),
            n as u32,
            hash.as_mut_ptr(),
            32,
        );
        if BCryptCloseAlgorithmProvider(provider, 0) != 0 || rc != 0 {
            return Err(793);
        }
        let hex = b"0123456789abcdef";
        Ok(hash.iter().enumerate().all(|(i, &b)| {
            *expected.add(i * 2) == hex[(b >> 4) as usize] as u16
                && *expected.add(i * 2 + 1) == hex[(b & 15) as usize] as u16
        }))
    }

    struct Location {
        p: Pos,
        release: unsafe extern "thiscall" fn(*mut Pos),
    }
    impl Location {
        unsafe fn new(point: (u32, u32)) -> Res<Self> {
            let ctor: unsafe extern "thiscall" fn(*mut Pos, u32, u32) -> Ptr = transmute(symbol(
                b"core83.dll\0",
                b"??0TextPosition@core@@QAE@HH@Z\0",
            )?);
            let release = transmute::<Ptr, unsafe extern "thiscall" fn(*mut Pos)>(symbol(
                b"core83.dll\0",
                b"??1TextPosition@core@@UAE@XZ\0",
            )?);
            let mut p = Pos {
                v: NIL,
                line: 0,
                col: 0,
            };
            ctor(&mut p, point.0, point.1);
            Ok(Self { p, release })
        }
    }
    impl Drop for Location {
        fn drop(&mut self) {
            unsafe { (self.release)(&mut self.p) }
        }
    }
    struct Range(Location, Location);
    impl Range {
        unsafe fn at(s: &[u16], a: usize, z: usize) -> Res<Self> {
            Ok(Self(
                Location::new(position(s, a)?)?,
                Location::new(position(s, z)?)?,
            ))
        }
        unsafe fn get(editor: Ptr) -> Res<Self> {
            let mut r = Self(Location::new((1, 1))?, Location::new((1, 1))?);
            let f: unsafe extern "system" fn(Ptr, *mut Pos, *mut Pos, u32) =
                transmute(slot(editor, 17));
            f(editor, &mut r.0.p, &mut r.1.p, 0);
            Ok(r)
        }
        unsafe fn select(&self, editor: Ptr) {
            let f: unsafe extern "system" fn(Ptr, *const Pos, *const Pos, u32, u32) =
                transmute(slot(editor, 21));
            f(editor, &self.0.p, &self.1.p, 0, 0)
        }
        fn matches(&self, other: &Self) -> bool {
            let same = |a: &Pos, b: &Pos| (a.line, a.col) == (b.line, b.col);
            same(&self.0.p, &other.0.p) && same(&self.1.p, &other.1.p)
        }
    }

    impl Text {
        unsafe fn from_utf16(s: &[u16]) -> Res<Text> {
            let mut t = Text {
                tag: 0,
                data: 0,
                end: 0,
                tail: [0; 3],
            };
            let p = if s.len() < 10 {
                t.tag = s.len();
                ptr::from_mut(&mut t).cast::<usize>().add(1).cast::<u16>()
            } else {
                let bytes = 6 + 2 * s.len();
                let raw =
                    nonnull(malloc(if bytes < 4096 { bytes } else { bytes + 35 }), 791)? as usize;
                t.tag = 10;
                t.data = if bytes < 4096 {
                    raw
                } else {
                    let base = (raw + 35) & !31;
                    *((base - 4) as *mut usize) = raw;
                    base
                };
                *(t.data as *mut u32) = 1;
                t.end = t.data + bytes - 2;
                t.tail[0] = s.len() + 2;
                (t.data + 4) as *mut u16
            };
            for (i, &v) in s.iter().enumerate() {
                ptr::write_volatile(p.add(i), v)
            }
            *p.add(s.len()) = 0;
            Ok(t)
        }
        unsafe fn same(&self, expected: &[u16]) -> bool {
            let p = if self.tag < 10 && self.tag == expected.len() {
                ptr::from_ref(self).cast::<usize>().add(1).cast::<u16>()
            } else if self.tag == 10
                && self.data != 0
                && self.end == self.data + 4 + expected.len() * 2
            {
                (self.data + 4) as *const u16
            } else {
                return false;
            };
            expected.iter().enumerate().all(|(i, &x)| *p.add(i) == x)
        }
    }
    unsafe fn read_only(b: &Buffer) -> bool {
        let f: unsafe extern "system" fn(Ptr) -> u8 = transmute(slot(b.doc.0, 22));
        f(b.doc.0) != 0
    }
    unsafe fn flags(b: &Buffer) -> u32 {
        (if b.dirty() { 4 } else { 0 }) | (if read_only(b) { 16 } else { 32 })
    }

    unsafe fn apply(b: &Buffer, request: Request, p: *mut u32, before: &[u16]) -> Res<()> {
        let t = request.target;
        let editor = b.editor.0;
        let (a, z, n) = (*p.add(6) as usize, *p.add(7) as usize, *p.add(8) as usize);
        if a > z
            || !boundary(before, a)
            || !boundary(before, z)
            || n > MAX
            || before.len() - (z - a) + n > MAX
        {
            return Err(110);
        }
        let desired = Range::at(before, a, z)?;
        if read_only(b) {
            return Err(108);
        }
        let version = t.version.load(Ordering::Acquire);
        if version == u32::MAX
            || version != *p.add(14)
            || !source_matches(before, p.add(42).cast::<u16>().add(1))?
        {
            return Err(109);
        }
        let replacement = slice::from_raw_parts(p.add(75).cast::<u16>(), n);
        if replacement.contains(&0)
            || replacement.contains(&13)
            || char::decode_utf16(replacement.iter().copied()).any(|x| x.is_err())
        {
            return Err(110);
        }
        let value = Text::from_utf16(replacement)?;
        let (mut tmp, mut check) = (Heap::new(MAX * 2)?, Heap::new(MAX * 2)?);
        // Initialize storage before constructing a mutable slice of integers.
        ptr::write_bytes(tmp.0.cast::<u16>(), 0, before.len() - (z - a) + n);
        let next = tmp.words(before.len() - (z - a) + n);
        for (dst, &v) in next
            .iter_mut()
            .zip(before[..a].iter().chain(replacement).chain(&before[z..]))
        {
            ptr::write_volatile(dst, v)
        }
        if next == before {
            return Err(110);
        }
        let old = Range::get(editor)?;
        let restore = Range::at(
            next,
            moved(offset(before, &old.0.p)?, a, z, n),
            moved(offset(before, &old.1.p)?, a, z, n),
        )?;
        request.check(p)?;
        desired.select(editor);
        let preflight = (|| -> Res<()> {
            if !desired.matches(&Range::get(editor)?) {
                return Err(112);
            }
            let mut selected = Text::from_utf16(&[])?;
            let get: unsafe extern "system" fn(Ptr, *mut Text) = transmute(slot(editor, 18));
            get(editor, &mut selected);
            if !selected.same(&before[a..z]) {
                return Err(112);
            }
            let len = b.copy(check.0.cast(), MAX)?;
            if check.words(len) != before
                || read_only(b)
                || version != t.version.load(Ordering::Acquire)
            {
                return Err(111);
            }
            request.check(p)
        })();
        if let Err(code) = preflight {
            old.select(editor);
            return Err(code);
        }
        // No second attempt is allowed past this instruction, even on a failed readback.
        let set: unsafe extern "system" fn(Ptr, *const Text) = transmute(slot(editor, 19));
        *p.add(13) = 1;
        set(editor, &value);
        t.version.fetch_add(1, Ordering::AcqRel);
        let len = b.copy(check.0.cast(), MAX)?;
        if check.words(len) != next {
            return Err(113);
        }
        restore.select(editor);
        if !restore.matches(&Range::get(editor)?) {
            return Err(114);
        }
        // The text may have changed again during selection restoration.
        let len = b.copy(check.0.cast(), MAX)?;
        if check.words(len) != next || !b.dirty() || read_only(b) {
            return Err(113);
        }
        Ok(())
    }

    unsafe fn dispatch(p: *mut u32, req: Request) -> Res<()> {
        // This is an extra refusal, not evidence of version or ownership.
        // The qualified caller must still check both before granting access.
        let current = GetModuleHandleA(ptr::null());
        if current.is_null() || GetModuleHandleA(b"1cv8.exe\0".as_ptr()) != current {
            return Err(DENIED);
        }
        let target = req.target;
        let b = module_buffer(
            &target.id,
            &target.property,
            target.dll,
            target.helper,
            target.module,
        )?;
        let mut scratch = Heap::new(MAX * size_of::<u16>())?;
        let len = b.copy(scratch.0.cast(), MAX)?;
        let before = scratch.words(len);
        *p.add(11) = flags(&b);
        let outcome = if req.op == 1 {
            *p.add(14) = target.version.load(Ordering::Acquire);
            Ok(())
        } else {
            apply(&b, req, p, before)
        };
        *p.add(12) = flags(&b);
        if *p.add(13) == 1 {
            *p.add(10) = b.copy(p.add(75).cast(), MAX)? as u32;
        } else {
            *p.add(10) = len as u32;
            for (i, &v) in before.iter().enumerate() {
                ptr::write_volatile(p.add(75).cast::<u16>().add(i), v)
            }
        }
        req.check(p)?;
        outcome
    }

    /// # Safety
    /// Synchronous calls by the qualified owner in its own 8.3.18.1208 x86
    /// artificial FileDB only. The owner pins the process, exact platform
    /// images, editor thread, open module, lease, dirty work and journal.
    /// The packet is exclusive, initialized, aligned storage of SIZE bytes.
    /// The callback must bind word 4 to that exact immutable request, return
    /// 1 only while authorized (never with an unresolved operation), and
    /// neither mutate the packet nor yield control of the editor. No callback
    /// may unwind. The owner retains its durable intent until independent
    /// readback and must not retry an uncertain edit, including after restart.
    #[no_mangle]
    pub unsafe extern "C" fn lab(p: *mut u32, permit: Option<Permit>) -> u32 {
        let mut reservation = match Reservation::acquire(&STATE) {
            Ok(held) => held,
            Err(error) => return error,
        };
        let request = match authorize(p, permit) {
            Ok(req) => req,
            Err(error) => return reservation.finish(false, Err(error)),
        };
        let outcome = dispatch(p, request);
        reservation.finish(*p.add(13) != 0, outcome)
    }
}
