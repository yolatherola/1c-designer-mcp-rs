//! This fixture is an ABI exercise, not a live 1C session.
use super::*;
use std::cell::Cell;
use std::path::Path;

pub(super) fn grant() -> Selection {
    let mut stamp = [FILETIME::default(); 4];
    let birth = unsafe {
        let [a,b,c,d] = &mut stamp;
        assert_ne!(GetProcessTimes(GetCurrentProcess(), a,b,c,d), 0);
        ((a.dwHighDateTime as u64) << 32) | a.dwLowDateTime as u64
    };
    Selection { pid:unsafe{GetCurrentProcessId()}, thread:unsafe{GetCurrentThreadId()},
        birth, version:BUILD, lease:[4;32], database:[2;32], config:CONFIG, parent:PARENT,
        form:FORM, property:PROPERTY, revision:3, document:5, buffer:7,
        dirty:true, artificial:true, pending:false }
}

#[derive(Default)]
struct Editor {
    modified: u8,
    failed: bool,
    data: [Vec<u16>;2],
    memory: [Vec<u32>;2],
    reads: usize,
}

unsafe extern "system" fn modified(ctx: *mut c_void) -> u8 {
    unsafe { (*ctx.cast::<Editor>()).modified }
}

unsafe extern "system" fn serialize(ctx: *mut c_void, dst: *mut Scratch) -> u8 {
    let editor = unsafe { &mut *ctx.cast::<Editor>() };
    if editor.failed || editor.reads >= 2 { return 0 }
    let i = editor.reads;
    editor.reads+=1;
    let units = &editor.data[i];
    let n=units.len();
    let dst = unsafe { &mut *dst };
    if n < 11 {
        dst.0 = [0,0,(11-n as u64)<<48];
        unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), dst.0.as_mut_ptr().cast(), n); }
    } else {
        let memory = &mut editor.memory[i];
        memory.resize(1+(n+1).div_ceil(2),0);
        memory[0]=1;
        unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), memory.as_mut_ptr().add(1).cast(), n); }
        dst.0 = [memory.as_ptr().expose_provenance() as u64, n as u64, (1<<63)|n as u64];
    }
    1
}

struct Service {
    editor: Box<Editor>,
    other: Box<Editor>,
    expected: Selection,
    checks: Cell<usize>,
    drift: Option<usize>,
    switch: bool,
}
impl Service {
    fn new(text: &str) -> Self {
        Self {
            editor: Box::new(Editor { modified:1, data:std::array::from_fn(|_|text.encode_utf16().collect()),
                ..Default::default() }),
            other: Box::default(), expected:grant(), checks:Cell::new(0), drift:None, switch:false,
        }
    }

    fn sample(&mut self, s: Selection) -> Check<Snapshot> {
        unsafe { capture(self, s, &mut buffers(), &Api{serialize,modified}) }
    }
}

fn buffers() -> [Scratch;2] { std::array::from_fn(|_|Scratch([0,0,11<<48])) }

impl super::sealed::Verified for Service {
    fn retire(&mut self) { self.editor.failed = true; }
}
unsafe impl Owner for Service {
    fn current(&mut self) -> Check<(Selection,NonNull<c_void>)> {
        let step=self.checks.get()+1;
        self.checks.set(step);
        let mut s=self.expected;
        if self.drift==Some(step) { s.revision+=1; }
        let editor=if self.switch && step==4 { &mut self.other } else { &mut self.editor };
        Ok((s,NonNull::from(editor.as_mut()).cast()))
    }
}

#[test]
fn reject_unqualified_test_process_before_owner_query() {
    let bin=Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut service=Service::new("unused");
    let res=unsafe { read_form(&mut service,bin,grant(),&mut buffers()) };
    assert_eq!(res.err(),Some("DESIGNER"));
    assert_eq!(service.checks.get(),0);
    assert!(service.editor.failed);
}

// Synthetic BSL. No installation, metadata export or external module is needed.
const MODULE: &str = "Процедура Пример()\r\n    Сообщить(\"Учебная строка\");\r\nКонецПроцедуры\r\n";

#[test]
fn read_two_in_memory_samples_and_keep_dirty_text_exact() {
    let text=MODULE;
    let dirty=format!("{text}\r\n// Несохранённый текст 🚀\r\n");
    for body in ["","ж","12345678😀","12345678901",text,&dirty] {
        let mut service=Service::new(body);
        let result=service.sample(grant()).unwrap();
        assert_eq!(result.text,body);
        assert!(result.selection.dirty);
        assert_eq!(service.editor.reads,2);
        assert_eq!(service.checks.get(),4);
        assert_eq!(result.sha256[..],Sha256::digest(body.as_bytes())[..]);
    }
}

#[test]
fn reject_cross_revision_text_in_both_directions() {
    let changed = MODULE.replace("Учебная строка", "Проверено 🚀");
    assert_ne!(MODULE, changed);
    for (first,second) in [(MODULE, changed.as_str()), (changed.as_str(), MODULE)] {
        let mut service=Service::new(first);
        service.editor.data[1]=second.encode_utf16().collect();
        assert_eq!(service.sample(grant()).err(),Some("TEXT_DRIFT"));
        assert!(service.editor.failed);
    }
}

#[test]
fn reject_scope_and_owner_before_the_first_read() {
    let g=grant();
    for invalid in [Selection{config:PARENT,..g}, Selection{parent:FORM,..g},
        Selection{form:PROPERTY,..g}, Selection{property:FORM,..g}, Selection{revision:0,..g},
        Selection{version:[8,3,27,2490],..g}, Selection{lease:[0;32],..g},
        Selection{pid:g.pid+1,..g}, Selection{thread:g.thread+1,..g}, Selection{birth:g.birth+1,..g},
        Selection{database:[0;32],..g}, Selection{pending:true,..g}, Selection{artificial:false,..g},
        Selection{document:8,..g}, Selection{buffer:8,..g}, Selection{lease:[8;32],..g},
        Selection{database:[8;32],..g}, Selection{dirty:false,..g}] {
        let mut service=Service::new("x");
        assert!(service.sample(invalid).is_err());
        assert_eq!(service.editor.reads,0);
    }
}

#[test]
fn reject_drift_at_each_observation_even_for_the_same_text() {
    for step in 1..=4 {
        let mut service=Service::new("x");
        service.drift=Some(step);
        assert_eq!(service.sample(grant()).err(),Some("SELECTION_DRIFT"));
        assert_eq!(service.checks.get(),step);
    }
    let mut service=Service::new("x");
    service.switch=true;
    assert_eq!(service.sample(grant()).err(),Some("SELECTION_DRIFT"));
    let mut service=Service::new("x");
    service.editor.data[1]=vec![121];
    assert_eq!(service.sample(grant()).err(),Some("TEXT_DRIFT"));
    let mut service=Service::new("x");
    service.editor.modified=0;
    assert_eq!(service.sample(grant()).err(),Some("DIRTY_DRIFT"));
}

#[test]
fn reject_invalid_string_and_missing_response() {
    for invalid in [vec![0xd800],vec![0],vec![65;LIMIT+1]] {
        let mut service=Service::new("x");
        service.editor.data[0]=invalid;
        assert!(service.sample(grant()).is_err());
        assert_eq!(service.editor.reads,1);
    }
    let mut service=Service::new("x");
    service.editor.failed=true;
    assert_eq!(service.sample(grant()).err(),Some("READ"));
    assert_eq!(service.checks.get(),1);
    for invalid in [Scratch([0,0,12<<48]),Scratch([0,10,1<<63]),Scratch([0,0,1<<63])] {
        assert_eq!(unsafe{invalid.copy()}.err(),Some("STRING_LAYOUT"));
    }
}

#[test]
fn verify_image_accepts_matching_hash_and_rejects_unrelated_bytes() {
    // Use this crate's manifest as an inert file, never a platform image.
    let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let bytes = std::fs::read(&sample).unwrap();
    let pin = format!("{:x}", Sha256::digest(&bytes));
    verify_image(&sample, &pin).unwrap();
    for other in [EXE, CORE] {
        assert_eq!(verify_image(&sample, other), Err("IMAGE_PIN"));
    }
}
