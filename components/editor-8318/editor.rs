//! Windows x86 only, 8.3.18.1208. Two fixed artificial CommonModule objects.
//! This library provides neither an owner nor a connection to a process.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(all(test, not(target_arch = "x86")), allow(dead_code, unused_imports))]
#[cfg(not(all(windows, any(test, all(target_arch = "x86", target_env = "msvc")))))]
compile_error!("Build the library for i686-pc-windows-msvc");

mod writer;
use core::{
    ffi::c_void,
    mem::transmute,
    ptr,
    sync::atomic::{AtomicU32, Ordering},
};
use windows_link::link;
use windows_sys::core::{IUnknown_Vtbl, GUID};

type Ptr = *mut c_void;
type Res<T> = Result<T, u32>;
const NIL: Ptr = ptr::null_mut();
const EDIT: GUID = GUID::from_u128(0x9eaef404_78d2_4841_8332_3c3166212dcd);
const MOD: GUID = GUID::from_u128(0x963ce56b_fcf9_4e6d_8ebc_374721b63aba);
const PROP: GUID = GUID::from_u128(0xd5963243_262e_4398_b4d7_fb16d06484f6);
const DOC: GUID = GUID::from_u128(0x425ee300_9dd3_11d4_84ae_008048da06df);
const ROOT: GUID = GUID::from_u128(0x218b5d00_7e10_486f_874c_73c2368ed5da);
const MODULES: [GUID; 2] = [
    GUID::from_u128(0x1018d9df_0585_5998_bde4_f8f96fbcaebb),
    GUID::from_u128(0xa65b2bcd_f102_5884_a6c7_f799a793c84b),
];
link!("kernel32.dll" "system" fn GetModuleHandleA(s:*const u8)->Ptr);
link!("kernel32.dll" "system" fn GetProcAddress(m:Ptr,n:*const u8)->Ptr);
link!("ucrtbase.dll" "C" fn free(p:Ptr));

// The normal MSVC toolchain supplies the DLL entry point and compiler CRT helpers.
#[cfg(not(test))]
#[link(name = "msvcrt")]
extern "C" {}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop()
    }
}

unsafe fn symbol(dll: &[u8], name: &[u8]) -> Res<Ptr> {
    let m = GetModuleHandleA(dll.as_ptr());
    if m.is_null() {
        return Err(701);
    }
    nonnull(GetProcAddress(m, name.as_ptr()), 702)
}
fn nonnull(v: Ptr, code: u32) -> Res<Ptr> {
    if v.is_null() {
        Err(code)
    } else {
        Ok(v)
    }
}
unsafe fn slot(p: Ptr, i: usize) -> Ptr {
    *(*(p as *const *const Ptr)).add(i)
}
unsafe fn known(p: Ptr, dll: &[u8], offset: usize) -> bool {
    let base = GetModuleHandleA(dll.as_ptr());
    !base.is_null() && *(p as *const usize) == base as usize + offset
}
unsafe fn vtbl(p: Ptr) -> &'static IUnknown_Vtbl {
    &**(p as *const *const IUnknown_Vtbl)
}
struct Owned(Ptr);
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe {
            (vtbl(self.0).Release)(self.0);
        }
    }
}
unsafe fn qi(p: Ptr, g: &GUID, err: u32) -> Res<Owned> {
    let mut out = NIL;
    if (vtbl(p).QueryInterface)(p, g, &mut out) != 0 {
        return Err(err);
    }
    Ok(Owned(nonnull(out, err)?))
}
unsafe fn output(p: Ptr, i: usize, err: u32) -> Res<Owned> {
    let mut out = NIL;
    let f: unsafe extern "system" fn(Ptr, *mut Ptr) -> u32 = transmute(slot(p, i));
    f(p, &mut out);
    Ok(Owned(nonnull(out, err)?))
}
unsafe fn simple(p: Ptr, i: usize) -> Ptr {
    let f: unsafe extern "system" fn(Ptr) -> Ptr = transmute(slot(p, i));
    f(p)
}
unsafe fn same_id(p: Ptr, id: &GUID) -> bool {
    let x = simple(p, 5) as *const GUID;
    !x.is_null()
        && (*x).data1 == id.data1
        && (*x).data2 == id.data2
        && (*x).data3 == id.data3
        && (*x).data4 == id.data4
}

struct Buffer {
    manager: Owned,
    editor: Owned,
    doc: Owned,
}
// The owner must already hold the requested open document on this thread.
// There is no command here to open a configuration.
unsafe fn module_buffer(
    id: &GUID,
    property: &GUID,
    image: &[u8],
    helper_table: usize,
    module_table: usize,
) -> Res<Buffer> {
    let current: unsafe extern "C" fn() -> Ptr = transmute(symbol(
        b"core83.dll\0",
        b"?current_process@core@@YAPAVSCOM_Process@1@XZ\0",
    )?);
    let process = nonnull(current(), 720)?;
    let get: unsafe extern "system" fn(Ptr, *const GUID) -> Ptr = transmute(slot(process, 14));
    let service = qi(nonnull(get(process, &EDIT), 721)?, &EDIT, 722)?;
    if !known(service.0, b"frntend.dll\0", 12878988) {
        return Err(723);
    }
    let ui = output(service.0, 16, 724)?;
    let root = nonnull(simple(ui.0, 26), 725)?;
    if !same_id(root, &ROOT) {
        return Err(726);
    }
    let lookup: unsafe extern "system" fn(Ptr, *const GUID) -> Ptr = transmute(slot(root, 49));
    let object = nonnull(lookup(root, id), 727)?;
    if !same_id(object, id) {
        return Err(728);
    }
    let helper: unsafe extern "system" fn(Ptr, *mut Ptr, Ptr) -> u32 =
        transmute(slot(service.0, 4));
    let mut h = NIL;
    helper(service.0, &mut h, object);
    let h = Owned(nonnull(h, 729)?);
    if !known(h.0, image, helper_table) {
        return Err(730);
    }
    let m = qi(h.0, &MOD, 731)?;
    if !known(m.0, image, module_table) {
        return Err(732);
    }
    let open: unsafe extern "system" fn(Ptr, *mut Ptr, *const GUID, *mut u32, *mut Ptr) -> u32 =
        transmute(slot(m.0, 11));
    let (mut manager, mut editor, mut flags) = (NIL, NIL, 0x10101u32);
    open(m.0, &mut manager, property, &mut flags, &mut editor);
    let manager = Owned(nonnull(manager, 733)?);
    let editor = Owned(nonnull(editor, 734)?);
    if !known(manager.0, b"txtedt.dll\0", 0x46dc4) || !known(editor.0, b"txtedui.dll\0", 0x10db3c) {
        return Err(735);
    }
    let doc = qi(manager.0, &DOC, 736)?;
    Ok(Buffer {
        manager,
        editor,
        doc,
    })
}

#[repr(C)]
struct Text {
    tag: usize,
    data: usize,
    end: usize,
    tail: [usize; 3],
}
#[cfg(target_arch = "x86")]
const _: () = assert!(core::mem::size_of::<Text>() == 24);
impl Drop for Text {
    fn drop(&mut self) {
        if self.tag == 10 && self.data != 0 {
            unsafe {
                if (*(self.data as *const AtomicU32)).fetch_sub(1, Ordering::AcqRel) == 1 {
                    let base = if self.end.wrapping_sub(self.data) + 2 >= 4096 {
                        *((self.data - 4) as *const usize)
                    } else {
                        self.data
                    };
                    free(base as Ptr);
                }
            }
        }
    }
}

impl Buffer {
    unsafe fn dirty(&self) -> bool {
        let f: unsafe extern "system" fn(Ptr) -> u8 = transmute(slot(self.doc.0, 8));
        f(self.doc.0) != 0
    }
    #[cfg(target_arch = "x86")]
    unsafe fn copy(&self, out: *mut u16, capacity: usize) -> Res<usize> {
        let tm = nonnull(simple(self.manager.0, 10), 740)?;
        // TextManager::save(BasicString&) serializes only to an in-memory string.
        let serialize:unsafe extern "thiscall" fn(Ptr,*mut Text)->u8=transmute(symbol(b"core83.dll\0",b"?save@TextManager@core@@QAE_NAAV?$basic_string@_SU?$fix_char_traits@_S@stdx@@V?$allocator@_S@std@@@stdx@@@Z\0")?);
        let mut s = Text {
            tag: 0,
            data: 0,
            end: 0,
            tail: [0; 3],
        };
        if serialize(tm, &mut s) == 0 {
            return Err(741);
        }
        let (p, len) = if s.tag < 10 {
            // The inline string spans all five words after the tag. Derive
            // its pointer from the complete object so all five are in bounds.
            (
                ptr::from_ref(&s).cast::<usize>().add(1).cast::<u16>(),
                s.tag,
            )
        } else if s.tag == 10 && s.data != 0 && s.end >= s.data + 4 && (s.end - s.data) % 2 == 0 {
            ((s.data + 4) as *const u16, (s.end - s.data - 4) / 2)
        } else {
            return Err(742);
        };
        if len > capacity {
            return Err(743);
        }
        for i in 0..len {
            ptr::write_volatile(out.add(i), *p.add(i));
        }
        Ok(len)
    }
}

#[repr(C)]
struct Pos {
    v: Ptr,
    line: u32,
    col: u32,
}
unsafe fn equals(p: *const u16, expected: &[u8]) -> bool {
    expected
        .iter()
        .enumerate()
        .all(|(i, x)| *p.add(i) == *x as u16)
}
