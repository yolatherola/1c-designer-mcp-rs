//! Own in-process COM fixtures only. No platform launch or real document.
use super::*;
use crate::{Api, Scratch, capture, tests::grant};
use std::{any::Any, cell::Cell, rc::Rc};

const TAB: u128 = 0xa22786aa_5031_4625_9ee6_62cce7756461;

#[repr(C)]
struct Object {
    vt: *const c_void,
    storage: Box<dyn Any>,
    iid: GUID,
    id: GUID,
    link: Cell<*mut c_void>,
    peer: Cell<*mut c_void>,
    document: Cell<*mut c_void>,
    count: Cell<u32>,
    reject: Cell<bool>,
    edited: Cell<bool>,
    reads: Cell<u32>,
}

impl Object {
    fn new<T: 'static>(table:T, iid:GUID, id:u128) -> Rc<Self> {
        let storage = Box::new(table);
        Rc::new(Self {
            vt: (&*storage as *const T).cast(), storage, iid, id: GUID::from_u128(id),
            link:Cell::new(std::ptr::null_mut()), count:Cell::new(0),
            peer:Cell::new(std::ptr::null_mut()), document:Cell::new(std::ptr::null_mut()),
            reject:Cell::new(false), edited:Cell::new(true), reads:Cell::new(0),
        })
    }

    fn ptr(&self) -> Ptr { NonNull::from(self).cast() }
    fn point(&self, other:&Object) { self.link.set(other.ptr().as_ptr()); }
}

unsafe fn object<'a>(p:*mut c_void) -> &'a Object { unsafe { &*p.cast::<Object>() } }
unsafe extern "system" fn acquire(p:*mut c_void) -> u32 {
    let n=&unsafe { object(p) }.count;
    n.set(n.get()+1);
    n.get()
}
unsafe extern "system" fn release(p:*mut c_void) -> u32 {
    let n=&unsafe { object(p) }.count;
    n.set(n.get().wrapping_sub(1));
    n.get()
}
unsafe extern "system" fn qi(p:*mut c_void, id:*const GUID, out:*mut *mut c_void) -> i32 {
    let this=unsafe { object(p) };
    let requested=uuid(unsafe {&*id});
    if this.reject.get() { return -2147467262 }
    let result = if requested==uuid(&this.iid) {
        p
    } else if requested==uuid(&IID_IUnknown) {
        if uuid(&this.iid)==uuid(&EDITOR) { this.peer.get() } else { p }
    } else if !this.peer.get().is_null() &&
        requested==uuid(&unsafe {object(this.peer.get())}.iid) {
        this.peer.get()
    } else {
        return -2147467262;
    };
    if result.is_null() || unsafe {object(result)}.reject.get() { return -2147467262 }
    unsafe { *out=result; acquire(result); }
    0
}
unsafe extern "system" fn link(p:*mut c_void) -> *mut c_void {
    unsafe { object(p) }.link.get()
}
unsafe extern "system" fn id(p:*mut c_void) -> *const GUID {
    &unsafe { object(p) }.id
}
unsafe extern "system" fn context_object(p:*mut c_void, out:*mut *mut c_void) -> u32 {
    let target=unsafe {link(p)};
    if target.is_null() { return 1 }
    unsafe { acquire(target); *out=target; }
    0
}

fn context(form:&Object, property:u128) -> Rc<Object> {
    let result=Object::new(Context { base:base(), prefix:[std::ptr::null();3],
        object:context_object, unused:[std::ptr::null();3], property:id }, ASSISTANT, property);
    result.point(form);
    result
}

fn base() -> IUnknown_Vtbl {
    IUnknown_Vtbl { QueryInterface:qi, AddRef:acquire, Release:release }
}
fn md(uid:u128) -> Rc<Object> {
    Object::new(Metadata { base:base(), prefix:[std::ptr::null();2],
        id, unused:[std::ptr::null();2], parent:link },OBJECT,uid)
}
fn relation(parent:&Object) -> Rc<Object> {
    let edge=Object::new(Link { base:base(), object:link },PARENT_LINK,0);
    edge.point(parent);
    edge
}
unsafe extern "system" fn document(p:*mut c_void, out:*mut *mut c_void) -> u32 {
    let target=unsafe {object(p)}.document.get();
    if target.is_null() { return 1 }
    unsafe { acquire(target); *out=target; }
    0
}
fn control(manager:&Object) -> Rc<Object> {
    let c=Object::new(TextEditor { base:base(), document, manager:link },EDITOR,0);
    c.point(manager);
    c
}
fn frame(editor:&Object, text:&Object, tab:u128) -> Rc<Object> {
    let f=Object::new(Frame {base:base(), unused:std::ptr::null(), id}, FRAME, tab);
    editor.peer.set(f.ptr().as_ptr());
    editor.document.set(text.ptr().as_ptr());
    f.peer.set(editor.ptr().as_ptr());
    f
}
fn layout(view:&Object) -> Rc<Object> {
    let tabs=Object::new(Layout {base:base(), prefix:[std::ptr::null();11], active:link},LAYOUT,0);
    tabs.point(view);
    tabs
}

struct Lab {
    active: Selection,
    // Root, link, parent, link, form, editor, document, buffer and replacements.
    all: Vec<Rc<Object>>,
    steps:usize,
    fault:&'static str,
}

impl Lab {
    fn new(fault:&'static str) -> Self {
        let s=grant();
        let root=md(s.config);
        let to_root=relation(&root);
        let parent=md(s.parent);
        parent.point(&to_root);
        let to_parent=relation(&parent);
        let form=md(s.form);
        form.point(&to_parent);
        let replacement=md(s.form);
        replacement.point(&to_parent);
        let manager=md(0);
        let other_manager=md(0);
        let editor=control(&manager);
        let other_editor=control(&manager);
        let text=Object::new(DocumentText { base:base(), unused:[std::ptr::null();7], manager:link },TEXT,0);
        text.point(&manager);
        let binding=context(&form,s.property);
        let another=context(&form,s.property);
        let view=frame(&editor,&text,TAB);
        let replacement_view=frame(&other_editor,&text,TAB);
        let tabs=layout(&view);
        let replaced_tabs=layout(&view);
        let same_buffer=Object::new(DocumentText {base:base(),unused:[std::ptr::null();7],manager:link},TEXT,0);
        same_buffer.point(&manager);
        Self { active:s, all:vec![root,to_root,parent,to_parent,form,editor,text,manager,
            replacement,other_editor,other_manager,binding,another,view,replacement_view,
            tabs,replaced_tabs,same_buffer], steps:0, fault }
    }
    fn released(&self) { assert!(self.all.iter().all(|v| v.count.get()==0)); }
}

unsafe impl Source for Lab {
    fn selected(&mut self) -> Check<Active> {
        self.steps+=1;
        let v=&self.all;
        let mut a=Active { selection:self.active, form:v[4].ptr(), layout:v[15].ptr(),
            document_text:v[6].ptr(), document_context:v[11].ptr() };
        if self.steps==4 {
            match self.fault {
                "switch" => { a.form=v[8].ptr(); v[11].point(&v[8]); },
                "other_form" => v[11].point(&v[8]),
                "context" => a.document_context=v[12].ptr(),
                "editor" => v[15].point(&v[14]),
                "layout" => a.layout=v[16].ptr(),
                "closed" => v[15].link.set(std::ptr::null_mut()),
                "attached" => v[5].document.set(v[17].ptr().as_ptr()),
                "changed_both" => { v[5].document.set(v[17].ptr().as_ptr()); a.document_text=v[17].ptr(); },
                "manager" => { v[5].point(&v[10]); v[6].point(&v[10]); },
                "document" => v[6].point(&v[10]),
                "revision" => a.selection.revision+=2,
                "pending" => a.selection.pending=true,
                "lease" => a.selection.lease[0]^=1,
                "missing" => return Err("NOT_SELECTED"),
                _ => (),
            }
        }
        Ok(a)
    }
}

unsafe extern "system" fn dirty(ptr:*mut c_void) -> u8 {
    u8::from(unsafe {object(ptr)}.edited.get())
}
unsafe extern "system" fn text(ptr:*mut c_void, out:*mut Scratch) -> u8 {
    let manager=unsafe {object(ptr)};
    manager.reads.set(manager.reads.get()+1);
    let dst=unsafe {&mut *out};
    let units="Модуль🚀".encode_utf16().collect::<Vec<_>>();
    dst.0=[0,0,(11-units.len() as u64)<<48];
    unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), dst.0.as_mut_ptr().cast(), units.len()); }
    1
}
fn sample(owner:&mut impl Owner) -> Check<crate::Snapshot> {
    let mut scratch=std::array::from_fn(|_| Scratch([0,0,11<<48]));
    unsafe { capture(owner, grant(), &mut scratch, &Api {serialize:text, modified:dirty}) }
}

#[test]
fn no_object_queries_outside_a_qualified_designer() {
    let mut lab=Lab::new("");
    let bin=Path::new(env!("CARGO_MANIFEST_DIR"));
    assert_eq!(ActiveOwner::bind(&mut lab,bin,grant(),TAB).err(),Some("DESIGNER"));
    assert_eq!(lab.steps,0);
    lab.released();
}

#[test]
fn both_text_reads_share_the_same_five_object_identities() {
    let mut lab=Lab::new("");
    let refs=lab.all.clone();
    {
        let mut selected=ActiveOwner::start(&mut lab,grant(),TAB).unwrap();
        assert_eq!(sample(&mut selected).unwrap().text,"Модуль🚀");
        let (seen,_)=selected.current().unwrap();
        assert!(seen==grant());
        for (i,p) in refs.iter().enumerate() {
            assert_eq!(p.count.get(), u32::from(matches!(i,4|6|11|13|15)));
        }
    }
    assert_eq!(lab.steps,6);
    assert_eq!(lab.all[7].reads.get(),2);
    lab.released();
}

#[test]
fn borrowed_links_and_query_failures_never_lose_references() {
    for index in (0..7).chain([11,13,15]) {
        let mut lab=Lab::new("");
        lab.all[index].reject.set(true);
        assert_eq!(ActiveOwner::start(&mut lab,grant(),TAB).err(),Some("NO_INTERFACE"));
        lab.released();
    }
    for (from,to,error) in [
        (4,None,"MISSING_LINK"),(3,None,"MISSING_PARENT"),(2,None,"MISSING_LINK"),
        (3,Some(0),"PARENT_ID"),(1,Some(4),"CONFIG_ID"),(0,Some(1),"CONFIG_PARENT"),
        (5,None,"NO_MANAGER"),(6,None,"OTHER_BUFFER"),(5,Some(10),"OTHER_BUFFER"),
        (11,None,"CONTEXT_OBJECT"),(11,Some(8),"DOCUMENT_FORM")
    ] {
        let mut lab=Lab::new("");
        lab.all[from].link.set(to.map_or(std::ptr::null_mut(),|n:usize| lab.all[n].ptr().as_ptr()));
        assert_eq!(ActiveOwner::start(&mut lab,grant(),TAB).err(),Some(error));
        lab.released();
    }
    let mut lab=Lab::new("");
    lab.all[4]=md(grant().parent);
    assert_eq!(ActiveOwner::start(&mut lab,grant(),TAB).err(),Some("FORM_ID"));
    lab.released();
    let mut lab=Lab::new("");
    lab.all[11]=context(&lab.all[4],grant().form);
    assert_eq!(ActiveOwner::start(&mut lab,grant(),TAB).err(),Some("DOCUMENT_PROPERTY"));
    lab.released();
}

#[test]
fn no_fallback_for_a_closed_or_mismatched_active_tab() {
    for (view,expected,steps) in [(0,"VIEW_ID",0), (TAB+1,"VIEW_ID",1), (TAB,"NO_ACTIVE_VIEW",1)] {
        let mut lab=Lab::new("");
        if view==TAB { lab.all[15].link.set(std::ptr::null_mut()); }
        assert_eq!(ActiveOwner::start(&mut lab,grant(),view).err(),Some(expected));
        assert_eq!(lab.steps,steps);
        assert_eq!(lab.all[7].reads.get(),0);
        lab.released();
    }
}

#[test]
fn active_view_and_editor_must_have_one_canonical_identity() {
    let mut lab=Lab::new("");
    lab.all[5].peer.set(lab.all[14].ptr().as_ptr());
    assert_eq!(ActiveOwner::start(&mut lab,grant(),TAB).err(),Some("VIEW_EDITOR"));
    assert_eq!(lab.all[7].reads.get(),0);
    lab.released();
}

#[test]
fn an_equal_raw_manager_does_not_authorize_another_document() {
    for (target,error) in [(None,"EDITOR_DOCUMENT"), (Some(17),"OTHER_DOCUMENT")] {
        let mut lab=Lab::new("");
        assert_eq!(lab.all[6].link.get(),lab.all[17].link.get());
        lab.all[5].document.set(target.map_or(std::ptr::null_mut(),|n:usize| lab.all[n].ptr().as_ptr()));
        assert_eq!(ActiveOwner::start(&mut lab,grant(),TAB).err(),Some(error));
        assert_eq!(lab.all[7].reads.get(),0);
        lab.released();
    }
}

#[test]
fn mismatched_dirty_flag_retires_the_binding_without_reading_text() {
    let mut lab=Lab::new("");
    let manager=lab.all[7].clone();
    {
        let mut selected=ActiveOwner::start(&mut lab,grant(),TAB).unwrap();
        manager.edited.set(false);
        assert_eq!(sample(&mut selected).err(), Some("DIRTY_DRIFT"));
        manager.edited.set(true);
        assert_eq!(sample(&mut selected).err(), Some("BINDING_RETIRED"));
        assert_eq!(manager.reads.get(),0);
    }
    lab.released();
}

#[test]
fn switch_between_reads_retires_selection_and_suppresses_second_read() {
    for (fault,error) in [
        ("switch","DOCUMENT_DRIFT"), ("editor","DOCUMENT_DRIFT"),
        ("layout","DOCUMENT_DRIFT"), ("closed","NO_ACTIVE_VIEW"),
        ("attached","OTHER_DOCUMENT"), ("changed_both","DOCUMENT_DRIFT"),
        ("context","DOCUMENT_DRIFT"), ("other_form","DOCUMENT_FORM"),
        ("manager","DOCUMENT_DRIFT"), ("document","OTHER_BUFFER"),
        ("revision","SELECTION_DRIFT"), ("pending","SELECTION_DRIFT"),
        ("lease","SELECTION_DRIFT"), ("missing","NOT_SELECTED")
    ] {
        let mut lab=Lab::new(fault);
        {
            let mut selected=ActiveOwner::start(&mut lab,grant(),TAB).unwrap();
            assert_eq!(sample(&mut selected).err(), Some(error),"{fault}");
            assert_eq!(selected.current().err(),Some("BINDING_RETIRED"));
        }
        assert_eq!(lab.steps,4);
        assert_eq!(lab.all[7].reads.get(),1);
        assert_eq!(lab.all[10].reads.get(),0);
        lab.released();
    }
}
