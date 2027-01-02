//! Borrow the active document under the owner's lock. No discovery, activation,
//! opening another view, saving, or selection changes.
use super::{Check, Owner, Selection, api, process};
use std::{ffi::c_void, marker::PhantomData, path::Path, ptr::NonNull};
use windows_sys::core::{GUID, IID_IUnknown, IUnknown_Vtbl};

type Ptr = NonNull<c_void>;
type Borrow = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
const OBJECT: GUID = GUID::from_u128(0x12bfddd0_36cc_11d4_940f_008048da11f9);
const PARENT_LINK: GUID = GUID::from_u128(0x6f00d0f0_4dad_11d4_9415_008048da11f9);
const EDITOR: GUID = GUID::from_u128(0xe82efaf1_28b8_11d5_b08a_008048da0765);
const TEXT: GUID = GUID::from_u128(0x2663f1e1_db40_11d4_b009_004095e12de6);
const ASSISTANT: GUID = GUID::from_u128(0x171bfe39_267e_4690_bd45_4c4b5f5ef973);
const LAYOUT: GUID = GUID::from_u128(0x3a1dace0_8ad3_11d4_84a6_008048da06df);
const FRAME: GUID = GUID::from_u128(0x7c27c850_a0f4_11d4_84af_008048da06df);

// Partial read-only declarations for .1859 x64. No conversion from a byte
// offset or user-supplied method index. Unused methods are never called.
#[repr(C)]
struct Metadata {
    base: IUnknown_Vtbl,
    prefix: [*const c_void; 2],
    id: unsafe extern "system" fn(*mut c_void) -> *const GUID,
    unused: [*const c_void; 2],
    parent: Borrow,
}
#[repr(C)]
struct Link {
    base: IUnknown_Vtbl,
    object: Borrow,
}
#[repr(C)]
struct Layout {
    base: IUnknown_Vtbl,
    prefix: [*const c_void; 11],
    active: Borrow,
}
#[repr(C)]
struct Frame {
    base: IUnknown_Vtbl,
    unused: *const c_void,
    id: unsafe extern "system" fn(*mut c_void) -> *const GUID,
}
#[repr(C)]
struct TextEditor {
    base: IUnknown_Vtbl,
    document: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> u32,
    manager: Borrow,
}
#[repr(C)]
struct DocumentText {
    base: IUnknown_Vtbl,
    unused: [*const c_void; 7],
    manager: Borrow,
}
#[repr(C)]
struct Context {
    base: IUnknown_Vtbl,
    prefix: [*const c_void; 3],
    object: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> u32,
    unused: [*const c_void; 3],
    property: unsafe extern "system" fn(*mut c_void) -> *const GUID,
}

fn uuid(id: &GUID) -> u128 {
    (u128::from(id.data1) << 96) | (u128::from(id.data2) << 80) |
    (u128::from(id.data3) << 64) | u128::from(u64::from_be_bytes(id.data4))
}

// QueryInterface, context.object and editor.document own one reference.
// Parent links, active child and raw managers are borrowed under the lock.
struct Ref<T> {
    ptr: Ptr,
    table: NonNull<T>,
}

impl<T> Ref<T> {
    fn v(&self) -> &T { unsafe { self.table.as_ref() } }
    fn raw(&self) -> *mut c_void { self.ptr.as_ptr() }
}

impl<T> Drop for Ref<T> {
    fn drop(&mut self) {
        unsafe { (self.table.cast::<IUnknown_Vtbl>().as_ref().Release)(self.raw()); }
    }
}

// SAFETY: p implements IUnknown and a successful query for iid returns T.
unsafe fn query<T>(p: Ptr, iid: &GUID) -> Check<Ref<T>> {
    let v = unsafe { p.cast::<*const IUnknown_Vtbl>().as_ptr().read().as_ref() }
        .ok_or("NO_INTERFACE")?;
    let mut out = std::ptr::null_mut();
    let code = unsafe { (v.QueryInterface)(p.as_ptr(), iid, &mut out) };
    if code != 0 { return Err("NO_INTERFACE") }
    unsafe { take(out) }
}

// SAFETY: the callee transferred one live reference of type T.
unsafe fn take<T>(out:*mut c_void) -> Check<Ref<T>> {
    let ptr = Ptr::new(out).ok_or("NO_INTERFACE")?;
    let table = NonNull::new(unsafe { ptr.cast::<*mut T>().as_ptr().read() })
        .ok_or("NO_INTERFACE")?;
    Ok(Ref { ptr, table })
}

impl Ref<Metadata> {
    fn id(&self) -> Check<u128> {
        unsafe { (self.v().id)(self.raw()).as_ref() }.map(uuid).ok_or("MISSING_ID")
    }

    fn parent(&self) -> Check<Self> {
        let p = Ptr::new(unsafe { (self.v().parent)(self.raw()) }).ok_or("MISSING_LINK")?;
        let link: Ref<Link> = unsafe { query(p, &PARENT_LINK) }?;
        let object = Ptr::new(unsafe { (link.v().object)(link.raw()) }).ok_or("MISSING_PARENT")?;
        unsafe { query(object, &OBJECT) }
    }
}

/// All four references are borrowed IUnknowns held by the same live selection.
/// The layout is the selected module's immediate tab container. The text
/// and assistant interfaces come independently from the selected document.
pub struct Active {
    pub selection: Selection,
    pub form: NonNull<c_void>,
    pub layout: NonNull<c_void>,
    pub document_text: NonNull<c_void>,
    pub document_context: NonNull<c_void>,
}

/// # Safety
/// Implement only within the qualified artificial FileDB owner. Re-observe
/// selection, property, revision, owner, lease, database, dirty and pending
/// state on every call. Hold the selected view and its independent document
/// references on this thread under one lock for the entire binding. Objects
/// must follow the exact .1859 ABI, including borrowed parents and GUIDs,
/// a borrowed active view, and one owned reference per successful
/// context.object and editor.document call (null output on failure).
/// No pointers from a profile, MCP request or another process are accepted.
pub unsafe trait Source {
    fn selected(&mut self) -> Check<Active>;
}

struct Identity {
    form: Ref<IUnknown_Vtbl>,
    layout: Ref<IUnknown_Vtbl>,
    editor: Ref<IUnknown_Vtbl>,
    text: Ref<IUnknown_Vtbl>,
    context: Ref<IUnknown_Vtbl>,
    manager: Ptr,
}
impl Identity {
    fn matches(&self, next: &Self) -> bool {
        self.form.ptr == next.form.ptr && self.layout.ptr == next.layout.ptr &&
        self.editor.ptr == next.editor.ptr &&
        self.text.ptr == next.text.ptr && self.context.ptr == next.context.ptr &&
        self.manager == next.manager
    }
}

// SAFETY: the four pointers are supplied by the immediate Source call.
unsafe fn resolve(a: &Active, expected_view: u128) -> Check<Identity> {
    let form: Ref<Metadata> = unsafe { query(a.form, &OBJECT) }?;
    if form.id()? != a.selection.form { return Err("FORM_ID") }
    let parent = form.parent()?;
    if parent.id()? != a.selection.parent { return Err("PARENT_ID") }
    let root = parent.parent()?;
    if root.id()? != a.selection.config { return Err("CONFIG_ID") }
    if !unsafe { (root.v().parent)(root.raw()) }.is_null() { return Err("CONFIG_PARENT") }

    let context: Ref<Context> = unsafe { query(a.document_context, &ASSISTANT) }?;
    let property = unsafe { (context.v().property)(context.raw()).as_ref() };
    if property.map(uuid) != Some(a.selection.property) { return Err("DOCUMENT_PROPERTY") }
    let mut object = std::ptr::null_mut();
    if unsafe { (context.v().object)(context.raw(), &mut object) } != 0 {
        return Err("CONTEXT_OBJECT")
    }
    let bound: Ref<IUnknown_Vtbl> = unsafe { take(object) }?;
    let linked: Ref<IUnknown_Vtbl> = unsafe { query(bound.ptr, &IID_IUnknown) }?;
    let selected: Ref<IUnknown_Vtbl> = unsafe { query(a.form, &IID_IUnknown) }?;
    if linked.ptr != selected.ptr { return Err("DOCUMENT_FORM") }

    // Only the active direct child is eligible. No enumeration or activation.
    let layout: Ref<Layout> = unsafe { query(a.layout, &LAYOUT) }?;
    let child = Ptr::new(unsafe { (layout.v().active)(layout.raw()) }).ok_or("NO_ACTIVE_VIEW")?;
    let frame: Ref<Frame> = unsafe { query(child, &FRAME) }?;
    let id = unsafe { (frame.v().id)(frame.raw()).as_ref() };
    if id.map(uuid) != Some(expected_view) { return Err("VIEW_ID") }
    let editor: Ref<TextEditor> = unsafe { query(frame.ptr, &EDITOR) }?;
    let view: Ref<IUnknown_Vtbl> = unsafe { query(frame.ptr, &IID_IUnknown) }?;
    let editing: Ref<IUnknown_Vtbl> = unsafe { query(editor.ptr, &IID_IUnknown) }?;
    if view.ptr != editing.ptr { return Err("VIEW_EDITOR") }

    let mut document = std::ptr::null_mut();
    if unsafe { (editor.v().document)(editor.raw(), &mut document) } != 0 {
        return Err("EDITOR_DOCUMENT")
    }
    let attached: Ref<IUnknown_Vtbl> = unsafe { take(document) }?;
    let actual: Ref<IUnknown_Vtbl> = unsafe { query(attached.ptr, &IID_IUnknown) }?;
    let expected: Ref<IUnknown_Vtbl> = unsafe { query(a.document_text, &IID_IUnknown) }?;
    if actual.ptr != expected.ptr { return Err("OTHER_DOCUMENT") }
    let attached_text: Ref<DocumentText> = unsafe { query(attached.ptr, &TEXT) }?;
    let text: Ref<DocumentText> = unsafe { query(a.document_text, &TEXT) }?;
    let manager = Ptr::new(unsafe { (editor.v().manager)(editor.raw()) }).ok_or("NO_MANAGER")?;
    if unsafe { (text.v().manager)(text.raw()) } != manager.as_ptr() ||
       unsafe { (attached_text.v().manager)(attached_text.raw()) } != manager.as_ptr() {
        return Err("OTHER_BUFFER")
    }
    Ok(Identity {
        form: selected,
        layout: unsafe { query(a.layout, &IID_IUnknown) }?,
        editor: view,
        text: expected,
        context: unsafe { query(a.document_context, &IID_IUnknown) }?,
        manager,
    })
}

/// The binding cannot escape the lock or move to another thread. A refused
/// observation invalidates it permanently, even if the previous form returns.
pub struct ActiveOwner<'a, S: Source> {
    initial: Option<Identity>,
    source: &'a mut S,
    grant: Selection,
    view_id: u128,
    retired: bool,
    _local: PhantomData<*mut ()>,
}

impl<'a, S: Source> ActiveOwner<'a, S> {
    /// The trusted owner pins the bin directory, grant and selected module
    /// view UUID independently of any request. This is not the form UUID.
    pub fn bind(source: &'a mut S, bin: &Path, grant: Selection, view_id: u128) -> Check<Self> {
        api(bin, grant)?;
        Self::start(source, grant, view_id)
    }

    fn start(source: &'a mut S, grant: Selection, view_id: u128) -> Check<Self> {
        if view_id == 0 { return Err("VIEW_ID") }
        let mut this = Self { initial: None, source, grant, view_id, retired: false, _local: PhantomData };
        this.current()?;
        Ok(this)
    }

    fn observe(&mut self) -> Check<(Selection, Ptr)> {
        self.grant.check()?;
        process(self.grant)?;
        let active = self.source.selected()?;
        if active.selection != self.grant { return Err("SELECTION_DRIFT") }
        let seen = unsafe { resolve(&active, self.view_id) }?;
        let ptr = seen.manager;
        match &self.initial {
            Some(original) if !original.matches(&seen) => return Err("DOCUMENT_DRIFT"),
            None => self.initial = Some(seen),
            Some(_) => (),
        }
        Ok((active.selection, ptr))
    }
}

impl<S: Source> super::sealed::Verified for ActiveOwner<'_, S> {
    fn retire(&mut self) { self.retired = true; }
}
unsafe impl<S: Source> Owner for ActiveOwner<'_, S> {
    fn current(&mut self) -> Check<(Selection, Ptr)> {
        if self.retired { return Err("BINDING_RETIRED") }
        self.retired = true;
        let result = self.observe()?;
        self.retired = false;
        Ok(result)
    }
}

#[cfg(test)]
#[path="selection_tests.rs"]
mod tests;
