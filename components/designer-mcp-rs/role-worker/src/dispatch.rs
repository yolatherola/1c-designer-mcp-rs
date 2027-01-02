//! Fixed operations through the selected FileDB COM class factory. No registered ProgID.
mod event;
use crate::{Result, mark, need};
use serde_json::{Value, json};
use std::{ffi::c_void, path::Path, ptr::null_mut};
use windows::{
    Win32::System::{
        Com::{
            COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize, DISPATCH_FLAGS,
            DISPATCH_METHOD, DISPATCH_PROPERTYGET, DISPATCH_PROPERTYPUT, DISPPARAMS, IClassFactory,
            IDispatch,
        },
        Variant::{VARIANT, VT_BOOL, VT_BSTR},
    },
    core::{BSTR, GUID, HRESULT, Interface, PCWSTR},
};
use windows_sys::Win32::System::LibraryLoader::*;

struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() }
    }
}

fn connector(dll: &str) -> Result<IDispatch> {
    let clsid = GUID::from_u128(0x181e893d_73a4_4722_b61d_d604b3d67d47);
    let path: Vec<_> = dll.encode_utf16().chain([0]).collect();
    unsafe {
        need(
            GetModuleHandleW(windows_sys::w!("comcntr.dll")).is_null(),
            "ALREADY_LOADED",
        )?;
        // Keep the module mapped to process exit, including through COM and TLS shutdown.
        let module = LoadLibraryExW(path.as_ptr(), null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH);
        need(!module.is_null(), "LOAD_CONNECTOR")?;
        let mut actual = [0u16; 512];
        let count = GetModuleFileNameW(module, actual.as_mut_ptr(), 512) as usize;
        need(
            count + 1 == path.len() && actual.starts_with(&path),
            "CONNECTOR_PATH",
        )?;
        let address =
            GetProcAddress(module, c"DllGetClassObject".as_ptr().cast()).ok_or("CLASS_EXPORT")?;
        type GetClass =
            unsafe extern "system" fn(*const GUID, *const GUID, *mut *mut c_void) -> HRESULT;
        let get: GetClass = std::mem::transmute(address);
        let mut raw = null_mut();
        let hr = get(&clsid, &IClassFactory::IID, &mut raw);
        need(!raw.is_null(), "CLASS_NULL")?;
        let factory = IClassFactory::from_raw(raw);
        hr.ok().map_err(|_| "CLASS_HRESULT")?;
        factory.CreateInstance(None).map_err(|_| "CLASS_CREATE")
    }
}
fn call(
    obj: &IDispatch,
    member: &'static str,
    flags: DISPATCH_FLAGS,
    arg: Option<VARIANT>,
) -> Result<VARIANT> {
    let name: Vec<_> = member.encode_utf16().chain([0]).collect();
    let mut id = -1;
    let mut result = VARIANT::default();
    let mut args = arg;
    let put = flags == DISPATCH_PROPERTYPUT;
    let mut prop = -3i32;
    let params = DISPPARAMS {
        cArgs: args.is_some() as u32,
        rgvarg: args.as_mut().map_or(null_mut(), |a| a),
        rgdispidNamedArgs: if put { &mut prop } else { null_mut() },
        cNamedArgs: u32::from(put),
    };
    unsafe {
        obj.GetIDsOfNames(&GUID::zeroed(), &PCWSTR(name.as_ptr()), 1, 0x400, &mut id)
            .map_err(|_| member)?;
        obj.Invoke(
            id,
            &GUID::zeroed(),
            0x400,
            flags,
            &params,
            if put { None } else { Some(&mut result) },
            None,
            None,
        )
        .map_err(|_| member)?;
    }
    Ok(result)
}
fn object(obj: &IDispatch, member: &'static str) -> Result<IDispatch> {
    IDispatch::try_from(&call(obj, member, DISPATCH_PROPERTYGET, None)?).map_err(|_| member)
}
fn invoke(obj: &IDispatch, member: &'static str, arg: Option<VARIANT>) -> Result<IDispatch> {
    IDispatch::try_from(&call(obj, member, DISPATCH_METHOD, arg)?).map_err(|_| member)
}
fn text(obj: &IDispatch, field: &'static str) -> Result<String> {
    let v = call(obj, field, DISPATCH_PROPERTYGET, None)?;
    need(v.vt() == VT_BSTR, field)?;
    let b = BSTR::try_from(&v).map_err(|_| field)?;
    String::from_utf16(&b).map_err(|_| field)
}
fn flag(v: VARIANT) -> Result<bool> {
    need(v.vt() == VT_BOOL, "FLAG_TYPE")?;
    bool::try_from(&v).map_err(|_| "FLAG_CONVERT")
}
const DENIED: &str = r#"{CommonModule.FixtureHooks.Module(8)}: Ошибка при вызове метода контекста (Execute): Недостаточно прав для работы с таблицей "Catalog.FixtureCatalog""#;
fn classify(
    allowed: bool,
    read: bool,
    code: &str,
    second: bool,
    status: &str,
    error: &str,
) -> Result<&'static str> {
    match (allowed, read, code, second, status, error) {
        (true, true, "ROLE01", false, "completed", "") => Ok("completed"),
        (false, false, "", false, "platform-error", DENIED) => Ok("platform-denied"),
        _ => Err("WITNESS_MISMATCH"),
    }
}
fn query(root: &Path, dll: &str, allowed: bool) -> Result<Value> {
    let (user, role) = if allowed {
        ("FixtureAllowed", "FixtureReader")
    } else {
        ("FixtureDenied", "FixtureBarred")
    };
    let conn = connector(dll)?;
    let connection = format!(
        "File=\"{}\";Usr=\"{}\";Pwd=\"\";",
        root.join("database").display(),
        user
    );
    let session = invoke(&conn, "Connect", Some(connection.as_str().into()))?;
    let metadata = object(&session, "Metadata")?;
    need(
        text(&metadata, "Name")? == "MetadataAccessEventsFixture",
        "METADATA",
    )?;
    let users = object(&session, "InfoBaseUsers")?;
    let current = invoke(&users, "CurrentUser", None)?;
    need(text(&current, "Name")? == user, "USER_IDENTITY")?;
    let roles = object(&metadata, "Roles")?;
    let expected = object(&roles, role)?;
    let assigned = object(&current, "Roles")?;
    need(
        flag(call(
            &assigned,
            "Contains",
            DISPATCH_METHOD,
            Some(expected.into()),
        )?)?,
        "ROLE",
    )?;
    let hooks = object(&session, "FixtureHooks")?;
    mark(root, "query-intent", user)?;
    let row = invoke(&hooks, "ProbeRoleRead", None)?;
    let read = flag(call(&row, "ReadRight", DISPATCH_PROPERTYGET, None)?)?;
    let code = text(&row, "SelectedCode")?;
    let second = flag(call(&row, "SecondRow", DISPATCH_PROPERTYGET, None)?)?;
    let raw = text(&row, "QueryStatus")?;
    let error = text(&row, "Diagnostic")?;
    let status = classify(allowed, read, &code, second, &raw, &error)?;
    Ok(
        json!({"authenticatedUser":user,"role":role,"roleAvailable":true,"readRight":read,
        "queryStatus":status,"selectedCode":code,"secondRow":second,"queryDiagnostic":error}),
    )
}
pub fn witness(root: &Path, dll: &str, job: &crate::Grant) -> Result<Value> {
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }
        .ok()
        .map_err(|_| "COM_INIT")?;
    let sta = Apartment;
    let result = match (
        job.allowed,
        job.event_step.as_deref(),
        job.schedule_step.as_deref(),
    ) {
        (Some(allowed), None, None) => query(root, dll, allowed),
        (None, None, Some(step)) => event::scheduled_count(root, dll, step),
        (None, Some(step), None) => event::run(root, dll, job, step),
        _ => Err("WORKER_SCOPE"),
    };
    // All automation values, references and the session are out of scope before teardown.
    drop(sta);
    mark(root, "com-closed", "released")?;
    result
}
#[test]
fn denial_is_bound_to_the_actual_query() {
    assert_eq!(
        classify(true, true, "ROLE01", false, "completed", ""),
        Ok("completed")
    );
    assert_eq!(
        classify(false, false, "", false, "platform-error", DENIED),
        Ok("platform-denied")
    );
    for err in [
        "",
        "Access denied",
        "Timeout",
        &DENIED.replace("FixtureCatalog", "Other"),
    ] {
        assert!(classify(false, false, "", false, "platform-error", err).is_err());
    }
    assert!(classify(true, true, "ROLE01", true, "completed", "").is_err());
    assert!(classify(true, false, "", false, "platform-error", DENIED).is_err());
    assert!(classify(false, false, "ROLE01", false, "platform-error", DENIED).is_err());
}
