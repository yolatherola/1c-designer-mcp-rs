//! Single-use local CLI for the completed synthetic EditorFixture only.
//! No caller-supplied PID, window, question, button or close fallback.
use super::*;
use windows::Win32::{
    System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    },
    UI::Accessibility::*,
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM},
    UI::WindowsAndMessaging::*,
};

fn read(p: &Path) -> Check<Value> {
    parse(&bounded(p, M)?)
}
fn images(scope: &Scope, pid: u32) -> Check<usize> {
    audit::images(scope, pid, true)
}

struct Search {
    pid: u32,
    owner: HWND,
    found: Vec<(HWND, u32)>,
}
unsafe extern "system" fn visit(window: HWND, data: LPARAM) -> i32 {
    // SAFETY: synchronous enumeration with pointer to the live Search value.
    unsafe {
        let q = &mut *(data as *mut Search);
        let mut pid = 0;
        let tid = GetWindowThreadProcessId(window, &mut pid);
        if pid != q.pid || tid == 0 {
            return 1;
        }
        let mut buf = [0u16; 128];
        let n = GetClassNameW(window, buf.as_mut_ptr(), buf.len() as i32);
        if n > 0 && GetWindow(window, GW_OWNER) == q.owner {
            let frame = q.owner.is_null();
            let class = if frame {
                "V8TopLevelFrame"
            } else {
                "V8NewLocalFrameBaseWnd"
            };
            if buf[..n as usize].iter().copied().eq(class.encode_utf16())
                && (!frame || GetParent(window).is_null())
            {
                q.found.push((window, tid));
            }
        }
    }
    1
}
fn unique(pid: u32, parent: Option<(HWND, u32)>) -> Check<(HWND, u32)> {
    let mut q = Search {
        pid,
        owner: parent.map_or(std::ptr::null_mut(), |p| p.0),
        found: vec![],
    };
    let ptr = (&mut q as *mut Search) as LPARAM;
    // SAFETY: no retained callback. Dialog enumeration is restricted to the frame's thread.
    let ok = unsafe {
        match parent {
            None => EnumWindows(Some(visit), ptr),
            Some((_, tid)) => EnumThreadWindows(tid, Some(visit), ptr),
        }
    };
    need(
        ok != 0 && q.found.len() == 1 && parent.is_none_or(|p| p.1 == q.found[0].1),
        "CLOSE_WINDOW",
    )?;
    Ok(q.found[0])
}

struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: matched successful initialization on this same synchronous thread.
        unsafe { CoUninitialize() }
    }
}
const QUESTION: &str = "Конфигурация 'EditorFixture' была изменена. Сохранить изменения?";
fn question(title: &str, items: &[(String, bool)]) -> Check<usize> {
    let mut labels = items
        .iter()
        .filter(|v| v.1)
        .map(|v| v.0.as_str())
        .collect::<Vec<_>>();
    labels.sort();
    need(
        title == "Конфигуратор"
            && items.iter().filter(|v| v.0 == QUESTION && !v.1).count() == 1
            // Some UIA providers include the title bar's Close button.
            && (labels == ["Да", "Нет", "Отмена"] || labels==["Да","Закрыть","Нет","Отмена"]),
        "CLOSE_QUESTION",
    )?;
    items
        .iter()
        .position(|v| v.1 && v.0 == "Нет")
        .ok_or("CLOSE_BUTTON")
}
fn decline(pid: u32, dialog: HWND, ready: impl FnOnce() -> Check<()>) -> Check<()> {
    let err = |_| "CLOSE_DIALOG";
    // SAFETY: COM is initialized on this thread. All interfaces die before
    // the apartment. Only the exact restored fixture's own prompt is eligible.
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED)
            .ok()
            .map_err(err)?;
        let _apartment = Apartment;
        let api: IUIAutomation =
            CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).map_err(err)?;
        let modal = api
            .ElementFromHandle(windows::Win32::Foundation::HWND(dialog))
            .map_err(err)?;
        need(
            modal.CurrentProcessId().map_err(err)? as u32 == pid,
            "CLOSE_OWNER",
        )?;
        let title = modal.CurrentName().map_err(err)?.to_string();
        let all = modal
            .FindAll(
                TreeScope_Descendants,
                &api.CreateTrueCondition().map_err(err)?,
            )
            .map_err(err)?;
        let count = all.Length().map_err(err)?;
        need((4..=128).contains(&count), "CLOSE_ITEMS")?;
        let mut items = vec![];
        for i in 0..count {
            let item = all.GetElement(i).map_err(err)?;
            need(
                item.CurrentProcessId().map_err(err)? as u32 == pid,
                "CLOSE_OWNER",
            )?;
            items.push((
                item.CurrentName().map_err(err)?.to_string(),
                item.CurrentControlType().map_err(err)? == UIA_ButtonControlTypeId,
            ));
        }
        let no = all
            .GetElement(question(&title, &items)? as i32)
            .map_err(err)?;
        let action: IUIAutomationInvokePattern =
            no.GetCurrentPatternAs(UIA_InvokePatternId).map_err(err)?;
        need(
            no.CurrentProcessId().map_err(err)? as u32 == pid
                && no.CurrentName().map_err(err)?.to_string() == "Нет"
                && no.CurrentIsEnabled().map_err(err)?.as_bool(),
            "CLOSE_BUTTON",
        )?;
        ready()?;
        action.Invoke().map_err(|_| "CLOSE_PROMPT_UNKNOWN")
    }
}

fn proof(scope: &Scope, state: &Value, session: &str, head: &str) -> Check<Value> {
    let root = &scope.config.root;
    scope.sources(false)?;
    let owner = pin_json(&scope.dir.join("owner.json"), &scope.config.owner)?;
    let (report, original, handoff) = after::restored(scope, session, head)?;
    need(
        owner["task"] == "MCP-UNIFIED-EDITOR-20261109"
            && report["confirmed"] == 26
            && report["restored"] == 13
            && report["saved_files"] == 30
            && handoff["state"] == *state
            && original == *state
            && handoff == read(&root.join("handoff.json"))?,
        "CLOSE_SCOPE",
    )?;
    after::gone(&json!({"pid":scope.config.service_pid,"birth":scope.config.service_birth}))?;
    for name in handoff["trace"]
        .as_object()
        .ok_or("CLOSE_TRACE")?
        .keys()
        .filter(|n| n.starts_with("host-") && n.ends_with(".json"))
    {
        after::gone(&read(&scope.stage.join(name))?)?;
    }
    for name in [
        "closed.json",
        "normal-outcome.json",
        "rust-after.json",
        "prompt.intent",
        "verified.json",
    ] {
        no_file(&root.join(name))?;
    }
    let (_file, ledger) = ledger::guard(scope, state)?;
    bindings(root, state, &report, &ledger)
}

fn bindings(root: &Path, state: &Value, report: &Value, ledger: &str) -> Check<Value> {
    Ok(
        json!({"history":report,"ledger":ledger,"handoff":sha256(&bounded(&root.join("handoff.json"),M)?),
        "proof":sha256(&bounded(&root.join("proof.json"),M)?),"state":state}),
    )
}

pub(super) fn review(scope: &Scope, state: &Value, report: &Value) -> Check<()> {
    let root = &scope.config.root;
    no_file(&root.join("close-modules.json"))?;
    let (_file, ledger) = ledger::guard(scope, state)?;
    let bytes = bounded(&root.join("rust-close.json"), M)?;
    let receipt = parse(&bytes)?;
    if read(&root.join("rust-start.json"))?["monitor"] == 1 {
        audit::reviewed_output(scope, state, &receipt)?;
    }
    need(
        receipt["bindings"] == bindings(root, state, report, &ledger)?
            && receipt["automaticRetry"] == false
            && receipt["images"].as_u64().is_some_and(|n| n > 10),
        "EXIT_CLOSE_AUDIT",
    )?;
    let prompt = root.join("prompt.intent");
    if prompt.try_exists().map_err(|_| "EXIT_PROMPT_ACCESS")? {
        need(
            read(&prompt)?
                == json!({"prompt":"EditorFixture","answer":"decline_save","close":sha256(&bytes)}),
            "EXIT_PROMPT",
        )?;
    }
    Ok(())
}

pub(super) fn run(
    scope: &Scope,
    session: &str,
    head: &str,
    outstanding: Option<&str>,
) -> Check<Value> {
    let root = &scope.config.root;
    if outstanding.is_none() {
        no_file(&root.join("normal-intent.json"))?;
        no_file(&root.join("rust-close.json"))?;
    }
    no_file(&root.join("prompt.intent"))?;
    no_file(&root.join("close-modules.json"))?;
    let state = read(&scope.dir.join("process.json"))?;
    let proof0 = proof(scope, &state, session, head)?;
    let monitored = read(&root.join("rust-start.json"))?["monitor"] == 1;
    if outstanding.is_none() {
        need(monitored, "CLOSE_MONITOR")?;
    }
    let pid = state["pid"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or("CLOSE_PID")?;
    let process = Process::waitable(pid, field(&state, "birth")?, &scope.platform)?;
    let (_lock, ledger) = ledger::guard(scope, &state)?;
    need(proof0["ledger"] == ledger, "CLOSE_LEDGER")?;
    let frame = unique(pid, None)?;
    let count = images(scope, pid)?;
    let intent = json!({"pid":pid,"birth":state["birth"],"method":"WM_CLOSE","proof":read(&root.join("handoff.json"))?["proof"]});
    let current = || -> Check<()> {
        need(
            proof(scope, &state, session, head)? == proof0 && unique(pid, None)? == frame,
            "CLOSE_DRIFT",
        )?;
        process.verify()
    };
    current()?;
    let (pin, normal, prompted) = if let Some(pin) = outstanding {
        // A separately diagnosed, still open dialog. This branch cannot post
        // WM_CLOSE. The exclusive prompt intent prevents even a second Invoke.
        let receipt = pin_json(&root.join("rust-close.json"), pin)?;
        let posted = bounded(&root.join("normal-intent.json"), M)?;
        need(
            receipt["bindings"] == proof0
                && receipt["automaticRetry"] == false
                && receipt["images"].as_u64().is_some_and(|n| n > 10)
                && parse(&posted)? == intent,
            "CLOSE_ORIGINAL",
        )?;
        (pin.to_owned(), sha256(&posted), true)
    } else {
        let pin = persist(
            &root.join("rust-close.json"),
            json!({"bindings":proof0,"images":count,"automaticRetry":false,"audit":audit::last(scope)?}),
        )?;
        audit::out(scope, &state, count)?;
        current()?;
        let normal = persist(&root.join("normal-intent.json"), intent)?;
        process.verify()?;
        need(unique(pid, None)? == frame, "CLOSE_FRAME")?;
        // SAFETY: exactly one standard close on the verified session's sole frame.
        need(
            unsafe { PostMessageW(frame.0, WM_CLOSE, 0, 0) } != 0,
            "CLOSE_DISPATCH",
        )?;
        (pin, normal, !process.wait(6000)?)
    };
    if prompted {
        let dialog = unique(pid, Some(frame))?;
        current()?;
        images(scope, pid)?;
        decline(pid, dialog.0, || {
            pinned(&root.join("normal-intent.json"), &normal, M)?;
            pinned(&root.join("rust-close.json"), &pin, M)?;
            current()?;
            need(unique(pid, Some(frame))? == dialog, "CLOSE_PROMPT_DRIFT")?;
            persist(
                &root.join("prompt.intent"),
                json!({"prompt":"EditorFixture","answer":"decline_save","close":pin}),
            )?;
            process.verify()?;
            need(unique(pid, Some(frame))? == dialog, "CLOSE_PROMPT_DRIFT")
        })?;
        need(process.wait(30000)?, "CLOSE_UNKNOWN")?;
    }
    after::gone(&state)?;
    persist(
        &root.join("normal-outcome.json"),
        json!({"wait":0,"process":{"pid":pid,"birth":state["birth"],"wait":0,"exit":0}}),
    )?;
    persist(&root.join("closed.json"), json!({"exit":0,"denied":[]}))?;
    Ok(
        json!({"status":"closed_owned_editor","prompted":prompted,"receipt":pin,"automaticRetry":false}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_fixture_buttons_only() {
        let mut items = vec![
            (QUESTION.to_owned(), false),
            ("Да".into(), true),
            ("Нет".into(), true),
            ("Отмена".into(), true),
        ];
        assert_eq!(question("Конфигуратор", &items), Ok(2));
        items.push(("Закрыть".into(), true));
        assert_eq!(question("Конфигуратор", &items), Ok(2));
        items.push(("Сохранить".into(), true));
        assert!(question("Конфигуратор", &items).is_err());
        items.truncate(4);
        assert!(question("Other", &items).is_err());
        items[0].0.push('!');
        assert!(question("Конфигуратор", &items).is_err());
        items[0].0 = QUESTION.to_owned();
        items.push(items[2].clone());
        assert!(question("Конфигуратор", &items).is_err());
        items.truncate(3);
        assert!(question("Конфигуратор", &items).is_err());
    }
}
