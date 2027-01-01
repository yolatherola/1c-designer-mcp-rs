//! Exact, nonrecursive commands. All arguments derive from the sealed lab.
use super::*;
use std::os::windows::io::{AsRawHandle, IntoRawHandle};
use windows_sys::Win32::{
    Foundation::CloseHandle,
    System::Threading::{GetExitCodeProcess, WaitForSingleObject},
};

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Phase { Registration, Snapshot, Put, Compare, Capture, Load, Original, Get }

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Self::Registration => "registration",
            Self::Snapshot => "snapshot",
            Self::Put => "put",
            Self::Compare => "compare",
            Self::Original => "original",
            Self::Capture => "capture",
            Self::Load => "load",
            Self::Get => "get",
        }
    }
}

pub(super) fn scope(selectors: &[String]) -> (String,String) {
    // All parts have passed xml::inspect, including the identifier grammar.
    let mut xml = "\u{feff}<Objects xmlns=\"http://v8.1c.ru/8.3/config/objects\" version=\"1.0\">".to_owned();
    for target in selectors {
        xml.push_str(&format!("<Object fullName=\"{target}\" includeChildObjects=\"false\"/>"));
    }
    xml.push_str("</Objects>");
    (xml,format!("\u{feff}{}",selectors.join("\n")))
}

fn comparison(bytes: &[u8], registration: Option<(&str,&[String])>) -> Check<()> {
    const DIFF: &str = "REPORT_VERSION_DIFF";
    need(bytes.starts_with(&[255,254]) && bytes.len()%2 == 0,DIFF)?;
    let words = bytes[2..].chunks_exact(2).map(|p|u16::from_le_bytes([p[0],p[1]])).collect::<Vec<_>>();
    let text = String::from_utf16(&words).map_err(|_|DIFF)?;
    let mut lines = text.lines().map(str::trim).filter(|s| !s.is_empty());
    for line in [
        "***- Объект изменен",
        "-->- Объект присутствует только в основной конфигурации",
        "<--- Объект присутствует только в конфигурации хранилища",
        "^- Порядок объекта изменен",
    ] {
        need(lines.next() == Some(line),DIFF)?;
    }
    if let Some((name,selectors)) = registration {
        need(lines.next() == Some(format!("- ***Configuration.{name}").as_str()),DIFF)?;
        let mut expected = selectors.iter().filter(|s| *s != "Configuration")
            .map(|s|format!("- -->{s}")).collect::<BTreeSet<_>>();
        need(expected.len()==3 && lines.all(|s|expected.remove(s)) && expected.is_empty(),DIFF)
    } else {
        need(lines.next().is_none(),DIFF)
    }
}

impl Job<'_> {
    pub(super) fn compare(&mut self, registration: Option<(&str,&[String])>) -> Check<()> {
        let file = if registration.is_some() { "registration.txt" } else { "compare.txt" };
        let path = self.dir.join(file);
        self.guards.push(hold(&path)?);
        let bytes = bounded(&path,65536)?;
        comparison(&bytes,registration)?;
        self.journal.insert(file.to_owned(),sha256(&bytes));
        Ok(())
    }

    fn command(&self, phase: Phase) -> Check<Vec<String>> {
        let path = |p: PathBuf| p.to_str().map(str::to_owned).ok_or(SCOPE);
        let file = |name: &str| path(self.dir.join(name));
        let (database,login) = if self.b.can_receive() {
            need(matches!(phase,Phase::Get|Phase::Snapshot),SCOPE)?;
            ("peer","FixturePeer")
        } else {
            need(phase!=Phase::Get,SCOPE)?;
            ("database","FixtureOwner")
        };
        let mut args = vec!["DESIGNER".into(),"/F".into(),path(self.b.root.join(database))?,
            "/ConfigurationRepositoryF".into(),path(self.b.root.join("repository"))?,
            "/ConfigurationRepositoryN".into(),login.into(),
            "/ConfigurationRepositoryP".into(),self.ticket.clone()];
        match phase {
            Phase::Get => args.extend(["/ConfigurationRepositoryUpdateCfg".into(),
                "-Objects".into(),file("objects.xml")?,"-v".into(),"3".into()]),
            Phase::Capture => args.extend(["/ConfigurationRepositoryLock".into(),
                "-Objects".into(),file("parent.xml")?]),
            Phase::Load => args.extend(["/LoadConfigFromFiles".into(),path(self.reader.saved.dir.clone())?,
                "-ListFile".into(),file("metadata.txt")?]),
            Phase::Original => args.extend(["/DumpConfigToFiles".into(),file("original")?,
                "-Format".into(),"Hierarchical".into(),"-ListFile".into(),file("parent.txt")?]),
            Phase::Snapshot => args.extend(["/DumpConfigToFiles".into(),file("snapshot")?,
                "-Format".into(),"Hierarchical".into(),"-ListFile".into(),file("selectors.txt")?]),
            Phase::Put => args.extend(["/ConfigurationRepositoryCommit".into(),"-Objects".into(),
                file("objects.xml")?,"-Comment".into(),COMMENT.into()]),
            Phase::Registration | Phase::Compare => {
                let v = self.b.version - u64::from(phase == Phase::Registration);
                args.extend(["/CompareCfg".into(),"-FirstConfigurationType".into(),"MainConfiguration".into(),
                    "-SecondConfigurationType".into(),"ConfigurationRepository".into(),
                    "-SecondVersion".into(),v.to_string(),"-MappingRule".into(),"ByObjectIDs".into(),
                    "-Objects".into(),file("objects.xml")?,"-ReportType".into(),"Full".into(),
                    "-IncludeChangedObjects".into(),"-IncludeDeletedObjects".into(),"-IncludeAddedObjects".into(),
                    "-ReportFormat".into(),"txt".into(),"-ReportFile".into(),file(&format!("{}.txt",phase.name()))?]);
            }
        }
        args.extend(["/UseHwLicenses+".into(),"/DisableStartupDialogs".into(),
            "/DisableStartupMessages".into(),"/DisableUnrecoverableErrorMessage".into(),
            "/Out".into(),file(&format!("{}.private.log",phase.name()))?]);
        Ok(args)
    }

    pub(super) fn run(&mut self, phase: Phase) -> Check<()> {
        let step = phase.name();
        let args = self.command(phase)?;
        for ext in ["private.log","txt"] {
            need(absent(&self.dir.join(format!("{step}.{ext}"))),UNCERTAIN)?;
        }
        self.note(&format!("{step}-intent.json"),json!({"phase":step,"automaticRetry":false,
            "operationId":self.grant.operation_id,"prior":self.journal}))?;
        self.prior()?;
        if phase == Phase::Put {
            self.snapshot().load()?;
        }
        if self.b.can_receive() {
            self.peer_proof(phase == Phase::Snapshot)?;
        } else if self.b.can_stage() {
            self.stage_preflight(phase)?;
        } else if phase == Phase::Compare {
            self.proof(false)?;
        } else {
            self.before(false)?;
        }
        self.live.verify()?;
        let exe = &self.grant.platform_exe;
        let (child,pid,birth) = launch_in(exe,&self.dir,&args,Some(&self.dir))?;
        let info = json!({"pid":pid,"birth":birth,"phase":step});
        self.note(&format!("{step}-process.json"),info.clone())?;
        let _owned = Process::open(pid,&birth,Some(exe))?;
        let mut code = 0;
        // SAFETY: the handle belongs to the exact child just created above.
        let known = unsafe {
            WaitForSingleObject(child.as_raw_handle(),180000)==0
                && GetExitCodeProcess(child.as_raw_handle(),&mut code)!=0
        };
        // SAFETY: consume the owned handle once, including on timeout.
        let closed = unsafe { CloseHandle(child.into_raw_handle()) } != 0;
        need(known && closed,UNCERTAIN)?;
        self.note(&format!("{step}-exit.json"),json!({"code":code,"closed":true,"phase":step}))?;
        need(code == 0,UNCERTAIN)?;
        after::gone(&info)?;
        self.live.verify()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn report_selection_is_explicit_and_never_recursive() {
        let members = ["Report.R".into(),"Report.R.Form.F".into()];
        let (xml,list) = scope(&members);
        assert_eq!(xml.matches("includeChildObjects=\"false\"").count(),2);
        assert!(!xml.contains("Configuration") && !xml.contains("Template"));
        assert_eq!(list,"\u{feff}Report.R\nReport.R.Form.F");
    }

    #[test]
    fn comparison_never_accepts_an_extra_entry_or_a_missing_legend() {
        let report = |entries:&str| format!(concat!(
            "\u{feff}***- Объект изменен\n",
            "-->- Объект присутствует только в основной конфигурации\n",
            "<--- Объект присутствует только в конфигурации хранилища\n",
            "^- Порядок объекта изменен\n{}"),entries).encode_utf16()
            .flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        let names = ["Configuration".into(),"Report.R".into(),"Report.R.Template.A".into(),
            "Report.R.Template.B".into()];
        let initial = Some(("Lab",&names[..]));
        let expected = "- ***Configuration.Lab\n- -->Report.R\n- -->Report.R.Template.A\n- -->Report.R.Template.B";
        comparison(&report(expected),initial).unwrap();
        comparison(&report(""),None).unwrap();
        assert!(comparison(&report(expected),None).is_err());
        assert!(comparison(&report(""),initial).is_err());
        for extra in ["- -->Report.R","- -->Other","- ***Configuration.Lab"] {
            assert!(comparison(&report(&format!("{expected}\n{extra}")),initial).is_err());
        }
        assert!(comparison(&[255,254],None).is_err());
    }
}
