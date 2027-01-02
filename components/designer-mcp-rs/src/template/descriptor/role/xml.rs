//! Check the entire allowed delta, even when the host reseals a modified package.
use super::{Check, DESC, Files, RIGHTS, need};
use roxmltree::{Document, Node};

const BAD: &str = "ROLE_XML";
const MD: &str = "http://v8.1c.ru/8.3/MDClasses";
const RT: &str = "http://v8.1c.ru/8.2/roles";
const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
const FLAGS: [(&str, &str); 3] = [
    ("setForNewObjects", "false"),
    ("setForAttributesByDefault", "true"),
    ("independentRightsOfChildObjects", "true"),
];
const CONFIG: &str = "Configuration.MetadataAccessEventsFixture";
const CATALOG: &str = "Catalog.FixtureCatalog";
const ORIGINAL: [&str; 7] = [
    "ExternalConnection",
    "MainWindowModeNormal",
    "MainWindowModeWorkplace",
    "MainWindowModeEmbeddedWorkplace",
    "MainWindowModeFullscreenWorkplace",
    "MainWindowModeKiosk",
    "AnalyticsSystemClient",
];

fn document(raw: &[u8]) -> Check<Document<'_>> {
    need(raw.len() <= 32768, BAD)?;
    let text = crate::resource::utf8(raw)?;
    need(!text.contains("<!") && !text.contains('&'), BAD)?;
    let doc = Document::parse(text).map_err(|_| BAD)?;
    need(
        doc.descendants().all(|n| !n.is_pi() && !n.is_comment()),
        BAD,
    )?;
    Ok(doc)
}
fn children<'a>(parent: Node<'a, 'a>, ns: &str, count: usize) -> Check<Vec<Node<'a, 'a>>> {
    let mut list = Vec::new();
    for child in parent.children() {
        if child.is_text() && child.text().unwrap_or("").trim().is_empty() {
            continue;
        }
        need(
            child.is_element() && child.tag_name().namespace() == Some(ns) && list.len() < count,
            BAD,
        )?;
        list.push(child);
    }
    need(list.len() == count, BAD)?;
    Ok(list)
}
fn tag(n: Node<'_, '_>, name: &str) -> Check<()> {
    need(
        n.tag_name().name() == name && n.attributes().len() == 0,
        BAD,
    )
}
fn leaf<'a>(n: Node<'a, 'a>, name: &str) -> Check<&'a str> {
    tag(n, name)?;
    need(
        n.children().count() == 1 && n.first_child().is_some_and(|c| c.is_text()),
        BAD,
    )?;
    n.text().ok_or(BAD)
}
fn descriptor(raw: &[u8], id: &str) -> Check<()> {
    let doc = document(raw)?;
    let root = doc.root_element();
    need(
        root.has_tag_name((MD, "MetaDataObject"))
            && root.attributes().len() == 1
            && root.attribute("version") == Some("2.11"),
        BAD,
    )?;
    let role = children(root, MD, 1)?[0];
    need(
        role.has_tag_name((MD, "Role"))
            && role.attributes().len() == 1
            && role.attribute("uuid") == Some(id),
        BAD,
    )?;
    let props = children(role, MD, 1)?[0];
    tag(props, "Properties")?;
    let fields = children(props, MD, 3)?;
    need(leaf(fields[0], "Name")? == "FixtureReader", BAD)?;
    tag(fields[1], "Synonym")?;
    tag(fields[2], "Comment")?;
    need(fields[1..].iter().all(|n| !n.has_children()), BAD)
}
fn rights(raw: &[u8], with_read: bool) -> Check<()> {
    let doc = document(raw)?;
    let root = doc.root_element();
    need(
        root.has_tag_name((RT, "Rights"))
            && root.attributes().len() == 2
            && root.attribute("version") == Some("2.11")
            && root.attribute((XSI, "type")) == Some("Rights"),
        BAD,
    )?;
    let fields = children(root, RT, 4 + usize::from(with_read))?;
    for (n, (name, value)) in fields.iter().zip(FLAGS) {
        need(leaf(*n, name)? == value, BAD)?;
    }
    let mut config = false;
    let mut catalog = false;
    for obj in &fields[3..] {
        tag(*obj, "object")?;
        let name = leaf(obj.first_element_child().ok_or(BAD)?, "name")?;
        let expected: &[&str] = match name {
            CONFIG if !config => {
                config = true;
                &ORIGINAL
            }
            CATALOG if with_read && !catalog => {
                catalog = true;
                &["Read"]
            }
            _ => return Err(BAD),
        };
        let rows = children(*obj, RT, expected.len() + 1)?;
        let mut seen = std::collections::BTreeSet::new();
        for row in &rows[1..] {
            tag(*row, "right")?;
            let pair = children(*row, RT, 2)?;
            let right = leaf(pair[0], "name")?;
            need(
                expected.contains(&right)
                    && seen.insert(right)
                    && leaf(pair[1], "value")? == "true",
                BAD,
            )?;
        }
    }
    need(config && catalog == with_read, BAD)
}
pub(super) fn check(files: &Files, id: &str, with_read: bool) -> Check<()> {
    descriptor(files.get(DESC).ok_or(BAD)?, id)?;
    rights(files.get(RIGHTS).ok_or(BAD)?, with_read)
}

const CORE: &str = "http://v8.1c.ru/8.1/data/core";
const CFG: &str = "http://v8.1c.ru/8.1/data/enterprise/current-config";
const OFF: &str = "CommonModule.FixtureHooks.IgnoreFixtureWrite";
const ON: &str = "CommonModule.FixtureHooks.OnFixtureWrite";
pub(super) fn subscription(data: &[u8], id: &str, enabled: bool) -> Check<()> {
    let doc = document(data)?;
    let root = doc.root_element();
    need(
        root.has_tag_name((MD, "MetaDataObject"))
            && root.attributes().len() == 1
            && root.attribute("version") == Some("2.11"),
        BAD,
    )?;
    let sub = children(root, MD, 1)?[0];
    need(
        sub.has_tag_name((MD, "EventSubscription"))
            && sub.attributes().len() == 1
            && sub.attribute("uuid") == Some(id),
        BAD,
    )?;
    let props = children(sub, MD, 1)?[0];
    tag(props, "Properties")?;
    let fields = children(props, MD, 6)?;
    tag(fields[1], "Synonym")?;
    tag(fields[2], "Comment")?;
    tag(fields[3], "Source")?;
    let ty = children(fields[3], CORE, 1)?[0];
    need(
        leaf(fields[0], "Name")? == "FixtureSubscription"
            && !fields[1].has_children()
            && !fields[2].has_children()
            && ty.lookup_namespace_uri(Some("cfg")) == Some(CFG)
            && leaf(ty, "Type")? == "cfg:CatalogObject.FixtureCatalog"
            && leaf(fields[4], "Event")? == "OnWrite"
            && leaf(fields[5], "Handler")? == if enabled { ON } else { OFF },
        BAD,
    )
}

const SCHEDULE_NS: &str = "http://v8.1c.ru/8.3/xcf/extrnprops";
const ENT: &str = "http://v8.1c.ru/8.1/data/enterprise";
const FIELDS: [(&str, &str); 12] = [
    ("BeginDate", "0001-01-01"),
    ("EndDate", "0001-01-01"),
    ("BeginTime", "00:00:00"),
    ("EndTime", "00:00:00"),
    ("CompletionTime", "00:00:00"),
    ("CompletionInterval", "0"),
    ("RepeatPeriodInDay", "15"),
    ("RepeatPause", "0"),
    ("WeekDayInMonth", "0"),
    ("DayInMonth", "0"),
    ("WeeksPeriod", "1"),
    ("DaysRepeatPeriod", "1"),
];
fn interval(data: &[u8]) -> Check<()> {
    let doc = document(data)?;
    let root = doc.root_element();
    need(
        root.has_tag_name((SCHEDULE_NS, "JobSchedule"))
            && root.attributes().len() == 1
            && root.attribute("version") == Some("2.11"),
        BAD,
    )?;
    let interval = children(root, SCHEDULE_NS, 1)?[0];
    need(
        interval.has_tag_name((SCHEDULE_NS, "Schedule"))
            && interval.attributes().len() == FIELDS.len()
            && FIELDS
                .iter()
                .all(|(k, v)| interval.attribute(*k) == Some(*v)),
        BAD,
    )?;
    let days = children(interval, ENT, 2)?;
    need(
        leaf(days[0], "WeekDays")? == "1 2 3 4 5 6 7"
            && leaf(days[1], "Months")? == "1 2 3 4 5 6 7 8 9 10 11 12",
        BAD,
    )
}
fn job(data: &[u8], id: &str, enabled: bool) -> Check<()> {
    let doc = document(data)?;
    let root = doc.root_element();
    need(
        root.has_tag_name((MD, "MetaDataObject"))
            && root.attributes().len() == 1
            && root.attribute("version") == Some("2.11"),
        BAD,
    )?;
    let scheduled = children(root, MD, 1)?[0];
    need(
        scheduled.has_tag_name((MD, "ScheduledJob"))
            && scheduled.attributes().len() == 1
            && scheduled.attribute("uuid") == Some(id),
        BAD,
    )?;
    let props = children(scheduled, MD, 1)?[0];
    tag(props, "Properties")?;
    let fields = children(props, MD, 10)?;
    let flag = if enabled { "true" } else { "false" };
    for (n, (name, value)) in fields.iter().zip([
        ("Name", "FixtureSchedule"),
        ("Synonym", ""),
        ("Comment", ""),
        ("MethodName", "CommonModule.FixtureHooks.ScheduledRun"),
        ("Description", ""),
        ("Key", ""),
        ("Use", flag),
        ("Predefined", flag),
        ("RestartCountOnFailure", "0"),
        ("RestartIntervalOnFailure", "0"),
    ]) {
        if value.is_empty() {
            tag(*n, name)?;
            need(!n.has_children(), BAD)?;
        } else {
            need(leaf(*n, name)? == value, BAD)?;
        }
    }
    Ok(())
}
pub(super) fn schedule(files: &Files, id: &str, enabled: bool) -> Check<()> {
    job(files.get(super::JOB).ok_or(BAD)?, id, enabled)?;
    interval(files.get(super::INTERVAL).ok_or(BAD)?)
}

#[test]
fn reject_resealed_schedule_changes() {
    let attrs = FIELDS
        .iter()
        .map(|(k, v)| format!(" {k}=\"{v}\""))
        .collect::<String>();
    let doc = format!(
        r#"<JobSchedule xmlns="{SCHEDULE_NS}" xmlns:e="{ENT}" version="2.11"><Schedule{attrs}><e:WeekDays>1 2 3 4 5 6 7</e:WeekDays><e:Months>1 2 3 4 5 6 7 8 9 10 11 12</e:Months></Schedule></JobSchedule>"#
    );
    interval(doc.as_bytes()).unwrap();
    for change in [
        doc.replace("15", "16"),
        doc.replace("11 12", "11"),
        doc.replace(ENT, "other"),
        doc.replace("6 7</", "6</"),
        doc.replace("<Schedule ", "<Schedule extra=\"1\" "),
    ] {
        assert!(interval(change.as_bytes()).is_err());
    }
}

#[test]
fn only_enable_one_predefined_job() {
    let body = format!(
        r#"<MetaDataObject xmlns="{MD}" version="2.11"><ScheduledJob uuid="id"><Properties><Name>FixtureSchedule</Name><Synonym/><Comment/><MethodName>CommonModule.FixtureHooks.ScheduledRun</MethodName><Description/><Key/><Use>true</Use><Predefined>true</Predefined><RestartCountOnFailure>0</RestartCountOnFailure><RestartIntervalOnFailure>0</RestartIntervalOnFailure></Properties></ScheduledJob></MetaDataObject>"#
    );
    job(body.as_bytes(), "id", true).unwrap();
    job(body.replace("true", "false").as_bytes(), "id", false).unwrap();
    assert!(job(body.as_bytes(), "other", true).is_err());
    for bad in [
        body.replace("ScheduledRun", "CountRuns"),
        body.replacen("true", "false", 1),
        body.replace(">0<", ">1<"),
        body.replace("<Key/>", "<Key>X</Key>"),
        body.replace("<Use>", "<Use>true</Use><Use>"),
    ] {
        assert!(job(bad.as_bytes(), "id", true).is_err());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn event_requires_exact_source_namespace_handler_and_trigger() {
        let id = "00000000-1111-2222-3333-444444444444";
        let data = format!(
            r#"<MetaDataObject xmlns="{MD}" xmlns:v8="{CORE}" xmlns:cfg="{CFG}" version="2.11"><EventSubscription uuid="{id}"><Properties><Name>FixtureSubscription</Name><Synonym/><Comment/><Source><v8:Type>cfg:CatalogObject.FixtureCatalog</v8:Type></Source><Event>OnWrite</Event><Handler>{ON}</Handler></Properties></EventSubscription></MetaDataObject>"#
        );
        subscription(data.as_bytes(), id, true).unwrap();
        subscription(data.replace(ON, OFF).as_bytes(), id, false).unwrap();
        assert!(subscription(data.as_bytes(), id, false).is_err());
        for (old, new) in [
            (ON, OFF),
            (ON, "Other"),
            ("OnWrite", "BeforeWrite"),
            (CFG, MD),
            (CORE, MD),
            (id, "other"),
            ("FixtureCatalog", "Other"),
            ("2.11", "2.20"),
            ("<Comment/>", "<Comment>X</Comment>"),
            ("</Source>", "<v8:Type>Other</v8:Type></Source>"),
            ("</Properties>", "<Handler>Other</Handler></Properties>"),
        ] {
            assert!(data.contains(old));
            assert!(
                subscription(data.replace(old, new).as_bytes(), id, true).is_err(),
                "{old}"
            );
        }
    }
    use super::*;
    #[test]
    fn role_only_adds_one_catalog_read() {
        let right = |name: &str| format!("<right><name>{name}</name><value>true</value></right>");
        let config = ORIGINAL.map(right).join("");
        let flags = FLAGS.map(|(k, v)| format!("<{k}>{v}</{k}>")).join("");
        let base = format!(
            r#"<Rights xmlns="{RT}" xmlns:xsi="{XSI}" xsi:type="Rights" version="2.11">{flags}<object><name>{CONFIG}</name>{config}</object></Rights>"#
        );
        let after = base.replace(
            "</Rights>",
            &format!(
                "<object><name>{CATALOG}</name>{}</object></Rights>",
                right("Read")
            ),
        );
        rights(base.as_bytes(), false).unwrap();
        rights(after.as_bytes(), true).unwrap();
        assert!(rights(after.as_bytes(), false).is_err());
        for invalid in [
            after.replace(">Read<", ">Update<"),
            after.replace(ORIGINAL[0], ORIGINAL[1]),
            after.replace(CATALOG, "Catalog.Other"),
            after.replace("false", "true"),
            after.replace("2.11", "2.20"),
            after.replace(&right("Read"), &right("Read").repeat(2)),
            after.replace("<object>", "<object extra='1'>"),
        ] {
            assert!(rights(invalid.as_bytes(), true).is_err());
        }
    }
    #[test]
    fn role_metadata_cannot_change() {
        let id = "00000000-1111-2222-3333-444444444444";
        let data = format!(
            r#"<MetaDataObject xmlns="{MD}" version="2.11"><Role uuid="{id}"><Properties><Name>FixtureReader</Name><Synonym/><Comment/></Properties></Role></MetaDataObject>"#
        );
        descriptor(data.as_bytes(), id).unwrap();
        assert!(descriptor(data.as_bytes(), "other").is_err());
        for changed in [
            data.replace("FixtureReader", "Other"),
            data.replace("<Comment/>", "<Comment>X</Comment>"),
            data.replace(MD, RT),
        ] {
            assert!(descriptor(changed.as_bytes(), id).is_err());
        }
    }
}
