//! Only the second bound client may receive the exact verified commit.
//! The control is foreign for common modules and free for report forms.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Peer {
    pub(super) login: String,
    pub(super) get_id: String,
    actor_sha256: String,
    database_id: [u64; 2],
    pub(super) initial_form_body_sha256: Option<String>,
}
impl Peer {
    pub(super) fn validate(&self, plan: &Plan, p: &Settings) -> Check<()> {
        let change = plan.change()?;
        match (&plan.managed_report_form, &self.initial_form_body_sha256) {
            (Some(_), Some(pin)) => need(hex(pin, 64), SCOPE)?,
            (None, None) => {}
            _ => return Err(SCOPE),
        }
        need(
            identifier(&self.login)
                && self.login.to_lowercase() != plan.login.to_lowercase()
                && hex(&self.actor_sha256, 64)
                && self.actor_sha256 != p.actor_sha256
                && self.database_id != p.database_id
                && self.database_id != p.repository_id
                && hex(&self.get_id, 32)
                && [&plan.lock_id, &change.save_id, &change.commit_id]
                    .into_iter()
                    .all(|id| id != &self.get_id),
            SCOPE,
        )
    }
}
impl Plan {
    fn peer_control(&self) -> &'static str {
        if self.managed_report_form.is_some() { "free" } else { "foreign" }
    }

    pub(super) fn verify_clients(
        &self, pair: &Value, history: &Value, id: &str, after: bool,
    ) -> Check<()> {
        if self.managed_report_form.is_none() {
            return self.verify_pair(pair, after);
        }
        let peer = self.receive.as_ref().ok_or(SCOPE)?;
        let original = peer.initial_form_body_sha256.as_deref().ok_or(SCOPE)?;
        let old = self.baseline.get(&self.load_files()[1]).ok_or(SCOPE)?;
        let next = &self.change()?.next_sha256;
        let content = &history["content"];
        let resources = &content["savedResources"];
        let descriptor = resources[id].as_str().ok_or(SCOPE)?;
        let body = resources[format!("{id}.0")].as_str().ok_or(SCOPE)?;
        need(
            history["version"] == 2 && history["newVersionMembers"] == json!([id])
                && content["savedResourcesCompared"] == true
                && content["storedModuleSha256"] == *next
                && resources.as_object().is_some_and(|r| r.len() == 2)
                && hex(descriptor, 64) && hex(body, 64) && body != original,
            "REPOSITORY_FORM_HISTORY",
        )?;
        let prior = json!({"descriptor":descriptor,"body":original,"module":old});
        let saved = json!({"descriptor":descriptor,"body":body,"module":next});
        let mut secondary = json!({"CONFIG":null,"CONFIGSAVE":if after { &saved } else { &prior }});
        if after {
            let marker = &pair["peer"]["rootMarkerSha256"];
            need(marker.as_str().is_some_and(|s| hex(s, 64)), "REPOSITORY_PAIR_DRIFT")?;
            secondary["rootMarkerSha256"] = marker.clone();
        }
        need(
            *pair == json!({
                "database":{"CONFIG":prior,"CONFIGSAVE":saved},
                "peer":secondary,
                "peerBindingVerified":true,"peerControl":"free"
            }),
            "REPOSITORY_PAIR_DRIFT",
        )
    }

    fn verify_pair(&self, pair: &Value, after: bool) -> Check<()> {
        let old = self
            .baseline
            .get(&paths(&self.module, &self.document)[1])
            .ok_or(SCOPE)?;
        let new = &self.change()?.next_sha256;
        let expected = if after { new } else { old };
        need(
            *pair
                == json!({
                    "database":{"CONFIG":old,"CONFIGSAVE":new},
                    "peer":{"CONFIG":null,"CONFIGSAVE":expected},
                    "peerBindingVerified":true,"peerControl":"foreign"
                }),
            "REPOSITORY_PAIR_DRIFT",
        )
    }
}

pub(super) fn exclusive(path: &Path) -> Check<File> {
    local(path)?;
    OpenOptions::new()
        .read(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| "REPOSITORY_BUSY")
}

impl Job<'_> {
    pub(super) fn pair(&self, state: &Value, after: bool) -> Check<Value> {
        let p = &self.reader.p;
        let peer = self.plan.receive.as_ref().ok_or(SCOPE)?;
        let paths = self.reader.check()?;
        let peer_path = p.root.join("peer/1Cv8.1CD");
        with_held(exclusive(&paths[0])?, |db| {
            with_held(exclusive(&peer_path)?, |secondary| {
                with_held(exclusive(&paths[1])?, |repo| {
                    let check = |a: &File, b: &File, c: &File| -> Check<()> {
                        need(
                            database_id(a)? == p.database_id
                                && database_id(b)? == peer.database_id
                                && database_id(c)? == p.repository_id
                                && self.reader.check()? == paths,
                            "REPOSITORY_PAIR_ID",
                        )
                    };
                    check(db, secondary, repo)?;
                    let control = self.plan.peer_control();
                    for (i, key, owner) in [(0, "target", "free"), (1, "control", control)] {
                        let target = &p.targets[i];
                        let t = Target {
                            object_uuid: target.object_uuid.clone(),
                            class_uuid: target.class_uuid.clone(),
                            version: if i == 0 { 2 } else { 1 },
                        };
                        let row = repository::inspect(
                            secondary,
                            repo,
                            &p.root_uuid,
                            &peer.actor_sha256,
                            &t,
                            Some(&peer.login),
                        )?;
                        need(
                            row["actorVerified"] == true
                                && row["capture"] == owner
                                && row["recordSha256"] == state[key]["recordSha256"],
                            "REPOSITORY_PEER_CAPTURE",
                        )?;
                    }
                    let id = &p.targets[0].object_uuid;
                    let module = |f: &mut File, received: bool| {
                        if self.plan.managed_report_form.is_some() {
                            return repository::history::report::form_layers(f, &p.root_uuid, id, received);
                        }
                        crate::storage::repository_module(
                            f,
                            &p.targets[0].object_uuid,
                            &self.plan.module,
                        )
                    };
                    let pair = json!({"database":module(db, false)?,"peer":module(secondary, after)?,"peerBindingVerified":true,"peerControl":control});
                    self.plan.verify_clients(&pair, &state["target"]["history"], id, after)?;
                    check(db, secondary, repo)?;
                    Ok(pair)
                })
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan() -> Plan {
        serde_json::from_value(json!({
          "module":"M","document":"D","login":"First","lockId":"1".repeat(32),
          "change":{"saveId":"2".repeat(32),"commitId":"3".repeat(32),"comment":"Test","nextSha256":"a".repeat(64)},
          "receive":{"getId":"4".repeat(32),"login":"Second","databaseId":[2,1],"actorSha256":"b".repeat(64)},
          "baseline":{"CommonModules/M/Ext/Module.bsl":"c".repeat(64)}
        })).unwrap()
    }
    #[test]
    fn peer_must_be_distinct_and_cannot_reuse_an_operation() {
        let mut plan = plan();
        let mut peer = plan.receive.take().unwrap();
        let primary:Settings=serde_json::from_value(json!({
            "root":"stand","platformExe":"1cv8.exe","ownerSha256":"","labSha256":"","fixtureSha256":"",
            "client":"database","databaseId":[1,1],"repositoryId":[3,1],"rootUuid":"","actorSha256":"f".repeat(64),
            "targets":[{"objectUuid":"","classUuid":"","version":1},{"objectUuid":"","classUuid":"","version":1}]
        })).unwrap();
        peer.validate(&plan, &primary).unwrap();
        for id in [primary.database_id, primary.repository_id] {
            peer.database_id = id;
            assert!(peer.validate(&plan, &primary).is_err());
        }
        peer.database_id = [2, 1];
        peer.actor_sha256 = primary.actor_sha256.clone();
        assert!(peer.validate(&plan, &primary).is_err());
        peer.actor_sha256 = "b".repeat(64);
        peer.login = "FIRST".into();
        assert!(peer.validate(&plan, &primary).is_err());
        peer.login = "Second".into();
        for digit in ["1", "2", "3"] {
            peer.get_id = digit.repeat(32);
            assert!(peer.validate(&plan, &primary).is_err());
        }
        peer.get_id = "4".repeat(32);
        plan.change = None;
        assert!(peer.validate(&plan, &primary).is_err());
    }
    #[test]
    fn exact_pair_before_and_after() {
        let p = plan();
        let mut pair = json!({"database":{"CONFIG":"c".repeat(64),"CONFIGSAVE":"a".repeat(64)},"peer":{"CONFIG":null,"CONFIGSAVE":"c".repeat(64)},"peerBindingVerified":true,"peerControl":"foreign"});
        p.verify_pair(&pair, false).unwrap();
        assert!(p.verify_pair(&pair, true).is_err());
        pair["peer"]["CONFIGSAVE"] = json!("a".repeat(64));
        p.verify_pair(&pair, true).unwrap();
        assert!(p.verify_pair(&pair, false).is_err());
        for path in [
            "/database/CONFIG",
            "/database/CONFIGSAVE",
            "/peer/CONFIG",
            "/peer/CONFIGSAVE",
            "/peerBindingVerified",
            "/peerControl",
        ] {
            let mut bad = pair.clone();
            *bad.pointer_mut(path).unwrap() = json!("d".repeat(64));
            assert!(p.verify_pair(&bad, true).is_err());
        }
        pair["peer"].as_object_mut().unwrap().remove("CONFIG");
        assert!(p.verify_pair(&pair, true).is_err());
    }
    #[test]
    fn receive_requires_commit_and_own_permission() {
        let mut p = plan();
        let a = Action::Get;
        assert!(a.parent() == Some(Action::Commit));
        assert_eq!(a.id(&p), "4".repeat(32));
        assert_eq!(
            a.args(&p, MODULE, &json!("f".repeat(64))),
            json!({
          "operationId":"4".repeat(32),"objectUuid":MODULE,"version":2,
          "confirmedGetPermission":true,"commitReceipt":"f".repeat(64)})
        );
        assert_eq!(a.version(false), 2);
        assert_eq!(a.version(true), 2);
        assert_eq!(a.state(false), "free");
        assert_eq!(a.state(true), "free");
        p.receive = None;
        assert!(a.id(&p).is_empty());
    }
}
