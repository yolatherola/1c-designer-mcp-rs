//! A sealed two-file module payload with a separate comparison set.
//! Capture, save and commit are distinct operations with independent grants.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(in crate::repository) struct Change {
    pub(super) save_id: String,
    pub(super) commit_id: String,
    pub(in crate::repository) next_sha256: String,
    pub(in crate::repository) comment: String,
}
impl Change {
    pub(super) fn validate(&self, p: &Plan) -> Check<()> {
        let ids = [&p.lock_id, &self.save_id, &self.commit_id];
        need(
            ids.iter().all(|v| hex(v, 32))
                && ids[0] != ids[1]
                && ids[0] != ids[2]
                && ids[1] != ids[2]
                && p.release_id.is_empty(),
            SCOPE,
        )?;
        let [xml, bsl] = p.load_files();
        need(
            hex(&self.next_sha256, 64)
                && p.baseline.get(&bsl).is_some_and(|h| *h != self.next_sha256 ||
                    p.review().is_some_and(|r|p.baseline.get(&xml)!=Some(&r.layout_sha256))),
            SCOPE,
        )?;
        need(
            self.comment.trim() == self.comment
                && self
                    .comment
                    .chars()
                    .next()
                    .is_some_and(char::is_alphanumeric)
                && self.comment.encode_utf16().count() <= 120
                && !self
                    .comment
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '"' | '\\' | '/' | ';' | '=')),
            SCOPE,
        )
    }
}
impl Plan {
    pub(super) fn change(&self) -> Check<&Change> {
        self.change.as_ref().ok_or(SCOPE)
    }
    pub(super) fn updated(&self) -> Check<BTreeMap<String, String>> {
        let mut files = self.baseline.clone();
        let name = &self.load_files()[1];
        need(
            files
                .insert(name.clone(), self.change()?.next_sha256.clone())
                .is_some(),
            SCOPE,
        )?;
        if let Some(r)=self.review() {
            need(files.insert(self.load_files()[0].clone(),r.layout_sha256.clone()).is_some(),SCOPE)?;
        }
        Ok(files)
    }
    pub(super) fn payload(&self, root: &Path) -> Check<PathBuf> {
        let dir = root.join("repository-source");
        let updated = self.updated()?;
        let [xml, bsl] = self.load_files();
        let expected = BTreeMap::from([
            (xml.clone(), updated[&xml].clone()),
            (bsl.clone(), updated[&bsl].clone()),
        ]);
        exact_files(&dir, &expected).map_err(|_| SOURCE)?;
        let raw = pinned(&dir.join(&bsl), &updated[&bsl], 32768)?;
        let text = std::str::from_utf8(&raw).map_err(|_| SOURCE)?;
        need(
            text.starts_with('\u{feff}') && text.len() > 3 && !text.contains('\0'),
            SOURCE,
        )?;
        Ok(dir)
    }
}
impl Job<'_> {
    pub(super) fn check_saved(&self, step: &str) -> Check<()> {
        if self.action == Action::Commit
            || matches!(self.action, Action::Save | Action::Get) && step == "after"
        {
            exact_files(&self.file(step), &self.plan.updated()?).map_err(|_| SOURCE)
        } else {
            self.plan.verify(&self.file(step), &self.reader.p)
        }
    }
    pub(super) fn guard_source(&self, guards: &mut Vec<File>) -> Check<()> {
        if self.plan.change.is_none() {
            return Ok(());
        }
        let p = &self.reader.p;
        let base = self.plan.payload(&p.root)?;
        guards.push(directory(&base)?);
        let [xml, bsl] = self.plan.load_files();
        for path in [base.join(xml), base.join(bsl)] {
            guards.push(held(&path)?);
        }
        self.plan.payload(&p.root)?;
        Ok(())
    }
    pub(super) fn validate_history(
        &self,
        before: &Value,
        post: &Value,
        final_state: &Value,
    ) -> Check<()> {
        let change = self.plan.change.as_ref();
        if change.is_none() && self.plan.managed_report_form.is_none() {
            return Ok(());
        }
        for (row, after) in [(before, false), (post, true), (final_state, true)] {
            let history = &row["target"]["history"];
            let published = self.action.version(after) == 2;
            let target = &self.reader.p.targets[0].object_uuid;
            need(
                history["version"] == self.action.version(after)
                    && history["baseHistorySha256"]
                        .as_str()
                        .is_some_and(|h| hex(h, 64))
                    && history["baseHistorySha256"]
                        == before["target"]["history"]["baseHistorySha256"]
                    && history["versionRecordSha256"]
                        .as_str()
                        .is_some_and(|h| hex(h, 64)),
                UNKNOWN,
            )?;
            if published {
                need(
                    history["newVersionMembers"] == json!([target])
                        && history["authorAndCommentVerified"] == true
                        && history["content"]["storedModuleSha256"] == change.ok_or(UNKNOWN)?.next_sha256,
                    UNKNOWN,
                )?;
            } else {
                need(
                    history["newVersionMembers"] == json!([])
                        && history["content"].is_null()
                        && history["versionRecordSha256"]
                            == before["target"]["history"]["versionRecordSha256"],
                    UNKNOWN,
                )?;
            }
        }
        for k in [
            "versionRecordSha256",
            "newVersionMembers",
            "content",
            "historyRows",
        ] {
            need(
                post["target"]["history"][k] == final_state["target"]["history"][k],
                UNKNOWN,
            )?;
        }
        if matches!(self.action, Action::Save | Action::Get) {
            same_record(before, post, "target")?;
        }
        if self.action == Action::Get {
            need(post["pair"] == final_state["pair"], "REPOSITORY_PAIR_DRIFT")?;
            for k in [
                "versionRecordSha256",
                "newVersionMembers",
                "content",
                "historyRows",
            ] {
                need(
                    before["target"]["history"][k] == post["target"]["history"][k],
                    UNKNOWN,
                )?;
            }
        }
        Ok(())
    }
}
impl Reader {
    // The closed two-version fixture has a committed Main and a different,
    // still applied DB module. No write operation is exposed to saved sessions.
    pub(crate) fn committed_identity(&self) -> Check<(String, Value)> {
        let target = &self.p.targets[0];
        need(
            self.module_version()? == 2,
            "SAVED_COMMIT_REQUIRED",
        )?;
        let property = match target.class_uuid.as_str() {
            MODULE => "d5963243-262e-4398-b4d7-fb16d06484f6",
            repository::history::report::FORM => {
                self.saved_form_receipt()?;
                "32e087ab-1491-49b6-aba7-43571b41ac2b"
            }
            _ => return Err("SAVED_COMMIT_SCOPE"),
        };
        let check = self.read_at(&target.object_uuid, Some(2))?;
        need(
            check["capture"] == "free" && check["actorVerified"] == true,
            "SAVED_COMMIT_SCOPE",
        )?;
        Ok((
            self.p.root_uuid.clone(),
            json!({(target.object_uuid.clone()):{"wire":{"property_uuid":property}}}),
        ))
    }
    // A commit does not resolve a later incomplete Get. Keep such a
    // profile sealed even when the primary client still has readable bytes.
    pub(in crate::repository) fn saved_form_receipt(&self) -> Check<Value> {
        let plan = self.p.actions.as_ref().ok_or(SCOPE)?;
        need(plan.managed_report_form.is_some(), "SAVED_COMMIT_REQUIRED")?;
        let commit = Job::new(self, plan, Action::Commit);
        let receipt = commit.verified(&commit.prior().map_err(|_| UNKNOWN)?).map_err(|_| UNKNOWN)?;
        if !absent(&Action::Get.folder(&self.p.root))? {
            need(plan.receive.is_some(), UNKNOWN)?;
            let get = Job::new(self, plan, Action::Get);
            get.verified(&receipt["receiptSha256"]).map_err(|_| UNKNOWN)?;
        }
        let state = load(&commit.file("final.json"))?;
        need(hash(&state)? == receipt["observations"]["final"], UNKNOWN)?;
        Ok(state)
    }
    pub(crate) fn committed_source(&self, id: &str, main: bool) -> Check<Value> {
        need(
            id == self.p.targets[0].object_uuid && self.module_version()? == 2,
            "SAVED_COMMIT_SCOPE",
        )?;
        let v = self.inspect_selected(id, Some(2), Some(main))?;
        need(self.module_version()? == 2, "SAVED_COMMIT_DRIFT")?;
        Ok(v)
    }
    pub(in crate::repository) fn saved_grant(
        &self, main: bool, already_read: u64,
    ) -> Check<crate::storage::SavedPair<'_>> {
        let plan = self.p.actions.as_ref().ok_or(SCOPE)?;
        let change = plan.change()?;
        let name = &plan.load_files()[1];
        Ok(crate::storage::SavedPair {
            applied: plan.baseline.get(name).ok_or(SCOPE)?,
            saved: &change.next_sha256,
            main,
            already_read,
        })
    }

    pub(in crate::repository) fn committed_pair(
        &self,
        db: &mut std::fs::File,
        id: &str,
        proof: &Value,
        main: bool,
    ) -> Check<Value> {
        let plan = self.p.actions.as_ref().ok_or(SCOPE)?;
        let change = plan.change()?;
        need(plan.managed_report_form.is_none(), SCOPE)?;
        need(
            proof["history"]["content"]["storedModuleSha256"] == change.next_sha256,
            "SAVED_COMMIT_DRIFT",
        )?;
        let grant = self.saved_grant(main, proof["databaseRead"]["physicalBytesRead"]
            .as_u64().ok_or("REPOSITORY_BUDGET")?)?;
        crate::storage::repository_pair(db, id, &plan.module, Some(grant))
    }
    pub(crate) fn change_enabled(&self) -> bool {
        self.p.actions.as_ref().is_some_and(|p| p.change.is_some())
    }
    pub(in crate::repository) fn module_version(&self) -> Check<u64> {
        let Some(plan) = self.p.actions.as_ref().filter(|p| p.change.is_some()) else {
            return Ok(1);
        };
        let job = Job::new(self, plan, Action::Commit);
        if absent(&job.dir)? {
            return Ok(1);
        }
        let prior = job.prior().map_err(|_| UNKNOWN)?;
        job.verified(&prior).map_err(|_| UNKNOWN)?;
        Ok(2)
    }
}
