use super::*;
use std::collections::BTreeSet;

#[derive(Clone,Copy,PartialEq)]
enum Fault { None, Reserve, Race, LostAck, WrongAck, ChangedTree, LostRead, BadText, Confirm, Panic, Jump,
    ReservedRead, ReservedPending, ReservedOwner, ReservedText, ReservedTree }

struct Lab {
    grant: Grant,
    text: String,
    fault: Fault,
    pending: Option<Ticket>,
    used: BTreeSet<Pin>,
    reads: usize,
    attempts: usize,
    writes: usize,
}

// Synthetic BSL. The dirty buffer below adds CRLF so both line endings are exercised.
fn fixture() -> String {
    "Процедура Пример()\n    Сообщить(\"Учебная строка\");\nКонецПроцедуры\n".to_owned()
}

impl Lab {
    fn new(dirty:bool) -> Self {
        let saved=fixture();
        let text=if dirty {format!("{saved}\r\n// Моя строка 🌍 конец\r\n")} else {saved.clone()};
        let selection=Selection {
            // SAFETY: synthetic selection uses the current test process only.
            thread:unsafe{ GetCurrentThreadId() }, pid:std::process::id(),
            birth:u64::from_str_radix(&broker_birth().unwrap(),16).unwrap(),
            version:BUILD, artificial:true, pending:false, dirty,
            database:[2;32], lease:[3;32], revision:11, document:7, buffer:13,
            config:0x3328663e_b799_5b56_b8ef_7d8f0445d00f, parent:0x11554ecd_544a_53ef_9e7a_f3694348c457,
            form:0x6837d1d0_041c_5f01_aa54_f7465ac553b8, property:0x32e087ab_1491_49b6_aba7_43571b41ac2b,
        };
        let grant=Grant { selection, source:hash(&text), tree:[5;32], saved:hash(&saved),
            database:hash(&saved), version:19, capture_owner:[6;32], writable:true, owned:true };
        Self {grant,text,fault:Fault::None,pending:None,used:BTreeSet::new(),reads:0,attempts:0,writes:0}
    }

    fn observe_now(&self) -> Observation {
        Observation {grant:self.grant, read:Snapshot {
            selection:self.grant.selection, text:self.text.clone(), sha256:hash(&self.text),
        }}
    }

    fn plan(&self)->Change {
        let (from,to)=if self.grant.selection.dirty {("🌍","🚀ёж")} else {("Учебная строка","Проверено 🚀")};
        let start = self.text[..self.text.find(from).unwrap()].encode_utf16().count();
        Change::prepare(self.grant,self.observe_now(),[1;32],start,start+from.encode_utf16().count(),
            to,self.grant.selection.dirty.then_some(self.grant.source)).unwrap()
    }
}

impl Editor for Lab {
    fn observe(&mut self)->Option<Observation> {
        self.reads+=1;
        if self.writes>0 && self.fault==Fault::LostRead {return None;}
        let mut sample=self.observe_now();
        // The independent reader can disagree with the writer's view while
        // the durable reservation is being created, before either direction.
        if self.pending.is_some_and(|t| t.before.version==self.grant.version) {
            match self.fault {
                Fault::ReservedRead=>return None,
                Fault::ReservedPending=>sample.read.selection.pending=true,
                Fault::ReservedOwner=>sample.grant.capture_owner=[9;32],
                Fault::ReservedText=>sample.read.text.push('!'),
                Fault::ReservedTree=>sample.grant.tree=[9;32],
                _=>{}
            }
        }
        if self.writes>0 && self.fault==Fault::BadText {sample.read.text.push('!');}
        Some(sample)
    }

    fn reserve(&mut self,ticket:&Ticket)->bool {
        if self.pending.is_some() || !self.used.insert(ticket.key) {return false;}
        self.pending=Some(*ticket);
        if self.fault==Fault::Race {self.grant.selection.revision+=1;}
        self.fault!=Fault::Reserve
    }

    fn replace_once(&mut self,ticket:&Ticket,insert:&str)->Option<Ack> {
        self.attempts+=1;
        assert!(self.pending.as_ref()==Some(ticket));
        if ticket.before!=self.grant || hash(&self.text)!=ticket.before.source {return None;}
        // This provider only mutates a Rust String. Use independent byte offsets.
        let offset=|n|self.text.char_indices().map(|(i,_)|i).chain([self.text.len()])
            .find(|i| self.text[..*i].encode_utf16().count()==n);
        let range=offset(ticket.start)?..offset(ticket.end)?;
        self.text.replace_range(range,insert);
        self.writes+=1;
        self.grant.selection.dirty=true;
        self.grant.version+=1;
        if self.fault==Fault::Jump { self.grant.version+=1; }
        self.grant.source=hash(&self.text);
        assert_eq!(self.grant.source,ticket.candidate);
        let mut ack=Ack {ticket:*ticket,after:self.grant};
        match self.fault {
            Fault::LostAck=>return None,
            Fault::WrongAck=>ack.ticket.key=[9;32],
            Fault::ChangedTree=>self.grant.tree=[8;32],
            Fault::Panic=>panic!("simulated interruption"),
            _=>{}
        }
        Some(ack)
    }

    fn confirm(&mut self,ticket:&Ticket,after:&Grant)->bool {
        assert!(self.pending.as_ref()==Some(ticket) && *after==self.grant);
        if self.fault==Fault::Confirm {return false;}
        self.pending=None;
        true
    }
}

#[test]
fn unexpected_version_jump_never_confirms_or_retries() {
    for version in [u32::MAX-3,19] {
        let mut lab=Lab::new(true);
        lab.grant.version=version;
        lab.fault=Fault::Jump;
        let mut plan=lab.plan();
        assert_eq!(plan.execute(&mut lab).err(),Some(Error::Unknown));
        assert_eq!(lab.grant.version,version+2);
        assert!(plan.unknown() && lab.pending.is_some());
        assert_eq!(plan.execute(&mut lab).err(),Some(Error::Unknown));
        assert_eq!(plan.prepare_reverse(lab.observe_now(),[2;32]).err(),Some(Error::Unknown));
        assert_eq!(lab.writes,1);
    }
}

#[test]
fn skipped_reverse_version_keeps_the_reservation() {
    let mut lab=Lab::new(false);
    let mut plan=lab.plan();
    plan.execute(&mut lab).unwrap();
    let mut back=plan.prepare_reverse(lab.observe_now(),[2;32]).unwrap();
    lab.fault=Fault::Jump;
    assert_eq!(back.execute(&mut lab).err(),Some(Error::Unknown));
    assert!(lab.pending.is_some() && back.unknown());
    assert_eq!(back.execute(&mut lab).err(),Some(Error::Unknown));
    assert_eq!(lab.writes,2);
}

#[test]
fn plan_needs_room_for_the_edit_and_its_verified_inverse() {
    for version in [u32::MAX-2, u32::MAX-1] {
        let mut lab=Lab::new(true);
        let range=*lab.plan().ticket();
        lab.grant.version=version;
        let result=Change::prepare(lab.grant,lab.observe_now(),[1;32],range.start,range.end,
            "замена",Some(lab.grant.source));
        assert_eq!(result.err(),Some(Error::Scope));
        assert!(lab.pending.is_none() && lab.used.is_empty() && lab.writes==0);
    }
}

#[test]
fn last_reversible_pair_can_finish_but_cannot_wrap() {
    let mut lab=Lab::new(true);
    lab.grant.version=u32::MAX-3;
    let source=lab.text.clone();
    let mut plan=lab.plan();
    plan.execute(&mut lab).unwrap();
    let mut undo=plan.prepare_reverse(lab.observe_now(),[2;32]).unwrap();
    undo.execute(&mut lab).unwrap();
    assert_eq!((lab.grant.version,lab.writes),(u32::MAX-1,2));
    assert_eq!(lab.text,source);
    assert_eq!(undo.prepare_reverse(lab.observe_now(),[3;32]).err(),Some(Error::Scope));
    assert!(lab.pending.is_none());
}

#[test]
fn independent_read_after_reservation_blocks_forward_and_reverse_dispatch() {
    for fault in [Fault::ReservedRead,Fault::ReservedPending,Fault::ReservedOwner,
        Fault::ReservedText,Fault::ReservedTree,Fault::Race] {
        for reverse in [false,true] {
            let mut lab=Lab::new(true);
            let mut change=lab.plan();
            if reverse {
                change.execute(&mut lab).unwrap();
                change=change.prepare_reverse(lab.observe_now(),[2;32]).unwrap();
            }
            let original=lab.text.clone();
            let calls=(lab.attempts,lab.writes);
            lab.fault=fault;
            let result=change.execute(&mut lab);
            assert_eq!((lab.attempts,lab.writes),calls);
            assert_eq!(result.err(),Some(Error::Unknown));
            assert!(change.unknown() && lab.pending.as_ref()==Some(change.ticket()));
            let reads=lab.reads;
            lab.fault=Fault::None;
            assert_eq!(change.execute(&mut lab).err(),Some(Error::Unknown));
            assert_eq!(change.prepare_reverse(lab.observe_now(),[8;32]).err(),Some(Error::Unknown));
            assert_eq!(lab.reads,reads);
            assert_eq!((lab.attempts,lab.writes),calls);
            assert_eq!(lab.text,original);
        }
    }
}

#[test]
fn explicit_reverse_restores_clean_or_unsaved_source_without_clearing_dirty_flag() {
    for dirty in [true,false] {
        let mut lab=Lab::new(dirty);
        let original=lab.text.clone();
        let saved=lab.grant.saved;
        let mut plan=lab.plan();
        let result=plan.execute(&mut lab).unwrap();
        assert_eq!((lab.reads,lab.writes),(3,1));
        assert_ne!(original,lab.text);
        assert!(plan.execute(&mut lab).unwrap()==result);
        assert_eq!((lab.reads,lab.writes),(3,1));
        assert_eq!(plan.prepare_reverse(lab.observe_now(),[1;32]).err(),Some(Error::Order));
        let mut reverse=plan.prepare_reverse(lab.observe_now(),[2;32]).unwrap();
        let restored=reverse.execute(&mut lab).unwrap();
        assert_eq!(original,lab.text);
        assert_eq!((lab.reads,lab.writes),(6,2));
        assert_eq!((restored.saved,restored.database,restored.source),(saved,saved,hash(&original)));
        assert!(restored.selection.dirty && lab.pending.is_none());
    }
}

#[test]
fn clean_flag_cannot_hide_a_difference_from_saved_text() {
    // All reads agree with the grant. Only the editor flag is misleading.
    let mut lab = Lab::new(true);
    lab.grant.selection.dirty = false;
    assert_ne!(lab.grant.source, lab.grant.saved);
    for approval in [None, Some(lab.grant.source)] {
        let plan = Change::prepare(lab.grant, lab.observe_now(), [1;32], 1, 2, "Ж", approval);
        assert_eq!(plan.err(), Some(Error::Dirty));
    }
    assert!(lab.pending.is_none() && lab.used.is_empty() && lab.writes == 0);
}

#[test]
fn clean_text_matches_saved_even_if_database_is_older() {
    let mut lab = Lab::new(false);
    lab.grant.database = hash("previous applied module");
    assert_ne!(lab.grant.saved, lab.grant.database);
    let initial = lab.text.clone();
    let mut forward = lab.plan();
    forward.execute(&mut lab).unwrap();
    let mut back = forward.prepare_reverse(lab.observe_now(), [2;32]).unwrap();
    let restored = back.execute(&mut lab).unwrap();
    assert_eq!(lab.text, initial);
    assert_eq!(restored.source, restored.saved);
    assert_eq!(restored.database, hash("previous applied module"));
    assert!(restored.selection.dirty);
}

#[test]
fn dirty_source_requires_exact_authorization() {
    let lab=Lab::new(true);
    for pin in [None,Some(lab.grant.saved)] {
        assert_eq!(Change::prepare(lab.grant,lab.observe_now(),[1;32],1,2,"Ж",pin).err(),Some(Error::Dirty));
    }
}

#[test]
fn rejects_broken_boundaries_and_lossy_inverse() {
    let lab=Lab::new(true);
    for (needle,skip,delete,error) in [("🌍",1,0,Refusal::Surrogate),
        ("\r\n",1,0,Refusal::CrLf),("\r\n",0,2,Refusal::MixedEndings)] {
        let start=lab.text[..lab.text.find(needle).unwrap()].encode_utf16().count()+skip;
        let denied=Change::prepare(lab.grant,lab.observe_now(),[1;32],start,start+delete,"Z",Some(lab.grant.source));
        assert_eq!(denied.err(),Some(Error::Text(error)));
    }
}

#[test]
fn rejects_owner_selection_and_source_drift_before_reservation() {
    let changes:&[fn(&mut Lab)]=&[
        |b|b.grant.selection.form+=1, |b|b.grant.selection.parent+=1,
        |b|b.grant.selection.config+=1, |b|b.grant.selection.property+=1,
        |b|b.grant.selection.revision+=1, |b|b.grant.selection.buffer+=1,
        |b|b.grant.selection.document+=1, |b|b.grant.selection.version[3]+=1,
        |b|b.grant.selection.pid+=1, |b|b.grant.selection.thread+=1,
        |b|b.grant.selection.birth+=1, |b|b.grant.selection.database[31]+=1,
        |b|b.grant.selection.lease[31]+=1, |b|b.grant.capture_owner[31]+=1,
        |b|b.grant.selection.dirty=false, |b|b.grant.selection.artificial=false,
        |b|b.grant.owned=false, |b|b.grant.writable=false, |b|b.grant.version+=1,
        |b|b.grant.saved[0]+=1, |b|b.grant.database[0]+=1, |b|b.grant.tree[0]+=1,
        |b|b.text.push('!'),
    ];
    for change in changes {
        let mut lab=Lab::new(true);
        let mut plan=lab.plan();
        change(&mut lab);
        assert!(plan.execute(&mut lab).is_err());
        assert!(lab.pending.is_none() && lab.used.is_empty() && lab.writes==0);
    }
}

#[test]
fn reservation_and_readback_failures_never_retry_or_reverse() {
    for fault in [Fault::Reserve,Fault::Race,Fault::LostAck,Fault::WrongAck,Fault::ChangedTree,
                  Fault::LostRead,Fault::BadText,Fault::Confirm,Fault::Panic] {
        let mut lab=Lab::new(true);
        let mut plan=lab.plan();
        lab.fault=fault;
        let outcome=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||plan.execute(&mut lab)));
        if fault==Fault::Panic {assert!(outcome.is_err());}
        else {assert_eq!(outcome.unwrap().err(),Some(Error::Unknown));}
        assert!(plan.unknown() && lab.pending.is_some());
        assert_eq!(lab.writes,usize::from(!matches!(fault,Fault::Reserve|Fault::Race)));
        let counts=(lab.reads,lab.writes);
        assert_eq!(plan.execute(&mut lab).err(),Some(Error::Unknown));
        assert_eq!(plan.prepare_reverse(lab.observe_now(),[4;32]).err(),Some(Error::Unknown));
        assert_eq!(counts,(lab.reads,lab.writes));
    }
}

#[test]
fn pending_owner_latches_without_attempting_a_write() {
    let mut lab=Lab::new(true);
    let mut plan=lab.plan();
    lab.grant.selection.pending=true;
    assert_eq!(plan.execute(&mut lab).err(),Some(Error::Unknown));
    lab.grant.selection.pending=false;
    assert_eq!(plan.execute(&mut lab).err(),Some(Error::Unknown));
    assert!(lab.used.is_empty() && lab.writes==0);
}

#[test]
fn reverse_cannot_overwrite_intervening_changes() {
    let mut lab=Lab::new(true);
    let mut plan=lab.plan();
    plan.execute(&mut lab).unwrap();
    let mut reverse=plan.prepare_reverse(lab.observe_now(),[2;32]).unwrap();
    lab.text.push_str("// новая работа");
    assert_eq!(reverse.execute(&mut lab).err(),Some(Error::Drift));
    assert!(lab.text.ends_with("// новая работа") && lab.writes==1);
}

#[test]
fn new_client_cannot_replace_an_unresolved_reservation() {
    let mut lab=Lab::new(true);
    lab.fault=Fault::Reserve;
    let mut original=lab.plan();
    assert_eq!(original.execute(&mut lab).err(),Some(Error::Unknown));
    let reserved=lab.pending;
    drop(original);
    lab.fault=Fault::None;
    for key in [[1;32],[2;32]] {
        let range=lab.plan().ticket;
        let mut next=Change::prepare(lab.grant,lab.observe_now(),key,range.start,range.end,
            "другая строка",Some(lab.grant.source)).unwrap();
        assert_eq!(next.execute(&mut lab).err(),Some(Error::Unknown));
        assert!(next.unknown() && lab.pending==reserved && lab.writes==0);
    }
}

#[test]
fn new_client_never_reuses_a_confirmed_key_after_reversal() {
    let mut lab=Lab::new(true);
    let mut first=lab.plan();
    first.execute(&mut lab).unwrap();
    first.prepare_reverse(lab.observe_now(),[2;32]).unwrap().execute(&mut lab).unwrap();
    drop(first);
    let mut duplicate=lab.plan();
    assert_eq!(duplicate.execute(&mut lab).err(),Some(Error::Unknown));
    assert_eq!(lab.writes,2);
}

#[test]
fn no_reverse_before_native_ack_or_with_stale_selection() {
    let mut lab=Lab::new(false);
    let mut change=lab.plan();
    assert_eq!(change.prepare_reverse(lab.observe_now(),[8;32]).err(),Some(Error::Order));
    change.execute(&mut lab).unwrap();
    lab.grant.selection.buffer+=1;
    assert_eq!(change.prepare_reverse(lab.observe_now(),[8;32]).err(),Some(Error::Drift));
    assert_eq!(lab.writes,1);
}
