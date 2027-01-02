//! Same-process transaction for the owned .1859 x64 training form.
//! There is no 1C writer in this crate. A sealed owner must supply the
//! compare-and-replace boundary, durable reservation and independent reader.
#[cfg(not(all(windows, target_arch = "x86_64")))]
compile_error!("Only Windows x64 for 8.3.27.1859");

use designer_reader_8327::{Selection, Snapshot, BUILD};
use designer_mcp::{Capture, Refusal, assigned::broker_birth, sha256};
use sha2::{Digest, Sha256};
use std::{marker::PhantomData, rc::Rc};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;

type Pin = [u8;32];
type Result<T> = std::result::Result<T, Error>;
#[derive(Debug,PartialEq)]
pub enum Error { Scope, Ownership, Drift, Dirty, Text(Refusal), Unknown, Order }

/// Authenticated by the local owner independently of the MCP arguments.
/// The tab selection and the BSL text version are different revisions.
#[derive(Clone,Copy,PartialEq,Eq)]
pub struct Grant {
    pub selection: Selection,
    pub source: Pin,
    pub version: u32,
    pub tree: Pin,
    /// Digest of the saved module text in the same byte representation as source.
    pub saved: Pin,
    pub database: Pin,
    pub capture_owner: Pin,
    pub writable: bool,
    pub owned: bool,
}

impl Grant {
    fn validate(&self) -> Result<()> {
        let s = self.selection;
        if s.pending { return Err(Error::Unknown); }
        if !self.owned || !self.writable || self.capture_owner == [0;32] {
            return Err(Error::Ownership);
        }
        // SAFETY: this reads the ID of the calling thread only.
        let thread = unsafe { GetCurrentThreadId() };
        if !s.artificial || s.version != BUILD || s.pid != std::process::id()
            || s.thread != thread || s.birth == 0
            || broker_birth().map_err(|_| Error::Scope)? != format!("{:016x}",s.birth)
            || [s.document,s.buffer,s.revision].contains(&0)
            || [s.lease,s.database,self.source,self.tree,self.saved,self.database].contains(&[0;32])
            || self.version == 0 || self.version == u32::MAX
            || (s.config,s.parent,s.form,s.property) != (
                0x3328663e_b799_5b56_b8ef_7d8f0445d00f, 0x11554ecd_544a_53ef_9e7a_f3694348c457,
                0x6837d1d0_041c_5f01_aa54_f7465ac553b8, 0x32e087ab_1491_49b6_aba7_43571b41ac2b)
        { return Err(Error::Scope); }
        // A contradictory clean flag must never bypass exact dirty-source approval.
        // The applied database is independent and can legitimately be older.
        if !s.dirty && self.source != self.saved {
            return Err(Error::Dirty);
        }
        Ok(())
    }

    fn verify(&self, observation: &Observation) -> Result<()> {
        observation.grant.validate()?;
        let read = &observation.read;
        if *self != observation.grant || self.selection != read.selection
            || self.source != read.sha256 || hash(&read.text) != self.source {
            return Err(Error::Drift);
        }
        Ok(())
    }
}

fn hash(s:&str)->Pin { Sha256::digest(s.as_bytes()).into() }

pub struct Observation {
    pub grant: Grant,
    pub read: Snapshot,
}

/// The native owner is responsible for serializing access to the selected
/// document. Never let a peer supply an implementation or a process handle.
pub trait Editor {
    /// Acquire a new double read from the pinned reader and fresh permissions.
    fn observe(&mut self) -> Option<Observation>;
    /// Reserve this exact key, source, scope and candidate persistently before
    /// any write. Reject every duplicate and any unresolved earlier operation.
    fn reserve(&mut self, ticket: &Ticket) -> bool;
    /// Compare all of ticket.before under the selection lock and apply at
    /// most one half-open UTF-16 range. None means unknown, never retry.
    fn replace_once(&mut self, ticket: &Ticket, insert: &str) -> Option<Ack>;
    /// Append the verified result before the next operation becomes possible.
    fn confirm(&mut self, ticket: &Ticket, after: &Grant) -> bool;
}

#[derive(Clone,Copy,PartialEq,Eq)]
pub struct Ticket {
    pub key: Pin,
    pub before: Grant,
    pub start: usize,
    pub end: usize,
    pub candidate: Pin,
}

pub struct Ack {
    pub ticket: Ticket,
    pub after: Grant,
}

enum State { Ready, Unknown, Confirmed(Grant) }

/// Use only on the owning thread. Never clear a dirty flag or save a module.
pub struct Change {
    ticket: Ticket,
    capture: Capture,
    insert: String,
    removed: String,
    state: State,
    _thread: PhantomData<Rc<()>>,
}

impl Change {
    /// Dirty text requires an explicit grant for that exact, already known
    /// buffer. An unreviewed manual change never qualifies as this grant.
    pub fn prepare(grant: Grant, fresh: Observation, key: Pin, start: usize, end: usize,
                   insert: &str, approved_dirty_source: Option<Pin>) -> Result<Self> {
        grant.validate()?;
        // MAX is an invalid observation. A forward edit must leave at least
        // one further valid version available for its explicit inverse.
        if grant.version >= u32::MAX-2 { return Err(Error::Scope); }
        Self::prepare_range(grant,fresh,key,start,end,insert,approved_dirty_source)
    }

    fn prepare_range(grant: Grant, fresh: Observation, key: Pin, start: usize, end: usize,
                     insert: &str, approved_dirty_source: Option<Pin>) -> Result<Self> {
        grant.validate()?;
        if grant.version >= u32::MAX-1 { return Err(Error::Scope); }
        if key == [0;32] { return Err(Error::Order); }
        grant.verify(&fresh)?;
        if grant.selection.dirty.then_some(grant.source) != approved_dirty_source {
            return Err(Error::Dirty);
        }
        let text = fresh.read.text;
        let digest = sha256(text.as_bytes());
        let flags = 32 | if grant.selection.dirty {4} else {0};
        let capture = Capture::from_verified_reply(text,&digest,grant.version,flags).map_err(Error::Text)?;
        let plan = capture.propose(&digest,grant.version,start,end,insert).map_err(Error::Text)?;
        let units:Vec<_> = capture.snapshot_text().map_err(Error::Text)?.encode_utf16().collect();
        let removed = String::from_utf16(&units[start..end]).map_err(|_|Error::Drift)?;
        let candidate = String::from_utf16(&[&units[..start],
            &plan.replacement.encode_utf16().collect::<Vec<_>>(), &units[end..]].concat())
            .map_err(|_|Error::Drift)?;
        if sha256(candidate.as_bytes()) != plan.candidate_sha256 { return Err(Error::Drift); }
        // A deletion can be a valid forward range while the inverse would
        // normalize or refuse line breaks. Prove byte-for-byte reversibility first.
        let inverse = Capture::from_verified_reply(candidate.clone(),&plan.candidate_sha256,
            grant.version,flags).map_err(Error::Text)?;
        let back = inverse.propose(&plan.candidate_sha256,grant.version,start,
            start+plan.replacement.encode_utf16().count(),&removed).map_err(Error::Text)?;
        if back.candidate_sha256 != digest { return Err(Error::Drift); }
        Ok(Self {
            ticket: Ticket { key, before:grant, start, end, candidate:hash(&candidate) },
            capture, insert:plan.replacement, removed, state:State::Ready, _thread:PhantomData,
        })
    }

    pub fn ticket(&self) -> &Ticket { &self.ticket }
    pub fn unknown(&self) -> bool { matches!(self.state, State::Unknown) }

    /// The same confirmed instance returns its existing result without I/O.
    /// Once the reservation is attempted, every incomplete outcome is unknown.
    pub fn execute(&mut self, owner: &mut impl Editor) -> Result<Grant> {
        match self.state {
            State::Unknown => return Err(Error::Unknown),
            State::Confirmed(result) => return Ok(result),
            State::Ready => {}
        }
        let ticket = &self.ticket;
        ticket.before.validate()?;
        self.capture.snapshot_text().map_err(Error::Text)?;
        let fresh = owner.observe().ok_or(Error::Drift)?;
        if fresh.grant.selection.pending || fresh.read.selection.pending {
            self.state = State::Unknown;
            return Err(Error::Unknown);
        }
        ticket.before.verify(&fresh)?;
        if self.capture.snapshot_text().map_err(Error::Text)? != fresh.read.text {
            return Err(Error::Drift);
        }
        self.state = State::Unknown;
        if !owner.reserve(ticket) || !self.capture.fresh() { return Err(Error::Unknown); }
        // A durable reservation can take time. Require the independent reader
        // to still agree before dispatch, including on an explicit reversal.
        // The writer must also compare under its selection lock.
        let reserved = owner.observe().ok_or(Error::Unknown)?;
        ticket.before.verify(&reserved).map_err(|_|Error::Unknown)?;
        if self.capture.snapshot_text().map_err(|_|Error::Unknown)? != reserved.read.text {
            return Err(Error::Unknown);
        }
        let ack = owner.replace_once(ticket, &self.insert).ok_or(Error::Unknown)?;
        let mut expected = ticket.before;
        expected.selection.dirty = true;
        expected.source = ticket.candidate;
        // The training owner promises exactly one revision per replacement.
        // A jump can conceal another edit or consume the inverse's last slot.
        // Keep the reservation even if the resulting text happens to match.
        expected.version = expected.version.checked_add(1).ok_or(Error::Unknown)?;
        if ack.ticket != *ticket || ack.after != expected { return Err(Error::Unknown); }
        let after = owner.observe().ok_or(Error::Unknown)?;
        expected.verify(&after).map_err(|_|Error::Unknown)?;
        if !owner.confirm(ticket,&expected) { return Err(Error::Unknown); }
        self.state = State::Confirmed(expected);
        Ok(expected)
    }

    /// Only prepare a distinct, explicitly authorized reverse operation.
    /// It must pass a new read, reservation, native ACK and final read too.
    pub fn prepare_reverse(&self, fresh: Observation, new_key: Pin) -> Result<Self> {
        let after = match self.state {
            State::Confirmed(result) => result,
            State::Unknown => return Err(Error::Unknown),
            State::Ready => return Err(Error::Order),
        };
        if new_key == self.ticket.key { return Err(Error::Order); }
        let start = self.ticket.start;
        let reverse = Self::prepare_range(after,fresh,new_key,start,start+self.insert.encode_utf16().count(),
            &self.removed,Some(after.source))?;
        if reverse.ticket.candidate != self.ticket.before.source { return Err(Error::Drift); }
        Ok(reverse)
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
