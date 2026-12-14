//! Verified tenant envelopes: who may load a new program into which process
//! after boot.
//!
//! A tenant is a set of processes fixed at boot (the operator's
//! configuration, or a platform-signed bundle per process, `bundle.rs`).
//! Each process's envelope is what boot gave it: its 64 MiB region (its
//! memory chunks, `chunks.rs`), its ports (`netown.rs`), its share of the
//! core's heap (`heap.rs`) and its staged-image slot. Nothing after boot
//! changes an envelope: this table has no call that changes it.
//!
//! One process of a tenant may be its **control task**. It is an ordinary
//! EL0 process, so whatever it does to check an update (the tenant's own
//! key, its own signature scheme, its own protocol) runs inside that
//! tenant's envelope, not in the core: a bug or a compromise there is the
//! tenant's alone. The core offers it one call, LOAD: put this program
//! image into one of my tenant's processes and restart it. The core never
//! asks who signed the image. It checks only that the caller may load into
//! the target (here) and that the image is a well-formed program that fits
//! the target's window (`elf.rs`); the target keeps its envelope.
//!
//! Proven, for every table and every pair of process numbers:
//!
//! * **Exact gate.** `may_load` answers true exactly when the caller is its
//!   tenant's control task, the target is a workload (not a control task)
//!   of the *same* tenant, the target is not the caller, and
//!   the target has a staged-image slot of its own that no other process
//!   uses.
//! * **A load stays inside the caller's tenant.** If `may_load(c, t)`, then
//!   `t`'s tenant is `c`'s (`lemma_load_within_tenant`), and the slot the
//!   core rewrites is used by `t` alone (`lemma_slot_exclusive`): no process
//!   of another tenant, and no other process of the same tenant, runs from
//!   it. So whatever image a control task loads, the only process whose
//!   program changes is `t`, and `t` keeps the memory, ports and heap share
//!   it had: those tables are separate and LOAD never calls into them,
//!   except to end `t`'s run and start it again (`chunks::Region::release`
//!   and `claim` for `t` only, both verified to leave every other owner's
//!   chunks untouched).
//! * **Logs stay inside the tenant.** The core keeps each process's
//!   output; LOGS hands process `t`'s to process `c` exactly when
//!   `may_read_log(c, t)`: `c` is its tenant's control task and `t` is any
//!   process of the same tenant (`lemma_log_within_tenant`,
//!   `lemma_other_tenant_logs_unreadable`).
//! * **A registry tenant's log stays its own.** A tenant of a shared
//!   runtime has no process; the core keeps its runs' output apart
//!   (`guest/core.rs`, tenant logs). TLOGS hands it to process `c` exactly
//!   when `may_read_tenant_log(c, owner, signed)`: `c` is a control task,
//!   and either of the same tenant number or relaying a request the tenant
//!   signed with its own key over a nonce the core gave `c`, unused till then
//!   (`logauth.rs`). So a control task never reads another tenant's log on
//!   its own say-so (`lemma_tenant_log_unsigned_unreadable`), and a
//!   workload never does (`lemma_tenant_log_control_only`). The one
//!   exception is the machine's log shipper (`role=logship`, which the
//!   operator's configuration names), which reads every registry tenant's
//!   log to store it elsewhere, and may do nothing else: it reads no
//!   process's log and loads nothing (`lemma_shipper_only_tenant_logs`).
//! * **Tenant code, only from the code loader.** A registry tenant's code
//!   (the files its layer loads, fetched from object storage) is handed to
//!   the core by the machine's code loader (`role=loader`, the operator's)
//!   and by nobody else: `may_install_code` is exactly that role. The
//!   loader reads no log and loads no program
//!   (`lemma_loader_only_code`), and no other role installs code
//!   (`lemma_code_loader_only`).
//! * **Fixed after boot.** The fields are private and every method takes
//!   `&self`: no call can move a process to another tenant, make it a
//!   control task, or give it another slot.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

#[derive(Clone, Copy)]
pub enum Role {
    /// An ordinary process: its tenant's control task may replace its program.
    Workload,
    /// Its tenant's control task: may load into its tenant's workloads.
    Control,
    /// The machine's log shipper (`role=logship`, the operator's): reads
    /// every registry tenant's log, to store it elsewhere, and nothing else:
    /// no process's log, and it loads nothing.
    Shipper,
    /// The machine's code loader (`role=loader`, the operator's): hands
    /// registry tenants' code, fetched from object storage, to the core,
    /// and nothing else: it reads no log and loads no program.
    Loader,
}

pub struct Envelopes {
    tenant: Vec<u8>,
    role: Vec<Role>,
    /// The staged-image slot each process runs from, if any.
    slot: Vec<Option<u8>>,
}

impl Envelopes {
    pub closed spec fn len(self) -> nat {
        self.tenant@.len()
    }

    pub closed spec fn tenant_of(self, p: int) -> u8 {
        self.tenant@[p]
    }

    pub closed spec fn role_of(self, p: int) -> Role {
        self.role@[p]
    }

    pub closed spec fn slot_of(self, p: int) -> Option<u8> {
        self.slot@[p]
    }

    pub closed spec fn wf(self) -> bool {
        &&& self.role@.len() == self.tenant@.len()
        &&& self.slot@.len() == self.tenant@.len()
    }

    /// May process `c` load a new program into process `t`?
    pub open spec fn may_load(self, c: int, t: int) -> bool {
        &&& 0 <= c < self.len()
        &&& 0 <= t < self.len()
        &&& c != t
        &&& self.role_of(c) is Control
        &&& self.role_of(t) is Workload
        &&& self.tenant_of(c) == self.tenant_of(t)
        &&& self.slot_of(t) is Some
        &&& forall|j: int| 0 <= j < self.len() && j != t ==> #[trigger] self.slot_of(j) != self.slot_of(t)
    }

    /// May process `c` read process `t`'s log?
    pub open spec fn may_read_log(self, c: int, t: int) -> bool {
        &&& 0 <= c < self.len()
        &&& 0 <= t < self.len()
        &&& self.role_of(c) is Control
        &&& self.tenant_of(t) == self.tenant_of(c)
    }

    /// May process `c` read the log of registry tenant `owner`? `signed`:
    /// the request is signed by that tenant's own key over a nonce the core
    /// gave `c`, used now for the first time (`logauth::authorize`).
    pub open spec fn may_read_tenant_log(self, c: int, owner: u8, signed: bool) -> bool {
        &&& 0 <= c < self.len()
        &&& {
            ||| self.role_of(c) is Control && (self.tenant_of(c) == owner || signed)
            ||| self.role_of(c) is Shipper
        }
    }

    /// May process `c` install a registry tenant's code (CODE)?
    pub open spec fn may_install_code(self, c: int) -> bool {
        &&& 0 <= c < self.len()
        &&& self.role_of(c) is Loader
    }

    /// The table, from boot: process `k` is `tenant[k]`'s, in role `role[k]`,
    /// running from slot `slot[k]`. `None` if the lengths differ.
    pub fn new(tenant: Vec<u8>, role: Vec<Role>, slot: Vec<Option<u8>>) -> (r: Option<Envelopes>)
        ensures
            r matches Some(e) ==> {
                &&& e.wf()
                &&& e.len() == tenant@.len()
                &&& forall|p: int| 0 <= p < tenant@.len() ==> #[trigger] e.tenant_of(p) == tenant@[p]
                    && e.role_of(p) == role@[p] && e.slot_of(p) == slot@[p]
            },
            r is None <==> !(role@.len() == tenant@.len() && slot@.len() == tenant@.len()),
    {
        if role.len() != tenant.len() || slot.len() != tenant.len() {
            return None;
        }
        Some(Envelopes { tenant, role, slot })
    }

    pub fn len_exec(&self) -> (n: usize)
        requires
            self.wf(),
        ensures
            n == self.len(),
    {
        self.tenant.len()
    }

    /// Process `p`'s role (`None`: not a process).
    pub fn role(&self, p: usize) -> (r: Option<Role>)
        requires
            self.wf(),
        ensures
            r is Some <==> p < self.len(),
            r matches Some(x) ==> x == self.role_of(p as int),
    {
        if p < self.role.len() { Some(self.role[p]) } else { None }
    }

    /// Process `p`'s tenant (`None`: not a process).
    pub fn tenant(&self, p: usize) -> (r: Option<u8>)
        requires
            self.wf(),
        ensures
            r is Some <==> p < self.len(),
            r matches Some(x) ==> x == self.tenant_of(p as int),
    {
        if p < self.tenant.len() { Some(self.tenant[p]) } else { None }
    }

    /// The gate for LOGS: exactly `may_read_log`.
    pub fn may_read_log_exec(&self, c: usize, t: usize) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == self.may_read_log(c as int, t as int),
    {
        let n = self.tenant.len();
        c < n && t < n && matches!(self.role[c], Role::Control) && self.tenant[c] == self.tenant[t]
    }

    /// The gate for TLOGS: exactly `may_read_tenant_log`.
    pub fn may_read_tenant_log_exec(&self, c: usize, owner: u8, signed: bool) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == self.may_read_tenant_log(c as int, owner, signed),
    {
        c < self.tenant.len() && match self.role[c] {
            Role::Control => self.tenant[c] == owner || signed,
            Role::Shipper => true,
            Role::Workload => false,
            Role::Loader => false,
        }
    }

    /// The gate for CODEWANT and CODE: exactly `may_install_code`.
    pub fn may_install_code_exec(&self, c: usize) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == self.may_install_code(c as int),
    {
        c < self.role.len() && matches!(self.role[c], Role::Loader)
    }

    /// The gate for LOAD: exactly `may_load`.
    pub fn may_load_exec(&self, c: usize, t: usize) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == self.may_load(c as int, t as int),
    {
        let n = self.tenant.len();
        if c >= n || t >= n || c == t {
            return false;
        }
        if !matches!(self.role[c], Role::Control) || !matches!(self.role[t], Role::Workload) || self.tenant[c] != self.tenant[t] {
            return false;
        }
        let s = self.slot[t];
        if s.is_none() {
            return false;
        }
        let mut j: usize = 0;
        while j < n
            invariant
                self.wf(),
                n == self.len(),
                t < n,
                j <= n,
                s == self.slot_of(t as int),
                forall|i: int| 0 <= i < j && i != t ==> #[trigger] self.slot_of(i) != self.slot_of(t as int),
            decreases n - j,
        {
            if j != t && self.slot[j] == s {
                assert(self.slot_of(j as int) == self.slot_of(t as int));
                return false;
            }
            j += 1;
        }
        true
    }
}

/// A load never leaves the caller's tenant.
pub proof fn lemma_load_within_tenant(e: Envelopes, c: int, t: int)
    requires
        e.may_load(c, t),
    ensures
        e.tenant_of(t) == e.tenant_of(c),
        e.role_of(t) is Workload,
        t != c,
{
}

/// The slot a load rewrites is the target's alone: every other process,
/// of any tenant, runs from another slot (or none).
pub proof fn lemma_slot_exclusive(e: Envelopes, c: int, t: int, j: int)
    requires
        e.may_load(c, t),
        0 <= j < e.len(),
        j != t,
    ensures
        e.slot_of(j) != e.slot_of(t),
{
}

/// A log read never leaves the caller's tenant, and only a control task reads.
pub proof fn lemma_log_within_tenant(e: Envelopes, c: int, t: int)
    requires
        e.may_read_log(c, t),
    ensures
        e.tenant_of(t) == e.tenant_of(c),
        e.role_of(c) is Control,
{
}

/// No process, of any role, reads another tenant's logs.
pub proof fn lemma_other_tenant_logs_unreadable(e: Envelopes, c: int, t: int)
    requires
        0 <= c < e.len(),
        0 <= t < e.len(),
        e.tenant_of(c) != e.tenant_of(t),
    ensures
        !e.may_read_log(c, t),
{
}

/// Without the tenant's signature, a control task of another tenant (or
/// any process but the machine's log shipper) never reads a registry
/// tenant's log.
pub proof fn lemma_tenant_log_unsigned_unreadable(e: Envelopes, c: int, owner: u8)
    requires
        0 <= c < e.len(),
        e.tenant_of(c) != owner,
        !(e.role_of(c) is Shipper),
    ensures
        !e.may_read_tenant_log(c, owner, false),
{
}

/// Only a control task or the log shipper reads a registry tenant's log;
/// a control task only of its number or with its signature.
pub proof fn lemma_tenant_log_control_only(e: Envelopes, c: int, owner: u8, signed: bool)
    requires
        e.may_read_tenant_log(c, owner, signed),
    ensures
        e.role_of(c) is Shipper || (e.role_of(c) is Control && (e.tenant_of(c) == owner || signed)),
        !(e.role_of(c) is Workload),
{
}

/// The log shipper reads registry tenants' logs and nothing else: no
/// process's log, and it loads into no process.
pub proof fn lemma_shipper_only_tenant_logs(e: Envelopes, c: int, t: int)
    requires
        0 <= c < e.len(),
        e.role_of(c) is Shipper,
    ensures
        !e.may_load(c, t),
        !e.may_read_log(c, t),
{
}

/// The code loader installs tenants' code and nothing else: it reads no
/// log, a process's or a registry tenant's, and loads into no process.
pub proof fn lemma_loader_only_code(e: Envelopes, c: int, t: int, owner: u8, signed: bool)
    requires
        0 <= c < e.len(),
        e.role_of(c) is Loader,
    ensures
        !e.may_load(c, t),
        !e.may_read_log(c, t),
        !e.may_read_tenant_log(c, owner, signed),
        e.may_install_code(c),
{
}

/// Only the code loader installs tenants' code: no workload, control task
/// or log shipper.
pub proof fn lemma_code_loader_only(e: Envelopes, c: int)
    requires
        e.may_install_code(c),
    ensures
        e.role_of(c) is Loader,
        !(e.role_of(c) is Workload),
        !(e.role_of(c) is Control),
        !(e.role_of(c) is Shipper),
{
}

/// A process of another tenant is never a target, whoever calls.
pub proof fn lemma_other_tenant_untouchable(e: Envelopes, c: int, t: int)
    requires
        0 <= c < e.len(),
        0 <= t < e.len(),
        e.tenant_of(c) != e.tenant_of(t),
    ensures
        !e.may_load(c, t),
{
}

} // verus!
