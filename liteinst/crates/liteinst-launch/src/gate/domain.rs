/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Owner-independent planning over authenticated immutable source facts.
//!
//! These plans preserve the strict reference, typed selected, explicit coverage,
//! and A1 CPUID paths as separate choices. They confer no native stop, release,
//! writer-exclusion, publication, or mapping-generation authority. Callers must
//! authenticate live source and all saved continuations under their real owner
//! before applying a plan. A cache hit does not discharge those obligations.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use iced_x86::{Code, Decoder, DecoderOptions};
use liteinst::contracts as core;
use liteinst::quiescent::AllocationPolicy;
use liteinst_admission::entries::{Completeness, EntryProvenance, LegalEntrySet};
use liteinst_admission::oracle_chain::{
    CacheCorruption, CacheLimits, CacheUsage, Inspection, OracleChain,
};
use liteinst_admission::returns::{CallReturnLedger, CallReturnObligation};
use liteinst_admission::scan::{
    AdmissionOracle, Boundary, Candidate, Obligation, Policy, ScanReport, Snapshot, Verdict,
    WriteControl,
};
use liteinst_admission::{AddressRange, Generation, MappingId};

use super::{GateError, GateOracleMetrics, ImageFacts};
use crate::core_remote::{CpuidPlanRequest, CpuidPublisher, MAX_CPUID_BUNDLE, PreparedCpuid};
use crate::trap_coverage::pending::{PendingCoverage, ResumeRequirement};
use crate::trap_coverage::{TrapCoverageBudget, TrapCoveragePlan, TrapGuard, TrapGuardRole};
use crate::{LaunchError, MemoryMapping, SignalStop};

pub(crate) const PAGE: u64 = 4096;
const MAX_IMAGES: usize = 64;
const MAX_IMAGE_BYTES: usize = 64 * 1024;
const MAX_GATED_PAGES: u64 = 16 * 1024;
static NEXT_IMAGE_ID: AtomicU64 = AtomicU64::new(1);

// No live API accepts an arbitrary AdmissionOracle or caller-created report.
// This private adapter can only call the chain's mandatory RuntimeScan terminal.
pub(crate) struct GateOracle {
    pub(super) chain: OracleChain,
    pub(super) metrics: RefCell<GateOracleMetrics>,
}

impl GateOracle {
    pub(crate) fn new(limits: CacheLimits) -> Result<Self, GateError> {
        Ok(Self {
            chain: OracleChain::new(limits)
                .map_err(|_| GateError::Refused("invalid oracle cache limits"))?,
            metrics: RefCell::new(GateOracleMetrics::default()),
        })
    }

    pub(crate) fn metrics(&self) -> GateOracleMetrics {
        self.metrics.borrow().clone()
    }

    pub(crate) fn usage(&self) -> Result<CacheUsage, CacheCorruption> {
        self.chain.usage()
    }

    fn inspect_preparation(
        &self,
        image: &Image,
        target: AddressRange,
        policy: &Policy,
    ) -> Inspection {
        let inspection =
            self.chain
                .inspect_with_evidence(&image.snapshot, target, &image.entries, policy);
        self.metrics.borrow_mut().preparation.record(&inspection);
        inspection
    }
}

impl AdmissionOracle for GateOracle {
    fn inspect(
        &self,
        snapshot: &Snapshot,
        target: AddressRange,
        entries: &LegalEntrySet,
        policy: &Policy,
    ) -> ScanReport {
        let inspection = self
            .chain
            .inspect_with_evidence(snapshot, target, entries, policy);
        self.metrics.borrow_mut().demand.record(&inspection);
        inspection.report
    }
}

/// Original immutable image facts. Sharing an mm between tasks must share
/// these facts and their identity, not create a fresh child generation. Later
/// mapping or entry-version changes require the native owner's invalidation
/// proof; this structure supplies none of that authority.
pub(crate) struct Image {
    pub(crate) mapping: MemoryMapping,
    pub(crate) snapshot: Snapshot,
    pub(crate) entries: LegalEntrySet,
    pub(crate) core_identity: core::CodeIdentity,
}

/// Validate the census-count budget before native bootstrap, as the legacy
/// gate does. This is only a budget check, never a source authentication.
pub(crate) fn validate_image_count(facts: &[ImageFacts]) -> Result<(), GateError> {
    if facts.len() > MAX_IMAGES {
        return Err(GateError::Refused("too many image censuses"));
    }
    Ok(())
}

/// Original executable page inventory. `false` is bookkeeping for the caller's
/// independently established NX state; this function changes no permissions.
pub(crate) fn initial_pages(mappings: &[MemoryMapping]) -> Result<BTreeMap<u64, bool>, GateError> {
    let page_count = mappings.iter().try_fold(0_u64, |count, mapping| {
        count.checked_add((mapping.end - mapping.start) / PAGE)
    });
    if mappings.len() > MAX_IMAGES || page_count.is_none_or(|count| count > MAX_GATED_PAGES) {
        return Err(GateError::Refused(
            "initial executable mapping budget exceeded",
        ));
    }
    let mut pages = BTreeMap::new();
    for mapping in mappings {
        if mapping.start % PAGE != 0
            || mapping.end % PAGE != 0
            || mapping.permissions.as_bytes().get(1) == Some(&b'w')
            || mapping.permissions.as_bytes().get(3) != Some(&b'p')
        {
            return Err(GateError::Refused(
                "requires page-aligned private non-writable code",
            ));
        }
        for address in (mapping.start..mapping.end).step_by(PAGE as usize) {
            pages.insert(address, false);
        }
    }
    Ok(pages)
}

/// Bind complete caller facts to the original mapping inventory and a read-only
/// source observation. The caller retains the immutable-source/exclusion proof;
/// the read callback supplies bytes only and cannot confer native authority.
/// Call validate_image_count and initial_pages at their original bootstrap phases.
/// This retains the static-image contract: an uncensused neighboring mapping
/// stays NX, and no new census may be added without a new joint-boundary proof.
pub(crate) fn prepare_images(
    facts: Vec<ImageFacts>,
    mappings: &[MemoryMapping],
    mut read_original: impl FnMut(u64, usize) -> Result<Vec<u8>, LaunchError>,
) -> Result<Vec<Image>, GateError> {
    let census_starts: BTreeSet<_> = facts.iter().map(|fact| fact.start).collect();
    let mut images = Vec::new();
    for fact in facts {
        let mapping = mappings
            .iter()
            .find(|m| m.start == fact.start && m.end - m.start == fact.bytes.len() as u64)
            .ok_or(GateError::Refused(
                "census must cover exactly one original executable VMA",
            ))?
            .clone();
        if fact.bytes.len() > MAX_IMAGE_BYTES
            || images
                .iter()
                .any(|image: &Image| image.mapping.start == fact.start)
        {
            return Err(GateError::Refused("oversized or duplicate census"));
        }
        if read_original(fact.start, fact.bytes.len())? != fact.bytes {
            return Err(GateError::Refused("original image bytes differ"));
        }
        // Adjacent admitted VMAs require a cross-mapping proof. A neighbor
        // with no census stays NX for this owner's whole lifetime: facts
        // cannot be added later and every first touch there is refused.
        if mappings.iter().any(|m| {
            census_starts.contains(&m.start) && (m.end == mapping.start || m.start == mapping.end)
        }) {
            return Err(GateError::Refused(
                "adjacent executable VMAs need a joint census",
            ));
        }
        let core_identity = new_core_identity()?;
        let identity = MappingId(core_identity.mapping);
        let snapshot = Snapshot::new(
            identity,
            Generation(0),
            fact.start,
            fact.bytes,
            Boundary::NonExecutable,
            Boundary::NonExecutable,
            WriteControl::Owned,
        )
        .ok_or(GateError::Refused("invalid census range"))?;
        let entries = LegalEntrySet::new(
            identity,
            Generation(0),
            0,
            snapshot.range(),
            Completeness::AllInstructionHeads,
            fact.heads
                .into_iter()
                .map(|pc| (pc, EntryProvenance::VerifiedInstruction)),
            [],
        )
        .map_err(|_| GateError::Refused("instruction head outside mapping"))?;
        images.push(Image {
            mapping,
            snapshot,
            entries,
            core_identity,
        });
    }
    Ok(images)
}

/// The caller must reject preparation after application execution begins.
/// The complete batch remains validated before the first inspection. As in the
/// existing gate, the scan deadline starts only after that batch validation.
pub(crate) fn prepare_oracle(
    oracle: &GateOracle,
    images: &[Image],
    page_states: &BTreeMap<u64, bool>,
    pages: &[u64],
    policy: &Policy,
    timeout: Duration,
) -> Result<Vec<Inspection>, GateError> {
    if pages.len() > 64 || oracle.metrics.borrow().preparation.inspections + pages.len() as u64 > 64
    {
        return Err(GateError::Refused(
            "oracle preparation page budget exceeded",
        ));
    }
    let unique: BTreeSet<_> = pages.iter().copied().collect();
    if unique.len() != pages.len()
        || pages.iter().any(|&page| {
            page % PAGE != 0
                || page_states.get(&page) != Some(&false)
                || !images
                    .iter()
                    .any(|image| image.snapshot.range().contains(page))
        })
    {
        return Err(GateError::Refused(
            "oracle preparation requires distinct censused whole pages",
        ));
    }
    let deadline = Instant::now() + timeout;
    let mut inspections = Vec::with_capacity(pages.len());
    for &page in pages {
        remaining(deadline)?;
        let image = images
            .iter()
            .find(|image| image.snapshot.range().contains(page))
            .expect("batch validated");
        inspections.push(oracle.inspect_preparation(
            image,
            AddressRange::new(page, page + PAGE).unwrap(),
            policy,
        ));
        remaining(deadline)?;
    }
    Ok(inspections)
}

pub(crate) fn original_byte(images: &[Image], pc: u64) -> Result<u8, GateError> {
    images
        .iter()
        .find(|image| image.snapshot.range().contains(pc))
        .map(|image| image.snapshot.bytes()[(pc - image.mapping.start) as usize])
        .ok_or(GateError::Refused("no original source byte"))
}

pub(crate) fn owned_fetch(
    images: &[Image],
    pages: &BTreeMap<u64, bool>,
    signal: &SignalStop,
) -> Result<bool, GateError> {
    let Some(address) = signal.address else {
        return Ok(false);
    };
    if pages.get(&(address & !(PAGE - 1))) != Some(&false) {
        return Ok(false);
    }
    let Some(image) = images
        .iter()
        .find(|image| image.snapshot.range().contains(signal.instruction_pointer))
    else {
        return Err(GateError::Refused("first touch has no complete census"));
    };
    if !image
        .entries
        .heads()
        .contains_key(&signal.instruction_pointer)
    {
        return Err(GateError::Refused("first touch at an undeclared head"));
    }
    let offset = (signal.instruction_pointer - image.mapping.start) as usize;
    let instruction = Decoder::with_ip(
        64,
        &image.snapshot.bytes()[offset..],
        signal.instruction_pointer,
        DecoderOptions::NONE,
    )
    .decode();
    Ok(!instruction.is_invalid() && address >= instruction.ip() && address < instruction.next_ip())
}

/// Expected strict/reference or A1 source image, retaining original bytes for
/// every unpublished address. This does not read or authenticate a live task.
pub(crate) fn expected_source_bytes(
    image: &Image,
    sites: &BTreeMap<u64, Candidate>,
    publisher: Option<&CpuidPublisher>,
) -> Vec<u8> {
    let mut expected = image.snapshot.bytes().to_vec();
    for (&pc, _) in sites.range(image.snapshot.range().as_range()) {
        expected[(pc - image.mapping.start) as usize] = 0xcc;
    }
    if let Some(publisher) = publisher {
        for installed in publisher.installed() {
            for edit in &installed.plan().parts().writes {
                if image.snapshot.range().contains(edit.address) {
                    let offset = (edit.address - image.mapping.start) as usize;
                    expected[offset..offset + edit.bytes.len()].copy_from_slice(&edit.bytes);
                }
            }
        }
    }
    expected
}

pub(crate) fn armed_instruction(
    pc: u64,
    original: &[u8],
    sites: &BTreeMap<u64, Candidate>,
    covered_guards: &BTreeMap<u64, TrapGuard>,
) -> Vec<u8> {
    let mut armed = original.to_vec();
    let end = pc
        .checked_add(original.len() as u64)
        .expect("validated instruction range");
    for (&address, _) in sites.range(pc..end) {
        armed[(address - pc) as usize] = 0xcc;
    }
    for (&address, _) in covered_guards.range(pc..end) {
        armed[(address - pc) as usize] = 0xcc;
    }
    armed
}

/// A proposed whole-page dependency closure, not a publication receipt.
/// The CALL ledger is checked afresh by planning and remains append-only in the
/// owner; successful planning never discharges saved-continuation obligations.
pub(crate) struct AdmissionBundle {
    pub(crate) pages: BTreeSet<u64>,
    pub(crate) candidates: BTreeMap<u64, Candidate>,
    pub(crate) prepared: BTreeMap<u64, PreparedCpuid>,
}

pub(crate) fn prepare_admission(
    source: (&Image, &GateOracle),
    page: u64,
    policy: &Policy,
    returns: &CallReturnLedger,
    publisher: Option<&CpuidPublisher>,
    selected_aliases: Option<&crate::selected::SyscallAliases>,
    deadline: Instant,
) -> Result<AdmissionBundle, GateError> {
    let geometry = prepare_admission_geometry(
        source,
        page,
        policy,
        returns,
        AdmissionSelection::Legacy {
            publisher,
            selected_aliases,
        },
        deadline,
    )?;
    Ok(AdmissionBundle {
        pages: geometry.pages,
        candidates: geometry.candidates,
        prepared: geometry.prepared,
    })
}

// This intermediate is private to the shared original strict loop. In pending
// mode it never enters an AdmissionBundle or the A1 planner.
struct AdmissionGeometry {
    pages: BTreeSet<u64>,
    candidates: BTreeMap<u64, Candidate>,
    prepared: BTreeMap<u64, PreparedCpuid>,
    reports: Vec<ScanReport>,
}

enum AdmissionSelection<'a> {
    Legacy {
        publisher: Option<&'a CpuidPublisher>,
        selected_aliases: Option<&'a crate::selected::SyscallAliases>,
    },
    PendingTrap {
        aliases: &'a crate::selected::SyscallAliases,
    },
}

fn prepare_admission_geometry(
    source: (&Image, &GateOracle),
    page: u64,
    policy: &Policy,
    returns: &CallReturnLedger,
    selection: AdmissionSelection<'_>,
    deadline: Instant,
) -> Result<AdmissionGeometry, GateError> {
    let (publisher, selected_aliases, defer_saved) = match selection {
        AdmissionSelection::Legacy {
            publisher,
            selected_aliases,
        } => (publisher, selected_aliases, false),
        AdmissionSelection::PendingTrap { aliases } => (None, Some(aliases), true),
    };
    let (image, oracle) = source;
    // Close over complete pages required by every selected straddler.
    // Granting X to a halo without scanning its entire page is forbidden.
    let mut bundle = BTreeSet::from([page]);
    let mut scanned = BTreeSet::new();
    let mut candidates = BTreeMap::new();
    let mut prepared = BTreeMap::new();
    let mut reports = Vec::new();
    while let Some(next) = bundle.difference(&scanned).next().copied() {
        remaining(deadline)?;
        if !image
            .snapshot
            .range()
            .covers(AddressRange::new(next, next + PAGE).unwrap())
        {
            return Err(GateError::Refused(
                "selected instruction crosses image census",
            ));
        }
        let target = AddressRange::new(next, next + PAGE).unwrap();
        let report = oracle.inspect(&image.snapshot, target, &image.entries, policy);
        remaining(deadline)?;
        if report.verdict() == Verdict::Refused
            && (!defer_saved
                || report
                    .obligations()
                    .iter()
                    .any(|obligation| !matches!(obligation, Obligation::SavedResume(_))))
        {
            return Err(GateError::Scan(report.obligations().to_vec()));
        }
        // NX history is never an exhaustive proof that no resumes exist.
        if !report.candidates().is_empty()
            && returns.obligations_in(report.dependency()).next().is_some()
        {
            return Err(GateError::Refused(
                "potential saved CALL return intersects selected publication",
            ));
        }
        for site in report.candidates() {
            remaining(deadline)?;
            if let Some(aliases) = selected_aliases {
                let start = (site.address - image.mapping.start) as usize;
                let end = start + usize::from(site.len);
                let decoded = crate::selected::decode(
                    site.address,
                    &image.snapshot.bytes()[start..end],
                    aliases,
                )?;
                if decoded.bytes().len() != usize::from(site.len)
                    || decoded.operation().class() != site.class
                {
                    return Err(GateError::Refused("selected decode differs from scan"));
                }
            } else if !class_has_reference_single_step(site.class) {
                return Err(GateError::Refused(
                    "selected class lacks reference single-step qualification",
                ));
            }
            candidates.insert(site.address, *site);
            bundle.insert(site.address & !(PAGE - 1));
            bundle.insert((site.address + u64::from(site.len) - 1) & !(PAGE - 1));
            if let Some(publisher) = publisher
                && !publisher
                    .installed()
                    .iter()
                    .any(|installed| installed.plan().parts().logical_pc == site.address)
                && !prepared.contains_key(&site.address)
            {
                if prepared.len() == MAX_CPUID_BUNDLE {
                    return Err(GateError::Refused(
                        "core publication bundle budget exceeded",
                    ));
                }
                let installed: Vec<&core::PatchPlan> = publisher
                    .installed()
                    .iter()
                    .map(|item| item.plan())
                    .collect();
                let planned: Vec<&core::PatchPlan> = prepared
                    .values()
                    .map(|item: &PreparedCpuid| item.plan())
                    .collect();
                let occupied = known_occupied(image, &installed, &planned)?;
                let plan = prepare_cpuid(image, *site, &occupied)?;
                remaining(deadline)?;
                let consumed = plan.consumed();
                bundle.insert(consumed.start() & !(PAGE - 1));
                bundle.insert((consumed.end() - 1) & !(PAGE - 1));
                prepared.insert(site.address, plan);
            }
        }
        scanned.insert(next);
        if defer_saved {
            reports.push(report);
        }
    }
    Ok(AdmissionGeometry {
        pages: bundle,
        candidates,
        prepared,
        reports,
    })
}

pub(crate) fn new_core_identity() -> Result<core::CodeIdentity, GateError> {
    #[expect(
        deprecated,
        reason = "fetch_update is deprecated in 1.99 but try_update is unstable at MSRV 1.94; switch when MSRV >= 1.97"
    )]
    let nonce = NEXT_IMAGE_ID
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            value.checked_add(1)
        })
        .map_err(|_| GateError::Refused("image identity space exhausted"))?;
    let mut source = [0; 32];
    source[..8].copy_from_slice(b"li2image");
    source[8..16].copy_from_slice(&nonce.to_le_bytes());
    // This is a non-reused owner key bound to an immutable image and policy,
    // not a content hash. Publication always authenticates exact bytes too.
    Ok(core::CodeIdentity {
        source: core::SourceIdentity(source),
        mapping: nonce,
        generation: 0,
    })
}

/// Everything this owner already knows the child holds: the censused
/// image, the allocations it has installed, and the ones earlier sites
/// in this bundle have planned. Both gate owners reach planning through
/// `prepare_admission`, so neither can plan over its own code. The
/// adapter adds the callback, and publication still refreshes the
/// child's actual mappings, refuses any overlap, and allocates with
/// MAP_FIXED_NOREPLACE for whatever this owner could not know.
fn known_occupied(
    image: &Image,
    installed: &[&core::PatchPlan],
    planned: &[&core::PatchPlan],
) -> Result<Vec<core::AddressRange>, GateError> {
    let mut occupied = vec![
        core::AddressRange::new(image.mapping.start, image.snapshot.bytes().len())
            .map_err(GateError::Core)?,
    ];
    occupied.extend(
        installed
            .iter()
            .chain(planned)
            .flat_map(|plan| plan.parts().allocations.iter().map(|item| item.range)),
    );
    Ok(occupied)
}

fn prepare_cpuid(
    image: &Image,
    site: Candidate,
    occupied: &[core::AddressRange],
) -> Result<PreparedCpuid, GateError> {
    let offset = (site.address - image.mapping.start) as usize;
    let mut decoder = Decoder::with_ip(
        64,
        &image.snapshot.bytes()[offset..],
        site.address,
        DecoderOptions::NONE,
    );
    while decoder.ip() < site.address + 5 {
        if !image.entries.heads().contains_key(&decoder.ip()) {
            return Err(GateError::Refused(
                "pun dependency lacks a verified instruction head",
            ));
        }
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            return Err(GateError::Refused(
                "pun dependency is not complete instructions",
            ));
        }
    }
    let size = (decoder.ip() - site.address) as usize;
    let entries = core::LegalEntrySet {
        identity: image.core_identity,
        scope: core::AddressRange::new(image.mapping.start, image.snapshot.bytes().len())
            .map_err(GateError::Core)?,
        provenance: core::EntryProvenance::Declared(
            "immutable launch instruction-head census".into(),
        ),
        completeness: core::EntryCompleteness::AllInstructionHeads,
        entries: image
            .entries
            .heads()
            .keys()
            .map(|&address| core::LegalEntry {
                address,
                requires_endbr: false,
            })
            .collect(),
        // A conservative superset: the unsafe constructor certifies that any
        // saved continuation is a declared head. NX history proves nothing.
        resumes: core::ResumeObligation::Enumerated(
            image.entries.heads().keys().copied().collect(),
        ),
    };
    let allocation = AllocationPolicy::near(site.address).map_err(GateError::Core)?;
    PreparedCpuid::prepare(CpuidPlanRequest {
        identity: image.core_identity,
        address: site.address,
        code: &image.snapshot.bytes()[offset..offset + size],
        entries: &entries,
        allocation: &allocation,
        occupied,
    })
    .map_err(GateError::Core)
}

/// Explicit guard placement plus the existing live backend's qualification.
/// Original refused scanner reports stay in the returned coverage plan. Every
/// current saved CALL-return dependency is checked again even after cache hits.
/// The caller still records newly admitted CALLs before any source write.
pub(crate) fn prepare_covered_admission(
    source: (&Image, &GateOracle),
    page: u64,
    policy: &Policy,
    returns: &CallReturnLedger,
    selection: (
        &crate::selected::SyscallAliases,
        &BTreeMap<u64, TrapGuard>,
        TrapCoverageBudget,
    ),
    deadline: Instant,
) -> Result<TrapCoveragePlan, GateError> {
    let (image, oracle) = source;
    let (aliases, covered_guards, budget) = selection;
    let plan = TrapCoveragePlan::build_with_oracle(
        &image.snapshot,
        AddressRange::new(page, page + PAGE).unwrap(),
        &image.entries,
        policy,
        budget,
        oracle,
    )
    .map_err(GateError::Coverage)?;
    remaining(deadline)?;

    qualify_covered_geometry(
        &image.entries,
        plan.guards(),
        plan.dependencies(),
        aliases,
        covered_guards,
        returns,
    )?;
    Ok(plan)
}

fn qualify_covered_geometry(
    entries: &LegalEntrySet,
    guards: &BTreeMap<u64, TrapGuard>,
    dependencies: &[AddressRange],
    aliases: &crate::selected::SyscallAliases,
    covered_guards: &BTreeMap<u64, TrapGuard>,
    returns: &CallReturnLedger,
) -> Result<(), GateError> {
    // The placement proof does not qualify an execution mechanism. Validate
    // every selected decode and every collateral step before the first write.
    for guard in guards.values() {
        match guard.role() {
            TrapGuardRole::Selected(site) => {
                let decoded =
                    crate::selected::decode(guard.address(), guard.original_bytes(), aliases)?;
                if decoded.bytes() != guard.original_bytes()
                    || decoded.operation().class() != site.class
                {
                    return Err(GateError::Refused("covered selected decode differs"));
                }
            }
            TrapGuardRole::Collateral => qualify_collateral(guard)?,
        }
        if covered_guards
            .get(&guard.address())
            .is_some_and(|old| old != guard)
        {
            return Err(GateError::Refused(
                "covered guard changed within generation",
            ));
        }
    }
    // A saved CALL return may target a never-executed page. It must remain a
    // certified original head; the guard closure preserves every such head.
    for dependency in dependencies {
        if returns
            .obligations_in(*dependency)
            .any(|entry| !entries.heads().contains_key(&entry.return_pc))
        {
            return Err(GateError::Refused("saved CALL return lacks a covered head"));
        }
    }
    Ok(())
}

pub(crate) fn qualify_collateral(guard: &TrapGuard) -> Result<(), GateError> {
    let instruction = Decoder::with_ip(
        64,
        guard.original_bytes(),
        guard.address(),
        DecoderOptions::NONE,
    )
    .decode();
    // These instructions cannot branch, modify TF, suppress the debug trap or
    // enter the kernel. Additional collateral classes need their own native
    // state/fault evidence before this executor accepts them.
    if !matches!(
        instruction.code(),
        Code::Mov_r16_imm16 | Code::Mov_r32_imm32 | Code::Mov_r64_imm64
    ) || instruction.len() != guard.original_bytes().len()
    {
        return Err(GateError::Refused(
            "collateral instruction lacks native-step qualification",
        ));
    }
    Ok(())
}

/// The one rule for which selected classes have a qualified reference native
/// step: CPUID only. Admission without aliases and the single-thread pending
/// step both use it, each with its own refusal text. The match is exhaustive,
/// so a new class must choose its path here.
pub(crate) fn class_has_reference_single_step(class: liteinst_admission::scan::SiteClass) -> bool {
    use liteinst_admission::scan::SiteClass;
    match class {
        SiteClass::Cpuid => true,
        SiteClass::Rdrand
        | SiteClass::Rdseed
        | SiteClass::Rdpid
        | SiteClass::Rdtsc
        | SiteClass::Rdtscp
        | SiteClass::Syscall
        | SiteClass::Sysenter
        | SiteClass::Int80 => false,
    }
}

// Step by breakpoint. CPUID, RDRAND, RDSEED, RDPID, RDTSC and RDTSCP are never
// single-stepped: on AMD under Hyper-V the single-step trap can be lost.
// The instruction runs to an INT3 planted at its successor instead. These are
// the owner-independent parts shared by the native owner and the gates.

/// A stop at the successor: the instruction retired, then a signal stopped
/// the task before the planted INT3 ran. Not executed, and not completed.
pub(crate) const STEP_INTERRUPTED_AFTER_RETIREMENT: &str =
    "native step interrupted after retirement";
/// The saved successor word could not be written back and read back.
pub(crate) const BREAKPOINT_RESTORE_FAILED: &str = "breakpoint restore failed";
/// The successor's aligned word could not be read after its mapping passed.
pub(crate) const STEP_SUCCESSOR_WORD_UNREADABLE: &str = "native step successor word unreadable";

/// Which part of the successor precondition failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SuccessorRefusal {
    /// No mapping holds the successor.
    NotMapped,
    /// A write into a shared mapping would reach other processes.
    Shared,
    /// The successor page is not executable, for example still gated NX.
    NotExecutable,
    /// Executable, but not exactly private `r-xp`.
    NotRx,
}

impl SuccessorRefusal {
    /// The refusal's name.
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::NotMapped => "native step successor not mapped",
            Self::Shared => "native step successor in shared mapping",
            Self::NotExecutable => "native step successor page not executable",
            Self::NotRx => "native step successor mapping not r-xp",
        }
    }
}

/// A named breakpoint-step refusal that a gate metric counts. The variant is
/// the typed signal carried to the counter; no refusal text is compared.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CountedRefusal {
    /// The successor precondition failed.
    Successor(SuccessorRefusal),
    /// Retired, then stopped before the planted INT3 ran.
    InterruptedAfterRetirement,
}

impl CountedRefusal {
    /// The refusal's name.
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Successor(refusal) => refusal.reason(),
            Self::InterruptedAfterRetirement => STEP_INTERRUPTED_AFTER_RETIREMENT,
        }
    }

    /// The one place a breakpoint-step refusal is counted, for the native owner
    /// and both single-task gates alike.
    pub(crate) fn count(self, metrics: &mut super::GateMetrics) {
        let counter = match self {
            Self::Successor(_) => &mut metrics.native_step_successor_refusals,
            Self::InterruptedAfterRetirement => {
                &mut metrics.native_step_interrupted_after_retirement
            }
        };
        *counter = counter.saturating_add(1);
    }
}

/// Whether a selected operation is stepped by breakpoint. These are the
/// fall-through, register-only class; a syscall has its own native path.
pub(crate) fn operation_steps_by_breakpoint(operation: crate::selected::Operation) -> bool {
    use crate::selected::Operation;
    match operation {
        Operation::Cpuid
        | Operation::Rdrand { .. }
        | Operation::Rdseed { .. }
        | Operation::Rdpid { .. }
        | Operation::Rdtsc
        | Operation::Rdtscp => true,
        Operation::Syscall { .. } => false,
    }
}

/// The successor precondition, the one shared check for the native owner and
/// both gates: the mapping that holds `address` must be exactly private
/// `r-xp`, as `verify_original` requires of the instruction. Each failure has
/// its own name, and every one is counted (`CountedRefusal::count`).
pub(crate) fn successor_mapping(
    maps: &[MemoryMapping],
    address: u64,
) -> Result<(), CountedRefusal> {
    let mapping = maps
        .iter()
        .find(|mapping| mapping.start <= address && address < mapping.end)
        .ok_or(CountedRefusal::Successor(SuccessorRefusal::NotMapped))?;
    match mapping.permissions.as_bytes() {
        [_, _, _, b's'] => Err(CountedRefusal::Successor(SuccessorRefusal::Shared)),
        [b'r', b'-', b'x', b'p'] => Ok(()),
        [_, _, b'-', _] => Err(CountedRefusal::Successor(SuccessorRefusal::NotExecutable)),
        _ => Err(CountedRefusal::Successor(SuccessorRefusal::NotRx)),
    }
}

/// The aligned word holding `planted_at`, with that one byte set to INT3.
/// Pages are 8-byte aligned, so the word never crosses a mapping's end.
pub(crate) fn breakpoint_word(saved: [u8; 8], planted_at: u64) -> [u8; 8] {
    let mut word = saved;
    word[(planted_at & 7) as usize] = 0xcc;
    word
}

/// One stop after the resume into a planted INT3, read before any rewind.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BreakpointStopFacts {
    /// The stepped instruction's address.
    pub(crate) pc: u64,
    /// The planted INT3's address: the instruction's successor.
    pub(crate) planted_at: u64,
    /// `(si_signo, si_code)` of a signal-delivery stop; None for other stops.
    pub(crate) signal: Option<(i32, i32)>,
    /// The stopped RIP.
    pub(crate) rip: u64,
    /// The stopped `orig_rax`.
    pub(crate) orig_rax: u64,
    /// The complete stopped state equals the recorded pre-state.
    pub(crate) pre_state_intact: bool,
}

/// What a caller does with one breakpoint-step stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BreakpointStep {
    /// The planted INT3 ran right after the instruction: it retired.
    Completed,
    /// The task stopped at the instruction with its pre-state: it did not
    /// run. The caller's existing signal-before-execution handling applies.
    NotExecuted,
    /// A stop at the successor: retired, then stopped before the INT3. The
    /// caller refuses by `CountedRefusal::InterruptedAfterRetirement` and
    /// counts it there.
    InterruptedAfterRetirement,
    /// Every other stop: a named refusal.
    Refused(&'static str),
}

/// The acceptance of one breakpoint-step stop. Accepted only: SIGTRAP with
/// `SI_KERNEL`, at the successor plus one, with `orig_rax` -1. That RIP test
/// is the site's RIP-delta check on the trap address minus one, judged before
/// any rewind. Every other stop is classified by its RIP: at the successor,
/// retired then interrupted; at the successor plus one, an unexpected
/// siginfo; at the instruction with its pre-state, not executed; anywhere
/// else, the site's own RIP-delta failure, `rip_delta_failure`.
pub(crate) fn classify_breakpoint_stop(
    stop: &BreakpointStopFacts,
    rip_delta_failure: &'static str,
) -> BreakpointStep {
    if stop.planted_at.checked_add(1) == Some(stop.rip) {
        if stop.signal != Some((libc::SIGTRAP, libc::SI_KERNEL)) {
            BreakpointStep::Refused("breakpoint stop with unexpected siginfo")
        } else if stop.orig_rax != u64::MAX {
            BreakpointStep::Refused("breakpoint stop: orig_rax not -1")
        } else {
            BreakpointStep::Completed
        }
    } else if stop.rip == stop.planted_at {
        BreakpointStep::InterruptedAfterRetirement
    } else if stop.rip == stop.pc && stop.pre_state_intact {
        BreakpointStep::NotExecuted
    } else {
        BreakpointStep::Refused(rip_delta_failure)
    }
}

pub(crate) fn remaining(deadline: Instant) -> Result<Duration, GateError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(GateError::Refused("whole-event deadline exhausted"))
}

/// Explicitly chosen pending backend. Neither variant enables A1 publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PendingTrapBackend {
    Strict,
    Coverage,
}

/// Distinguishes retained historical returns from prospective caller records.
/// A record can occur in both inventories; neither occurrence cancels the other.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CallRequirementOrigin {
    Retained,
    Planned,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CallRouteRequirement {
    origin: CallRequirementOrigin,
    obligation: CallReturnObligation,
    dependency: AddressRange,
}

impl CallRouteRequirement {
    pub(crate) const fn origin(&self) -> CallRequirementOrigin {
        self.origin
    }
    pub(crate) fn obligation(&self) -> &CallReturnObligation {
        &self.obligation
    }
    pub(crate) const fn dependency(&self) -> AddressRange {
        self.dependency
    }
}

/// Conservative prospective ledger-retention counts, before deduplication
/// against history. Bytes count exact source payload, not allocator overhead;
/// entry facts count every provenance/kind row. The owner must separately reserve
/// its retained history, reports, native census and consumption witnesses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PlannedSourceFootprint {
    pub(crate) records: usize,
    pub(crate) snapshot_bytes: usize,
    pub(crate) head_facts: usize,
    pub(crate) resume_facts: usize,
}

/// Immutable planning envelope awaiting real all-mm ownership and route proof.
/// No method returns AdmissionBundle, TrapCoveragePlan or native authority.
/// The full original append-only ledger remains owned by the caller; cloned
/// return records below do not replace its retained SourceFacts or validate a
/// new generation against that history. Actual recording must still succeed
/// under the owner before any write or X grant.
pub(crate) struct PendingAdmission {
    backend: PendingTrapBackend,
    geometry: PendingCoverage,
    installed_guards: BTreeMap<u64, TrapGuard>,
    call_requirements: Vec<CallRouteRequirement>,
    planned_callers: Vec<AddressRange>,
    planned_calls: Vec<CallReturnObligation>,
    planned_source_footprint: PlannedSourceFootprint,
}

impl PendingAdmission {
    pub(crate) const fn backend(&self) -> PendingTrapBackend {
        self.backend
    }
    pub(crate) fn snapshot(&self) -> &Snapshot {
        self.geometry.snapshot()
    }
    pub(crate) fn entries(&self) -> &LegalEntrySet {
        self.geometry.entries()
    }
    pub(crate) fn policy(&self) -> &Policy {
        self.geometry.policy()
    }
    pub(crate) fn target(&self) -> AddressRange {
        self.geometry.target()
    }
    pub(crate) fn page_size(&self) -> u64 {
        self.geometry.page_size()
    }
    pub(crate) fn pages(&self) -> &BTreeSet<u64> {
        self.geometry.pages()
    }
    pub(crate) fn dependencies(&self) -> &[AddressRange] {
        self.geometry.dependencies()
    }
    pub(crate) fn guards(&self) -> &BTreeMap<u64, TrapGuard> {
        self.geometry.guards()
    }
    /// Exact complete installed inventory supplied by the domain, including
    /// other images. The native consumer must reject any inventory change and
    /// authenticate original versus armed bytes separately; these are facts,
    /// never proof that the retained guards are currently installed or valid.
    pub(crate) fn installed_guards(&self) -> &BTreeMap<u64, TrapGuard> {
        &self.installed_guards
    }
    pub(crate) fn decoded_heads(&self) -> &BTreeMap<u64, Vec<u8>> {
        self.geometry.decoded_heads()
    }
    pub(crate) fn reports(&self) -> &[ScanReport] {
        self.geometry.reports()
    }
    pub(crate) fn resume_requirements(&self) -> &[ResumeRequirement] {
        self.geometry.resume_requirements()
    }
    pub(crate) fn coverage(&self) -> Option<&PendingCoverage> {
        (self.backend == PendingTrapBackend::Coverage).then_some(&self.geometry)
    }
    pub(crate) fn call_requirements(&self) -> &[CallRouteRequirement] {
        &self.call_requirements
    }
    /// Each prospective SourceFacts row uses this plan's exact snapshot and
    /// entries plus one caller range below. Real ledger history is rechecked at
    /// actual append; no existing source/census record is discarded here.
    pub(crate) fn planned_callers(&self) -> &[AddressRange] {
        &self.planned_callers
    }
    /// Includes destinations outside this plan's dependencies. Before X, the
    /// owner must also check each destination already executable elsewhere;
    /// unaffected NX/out-of-census destinations keep their retained obligation
    /// and NX backstop rather than becoming an invented absent continuation.
    pub(crate) fn planned_calls(&self) -> &[CallReturnObligation] {
        &self.planned_calls
    }
    pub(crate) const fn planned_source_footprint(&self) -> PlannedSourceFootprint {
        self.planned_source_footprint
    }
}

/// Strict typed-trap planning with unresolved saved-resume requirements.
/// The original strict loop and deadline checks remain shared with the legacy
/// API. Candidate/overlap and retained CALL refusals are not relaxed. Complete
/// decode-tail geometry is retained before returning the pending envelope.
pub(crate) fn prepare_admission_pending_resumes(
    source: (&Image, &GateOracle),
    page: u64,
    policy: &Policy,
    returns: &CallReturnLedger,
    selection: (&BTreeMap<u64, TrapGuard>, TrapCoverageBudget),
    deadline: Instant,
) -> Result<PendingAdmission, GateError> {
    let (installed_guards, budget) = selection;
    validate_pending_selection(source.0, page, policy, budget)?;
    let aliases = crate::selected::SyscallAliases::default();
    let geometry = prepare_admission_geometry(
        source,
        page,
        policy,
        returns,
        AdmissionSelection::PendingTrap { aliases: &aliases },
        deadline,
    )?;
    let pending = PendingCoverage::from_strict_reports(
        (&source.0.snapshot, &source.0.entries, policy),
        AddressRange::new(page, page + PAGE).unwrap(),
        budget,
        (geometry.pages, geometry.candidates, geometry.reports),
    )
    .map_err(GateError::Coverage)?;
    remaining(deadline)?;
    for guard in pending.guards().values() {
        if installed_guards
            .get(&guard.address())
            .is_some_and(|old| old != guard)
        {
            return Err(GateError::Refused(
                "covered guard changed within generation",
            ));
        }
    }
    finish_pending_admission(
        PendingTrapBackend::Strict,
        pending,
        installed_guards,
        returns,
        deadline,
    )
}

/// Explicit overlap-coverage planning. Only SavedResume can remain pending;
/// candidate closure, every selected/collateral qualification, installed guard
/// equality and missing CALL-head refusal are unchanged. The native owner later
/// proves every retained/planned route; this function performs no mutation.
pub(crate) fn prepare_covered_admission_pending_resumes(
    source: (&Image, &GateOracle),
    page: u64,
    policy: &Policy,
    returns: &CallReturnLedger,
    selection: (&BTreeMap<u64, TrapGuard>, TrapCoverageBudget),
    deadline: Instant,
) -> Result<PendingAdmission, GateError> {
    let (image, oracle) = source;
    let (covered_guards, budget) = selection;
    validate_pending_selection(image, page, policy, budget)?;
    let plan = PendingCoverage::build_with_oracle(
        &image.snapshot,
        AddressRange::new(page, page + PAGE).unwrap(),
        &image.entries,
        policy,
        budget,
        oracle,
    )
    .map_err(GateError::Coverage)?;
    remaining(deadline)?;
    let aliases = crate::selected::SyscallAliases::default();
    qualify_covered_geometry(
        &image.entries,
        plan.guards(),
        plan.dependencies(),
        &aliases,
        covered_guards,
        returns,
    )?;
    finish_pending_admission(
        PendingTrapBackend::Coverage,
        plan,
        covered_guards,
        returns,
        deadline,
    )
}

fn validate_pending_selection(
    image: &Image,
    page: u64,
    policy: &Policy,
    budget: TrapCoverageBudget,
) -> Result<(), GateError> {
    if budget.page_size != PAGE {
        return Err(GateError::Refused(
            "pending trap path requires 4096-byte pages",
        ));
    }
    if !policy.selected.is_subset(&Policy::default().selected) {
        return Err(GateError::Refused(
            "pending trap path supports only default selected classes",
        ));
    }
    if !page.is_multiple_of(PAGE)
        || page
            .checked_add(PAGE)
            .and_then(|end| AddressRange::new(page, end))
            .is_none_or(|range| !image.snapshot.range().covers(range))
    {
        return Err(GateError::Refused(
            "pending target is not an aligned image page",
        ));
    }
    Ok(())
}

fn finish_pending_admission(
    backend: PendingTrapBackend,
    geometry: PendingCoverage,
    installed_guards: &BTreeMap<u64, TrapGuard>,
    returns: &CallReturnLedger,
    deadline: Instant,
) -> Result<PendingAdmission, GateError> {
    let mut prospective = CallReturnLedger::new();
    let mut planned_callers = Vec::new();
    for &page in geometry.pages() {
        remaining(deadline)?;
        let caller = AddressRange::new(page, page + geometry.page_size()).unwrap();
        match backend {
            PendingTrapBackend::Strict => prospective
                .record_before_admission(geometry.snapshot(), caller, geometry.entries())
                .map_err(|_| GateError::Refused("CALL-return census is unresolved"))?,
            PendingTrapBackend::Coverage => prospective
                .record_independent_streams_before_admission(
                    geometry.snapshot(),
                    caller,
                    geometry.entries(),
                )
                .map_err(|_| GateError::Refused("independent CALL-return census is unresolved"))?,
        };
        remaining(deadline)?;
        planned_callers.push(caller);
    }
    // A temporary ledger enumerates future records, not the retained history.
    // Check their destinations before any real append or permission change.
    if backend == PendingTrapBackend::Strict {
        for report in geometry.reports() {
            if !report.candidates().is_empty()
                && prospective
                    .obligations_in(report.dependency())
                    .next()
                    .is_some()
            {
                return Err(GateError::Refused(
                    "potential saved CALL return intersects selected publication",
                ));
            }
        }
    }
    let mut call_requirements = Vec::new();
    for &dependency in geometry.dependencies() {
        for (origin, ledger) in [
            (CallRequirementOrigin::Retained, returns),
            (CallRequirementOrigin::Planned, &prospective),
        ] {
            for obligation in ledger.obligations_in(dependency) {
                if !geometry
                    .entries()
                    .heads()
                    .contains_key(&obligation.return_pc)
                {
                    return Err(GateError::Refused("saved CALL return lacks a covered head"));
                }
                call_requirements.push(CallRouteRequirement {
                    origin,
                    obligation: obligation.clone(),
                    dependency,
                });
            }
        }
    }
    let records = planned_callers.len();
    let count_facts = |counts: Vec<usize>| -> Result<usize, GateError> {
        counts
            .into_iter()
            .try_fold(0_usize, |sum, count| sum.checked_add(count))
            .and_then(|count| count.checked_mul(records))
            .ok_or(GateError::Refused("pending source-fact size overflow"))
    };
    let planned_source_footprint = PlannedSourceFootprint {
        records,
        snapshot_bytes: geometry
            .snapshot()
            .bytes()
            .len()
            .checked_mul(records)
            .ok_or(GateError::Refused("pending source-fact size overflow"))?,
        head_facts: count_facts(
            geometry
                .entries()
                .heads()
                .values()
                .map(BTreeSet::len)
                .collect(),
        )?,
        resume_facts: count_facts(
            geometry
                .entries()
                .resumes()
                .values()
                .map(BTreeSet::len)
                .collect(),
        )?,
    };
    let planned_calls = prospective.obligations().cloned().collect();
    Ok(PendingAdmission {
        backend,
        geometry,
        installed_guards: installed_guards.clone(),
        call_requirements,
        planned_callers,
        planned_calls,
        planned_source_footprint,
    })
}

#[cfg(test)]
mod breakpoint_tests;
#[cfg(test)]
mod pending_tests;
