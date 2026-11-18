//! Deterministic, bounded semantic resolution over normalized Rootlight facts.
//!
//! The crate resolves language-neutral candidate sets without executing
//! repository content or hiding ambiguity behind exact relations.

#![forbid(unsafe_code)]

mod application;
mod classic;
mod cxx;
mod engine;
mod foreign;
mod fsharp;
mod groovy;
mod model;
mod perl;
mod quality;
mod rust;
mod typescript;
mod typescript_config;

pub use typescript::{
    relative_candidates as typescript_relative_source_paths,
    suffix_candidates as typescript_module_source_paths,
};
pub use typescript_config::{
    PROJECT_MODULE_RESOLUTION_MARKER, ProjectModuleLanguage, ProjectModuleResolution,
    TypeScriptConfigError, TypeScriptConfigInput,
};

pub use classic::{
    ClassicProjectSource, NativeClassicMember, NativeClassicMemberKind, NativeClassicProject,
    NativeClassicProjectLocator, NativeClassicProjectReference, NativeClassicProjectReferenceKind,
    NativeClassicReference, NativeClassicReferenceField,
};
pub use cxx::CxxContextInput;
pub use engine::ResolutionEngine;
pub use foreign::{
    AppliedForeignLinks, ForeignLinkBatch, ForeignLinkDecision, ForeignLinkEngine,
    ForeignLinkError, ForeignLinkInput, ForeignLinkInputError, ForeignLinkLimitError,
    ForeignLinkLimits, ForeignLinkNamespace, ForeignLinkOutcome, MAX_FOREIGN_LINK_INPUTS,
    MIN_EXACT_FOREIGN_LINK_CONFIDENCE,
};
pub use model::{
    AppliedResolution, CandidateExplanation, CompletenessAssumption, DEFAULT_CANDIDATE_LIMIT,
    DEFAULT_RESOLUTION_WORK_LIMIT, DynamicCallCalibration, DynamicCallCalibrationError,
    MAX_CANDIDATE_LIMIT, MAX_RESOLUTION_WORK_LIMIT, MIN_DYNAMIC_CALL_PRECISION_BASIS_POINTS,
    RESOLVER_PROVIDER_NAME, RESOLVER_PROVIDER_VERSION, RejectedCandidate, RejectionReason,
    ResolutionBatch, ResolutionDecision, ResolutionError, ResolutionExplanation,
    ResolutionLimitError, ResolutionLimits, ResolutionOutcome, ResolutionPenalty, ResolutionPolicy,
    ResolutionRule, ResolutionSignal, ResolutionWorkEstimate, ResolverFactContext,
    UnresolvedReason,
};
pub use quality::{
    CalibrationBin, CalibrationReport, ExpectedResolution, QualityError, QualityRatio,
    ResolutionExpectation, ResolutionQualityReport, evaluate_resolution_quality,
};
