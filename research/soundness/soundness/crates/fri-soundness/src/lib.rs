//! SAQAS FRI theorem-applicability audit.
//!
//! The Block-Tiwari Theorem 1 preconditions are checked before any numerical
//! theorem bound is emitted. In particular, the paper's RS-code setup assumes
//! |L|=2^n, d=2^k and k <= n/2. Under the current working assumption d=128 and
//! |L|=2048, n=11 and k=7, so this precondition fails. No FRI bound is emitted.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const GOLDILOCKS_MODULUS: u64 = 18_446_744_069_414_584_321;
pub const FRI_THEOREM_REFERENCE: &str =
    "Block and Tiwari, On the Concrete Security of Non-interactive FRI, IACR ePrint 2024/1161, Theorem 1";
pub const BCS_REFERENCE: &str =
    "Block and Tiwari, IACR ePrint 2024/1161, Lemma 1 (BCS/Fiat-Shamir bound)";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FriParams {
    pub trace_height: u64,
    pub log_blowup: u32,
    pub num_queries: u32,
    pub query_pow_bits: u32,
    pub max_log_arity: u32,
    pub log_final_poly_len: u32,
    pub field_modulus: u64,
    /// Explicit working assumption only: RS degree bound equals trace height.
    /// Must be verified against the pinned Plonky3 FRI/PCS implementation.
    pub assumed_degree_bound: u64,
}

impl FriParams {
    pub fn from_manifest_str(raw: &str) -> Result<Self, String> {
        let root: Value =
            serde_json::from_str(raw).map_err(|e| format!("invalid source manifest JSON: {e}"))?;
        let field = root
            .pointer("/implementation/field_types/F")
            .and_then(Value::as_str)
            .ok_or_else(|| "manifest is missing implementation.field_types.F".to_string())?;
        if field != "Goldilocks" {
            return Err(format!("unsupported base field in manifest: {field}"));
        }
        let get = |pointer: &str| -> Result<u64, String> {
            root.pointer(pointer)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("manifest is missing integer {pointer}"))
        };
        let trace_height = get("/implementation/constants/AUTH_TRACE_HEIGHT")?;
        let params = Self {
            trace_height,
            log_blowup: get("/implementation/fri_parameters/log_blowup")? as u32,
            num_queries: get("/implementation/fri_parameters/num_queries")? as u32,
            query_pow_bits: get("/implementation/fri_parameters/query_proof_of_work_bits")? as u32,
            max_log_arity: get("/implementation/fri_parameters/max_log_arity")? as u32,
            log_final_poly_len: get("/implementation/fri_parameters/log_final_poly_len")? as u32,
            field_modulus: GOLDILOCKS_MODULUS,
            assumed_degree_bound: trace_height,
        };
        params.validate()?;
        Ok(params)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.trace_height < 2 || !self.trace_height.is_power_of_two() {
            return Err("trace height must be a power of two >= 2".into());
        }
        if self.assumed_degree_bound < 1 || !self.assumed_degree_bound.is_power_of_two() {
            return Err("assumed RS degree bound must be a power of two".into());
        }
        if self.log_blowup == 0 || self.log_blowup >= 32 {
            return Err("log_blowup must be in 1..32".into());
        }
        if self.num_queries == 0 {
            return Err("FRI query count must be non-zero".into());
        }
        if self.field_modulus != GOLDILOCKS_MODULUS {
            return Err("field modulus does not match Goldilocks".into());
        }
        let n = self.domain_size()?;
        if !n.is_power_of_two() || n >= self.field_modulus {
            return Err("FRI domain must be a power of two smaller than the field".into());
        }
        if (self.field_modulus - 1) % n != 0 {
            return Err(
                "Goldilocks multiplicative group does not contain requested domain size".into(),
            );
        }
        if self.log_final_poly_len as u64 > n.trailing_zeros() as u64 {
            return Err("final polynomial log length exceeds domain log length".into());
        }
        if self.max_log_arity == 0 {
            return Err("max_log_arity must be non-zero".into());
        }
        if self.assumed_degree_bound >= n {
            return Err("assumed RS degree bound must be smaller than the FRI domain".into());
        }
        Ok(())
    }

    pub fn domain_size(&self) -> Result<u64, String> {
        let blowup = 1u64
            .checked_shl(self.log_blowup)
            .ok_or_else(|| "blowup factor overflow".to_string())?;
        self.trace_height
            .checked_mul(blowup)
            .ok_or_else(|| "FRI domain size overflow".to_string())
    }

    pub fn code_rate(&self) -> Result<f64, String> {
        Ok(self.assumed_degree_bound as f64 / self.domain_size()? as f64)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RbrAssumptions {
    pub m: u32,
    pub eta: f64,
    pub delta: f64,
    pub apply_query_grinding: bool,
    /// Must remain false until the actual RS degree bound and LDE domain are source-verified.
    pub degree_domain_verified: bool,
    /// Must remain false until the deployed PCS is shown to match the paper's FRI model.
    pub exact_protocol_variant_verified: bool,
    /// Must remain false until every invalid authorization implies the selected RS distance.
    pub air_to_proximity_reduction_verified: bool,
}

impl RbrAssumptions {
    pub fn current_review_scenario() -> Self {
        Self {
            m: 3,
            eta: 1.0 / 48.0,
            delta: 0.70,
            apply_query_grinding: true,
            degree_domain_verified: false,
            exact_protocol_variant_verified: false,
            air_to_proximity_reduction_verified: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RbrAudit {
    pub status: String,
    pub theorem: String,
    pub theorem_applicable_under_current_assumptions: bool,
    pub trace_height: u64,
    pub assumed_degree_bound: u64,
    pub domain_size: u64,
    pub domain_log2_n: u32,
    pub degree_bound_log2_k: u32,
    pub required_condition: String,
    pub checked_condition: String,
    pub rs_code_rate: f64,
    pub query_count: u32,
    pub configured_query_pow_bits: u32,
    pub m: u32,
    pub eta: f64,
    pub delta: f64,
    pub degree_domain_verified: bool,
    pub exact_protocol_variant_verified: bool,
    pub air_to_proximity_reduction_verified: bool,
    pub mathematical_rs_preconditions_pass: bool,
    pub all_applicability_obligations_verified: bool,
    pub failed_mathematical_preconditions: Vec<String>,
    pub unresolved_implementation_obligations: Vec<String>,
    /// None unless mathematical and implementation/AIR theorem applicability obligations pass.
    pub field_domain_error_log2: Option<f64>,
    pub query_error_log2_without_grinding: Option<f64>,
    pub query_error_log2_with_grinding: Option<f64>,
    pub theorem_rbr_error_log2_upper_bound: Option<f64>,
    pub inverse_error_exponent_bits: Option<f64>,
    pub numeric_bound_emitted: bool,
}

pub fn audit_rbr_theorem(params: &FriParams, a: &RbrAssumptions) -> Result<RbrAudit, String> {
    params.validate()?;
    let domain = params.domain_size()?;
    let n = domain.trailing_zeros();
    let k = params.assumed_degree_bound.trailing_zeros();
    let rho = params.code_rate()?;
    let eta_upper = rho.sqrt() / (2.0 * a.m.max(1) as f64);
    let delta_upper = 1.0 - rho.sqrt() - a.eta;

    let mut failures = Vec::new();
    if a.m < 3 {
        failures.push("Theorem requires integer m >= 3".to_string());
    }
    if !(a.eta > 0.0 && a.eta < eta_upper) {
        failures.push(format!("eta must satisfy 0 < eta < {eta_upper}"));
    }
    if !(a.delta > 0.0 && a.delta < delta_upper) {
        failures.push(format!("delta must satisfy 0 < delta < {delta_upper}"));
    }
    // The paper's RS-code preliminaries explicitly assume k <= n/2.
    if 2 * k > n {
        failures.push(format!(
            "RS degree condition k <= n/2 fails: k={k}, n={n}, so {k} <= {} is false",
            n as f64 / 2.0
        ));
    }

    let mut unresolved = Vec::new();
    if !a.degree_domain_verified {
        unresolved.push("The actual RS degree bound and LDE domain have not been verified from the pinned PCS source; degree_bound = trace_height is only a working assumption.".into());
    }
    if !a.exact_protocol_variant_verified {
        unresolved.push("Exact deployed HidingFriPcs / FRI implementation, batching, transcript and grinding have not been shown to match the theorem's protocol model.".into());
    }
    if !a.air_to_proximity_reduction_verified {
        unresolved.push("No proof shows every false SAQAS authorization induces an oracle at least delta-far from the stated Reed-Solomon code.".into());
    }
    if !a.exact_protocol_variant_verified {
        unresolved.push("Audit whether the deployed PCS uses batching or other optimizations excluded from the paper's unbatched FRI analysis.".into());
        unresolved.push("Query grinding contributes only if the implementation matches the paper's query-phase grinding construction.".into());
    }

    let mathematical_pass = failures.is_empty();
    let applicable = mathematical_pass
        && a.degree_domain_verified
        && a.exact_protocol_variant_verified
        && a.air_to_proximity_reduction_verified;
    let (field_log, query_log, query_grinded_log, rbr_log, bits) = if applicable {
        let field_log = 7.0 * (a.m as f64 + 0.5).log2() + 2.0 * (domain as f64).log2()
            - 3.0f64.log2()
            - 1.5 * rho.log2()
            - (params.field_modulus as f64).log2();
        let query_log = params.num_queries as f64 * (1.0 - a.delta).log2();
        let query_grinded = query_log - params.query_pow_bits as f64;
        let selected = if a.apply_query_grinding {
            query_grinded
        } else {
            query_log
        };
        let bound = field_log.max(selected);
        (
            Some(field_log),
            Some(query_log),
            Some(query_grinded),
            Some(bound),
            Some(-bound),
        )
    } else {
        (None, None, None, None, None)
    };

    Ok(RbrAudit {
        status: if !mathematical_pass {
            "THEOREM_MATHEMATICAL_PRECONDITION_FAIL"
        } else if !applicable {
            "THEOREM_APPLICABILITY_NOT_ESTABLISHED_PROOF_OBLIGATIONS_OPEN"
        } else {
            "CONDITIONAL_RBR_BOUND_AVAILABLE_AFTER_ALL_PRECONDITIONS_VERIFIED"
        }
        .into(),
        theorem: FRI_THEOREM_REFERENCE.into(),
        theorem_applicable_under_current_assumptions: applicable,
        trace_height: params.trace_height,
        assumed_degree_bound: params.assumed_degree_bound,
        domain_size: domain,
        domain_log2_n: n,
        degree_bound_log2_k: k,
        required_condition: "|L0|=2^n, d0=2^k, k <= n/2".into(),
        checked_condition: format!("|L0|=2^{n}, d0=2^{k}, 2k={} <= n={}", 2 * k, n),
        rs_code_rate: rho,
        query_count: params.num_queries,
        configured_query_pow_bits: params.query_pow_bits,
        m: a.m,
        eta: a.eta,
        delta: a.delta,
        degree_domain_verified: a.degree_domain_verified,
        exact_protocol_variant_verified: a.exact_protocol_variant_verified,
        air_to_proximity_reduction_verified: a.air_to_proximity_reduction_verified,
        mathematical_rs_preconditions_pass: mathematical_pass,
        all_applicability_obligations_verified: applicable,
        failed_mathematical_preconditions: failures,
        unresolved_implementation_obligations: unresolved,
        field_domain_error_log2: field_log,
        query_error_log2_without_grinding: query_log,
        query_error_log2_with_grinding: query_grinded_log,
        theorem_rbr_error_log2_upper_bound: rbr_log,
        inverse_error_exponent_bits: bits,
        numeric_bound_emitted: applicable,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BcsFiatShamirBound {
    pub theorem: String,
    pub adversary_random_oracle_queries_q: u64,
    pub random_oracle_output_bits_kappa: u32,
    pub rbr_error_log2: f64,
    pub first_term_log2: f64,
    pub second_term_log2: f64,
    pub total_error_log2_upper_bound: f64,
}

/// Lemma 1: eps_FS <= Q * eps_RBR + 3 * (Q^2 + 1) / 2^kappa.
/// Q and kappa must be established for the actual transcript before use.
pub fn calculate_bcs_fiat_shamir_bound(
    rbr_error_log2: f64,
    q: u64,
    kappa: u32,
) -> Result<BcsFiatShamirBound, String> {
    if !rbr_error_log2.is_finite() || q == 0 || kappa == 0 {
        return Err("require finite RBR log2 error, Q >= 1 and kappa >= 1".into());
    }
    let qf = q as f64;
    let first = qf.log2() + rbr_error_log2;
    let second = 3.0f64.log2() + (qf * qf + 1.0).log2() - kappa as f64;
    let high = first.max(second);
    let low = first.min(second);
    let total = high + (1.0 + 2.0f64.powf(low - high)).log2();
    Ok(BcsFiatShamirBound {
        theorem: BCS_REFERENCE.into(),
        adversary_random_oracle_queries_q: q,
        random_oracle_output_bits_kappa: kappa,
        rbr_error_log2: rbr_error_log2,
        first_term_log2: first,
        second_term_log2: second,
        total_error_log2_upper_bound: total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(height: u64, blowup: u32) -> String {
        serde_json::json!({"implementation": {
            "field_types": {"F": "Goldilocks"},
            "constants": {"AUTH_TRACE_HEIGHT": height},
            "fri_parameters": {
                "log_blowup": blowup, "num_queries": 60,
                "query_proof_of_work_bits": 20,
                "max_log_arity": 1, "log_final_poly_len": 0
            }
        }})
        .to_string()
    }

    #[test]
    fn current_saqas_rs_tuple_fails_published_precondition() {
        let p = FriParams::from_manifest_str(&manifest(128, 4)).unwrap();
        let a = audit_rbr_theorem(&p, &RbrAssumptions::current_review_scenario()).unwrap();
        assert_eq!(p.domain_size().unwrap(), 2048);
        assert_eq!(a.domain_log2_n, 11);
        assert_eq!(a.degree_bound_log2_k, 7);
        assert!(!a.theorem_applicable_under_current_assumptions);
        assert!(!a.numeric_bound_emitted);
        assert!(a.field_domain_error_log2.is_none());
        assert!(a
            .failed_mathematical_preconditions
            .iter()
            .any(|x| x.contains("k <= n/2")));
    }

    #[test]
    fn synthetic_tuple_can_pass_rs_exponent_precondition() {
        let p = FriParams::from_manifest_str(&manifest(64, 6)).unwrap();
        let mut a = RbrAssumptions::current_review_scenario();
        a.eta = 1.0 / 64.0;
        a.delta = 0.70;
        let r = audit_rbr_theorem(&p, &a).unwrap();
        assert_eq!(r.domain_log2_n, 12);
        assert_eq!(r.degree_bound_log2_k, 6);
        assert!(r.mathematical_rs_preconditions_pass);
        assert!(!r.all_applicability_obligations_verified);
        assert!(!r.numeric_bound_emitted);
        assert!(r.inverse_error_exponent_bits.is_none());

        // Exercise the bound branch only in a synthetic test fixture where
        // every otherwise-unverified hypothesis is explicitly marked verified.
        a.degree_domain_verified = true;
        a.exact_protocol_variant_verified = true;
        a.air_to_proximity_reduction_verified = true;
        let verified_fixture = audit_rbr_theorem(&p, &a).unwrap();
        assert!(verified_fixture.numeric_bound_emitted);
        assert!(verified_fixture
            .inverse_error_exponent_bits
            .unwrap()
            .is_finite());
    }

    #[test]
    fn bcs_helper_remains_explicitly_parameterized() {
        let r = calculate_bcs_fiat_shamir_bound(-40.0, 16, 256).unwrap();
        assert_eq!(r.adversary_random_oracle_queries_q, 16);
        assert_eq!(r.random_oracle_output_bits_kappa, 256);
        assert!(r.total_error_log2_upper_bound.is_finite());
    }

    #[test]
    fn reports_invalid_delta_as_theorem_applicability_failure() {
        let p = FriParams::from_manifest_str(&manifest(64, 6)).unwrap();
        let mut a = RbrAssumptions::current_review_scenario();
        a.eta = 1.0 / 64.0;
        a.delta = 0.99;

        // Invalid theorem assumptions are recorded in the audit result.
        // They are not parser/runtime errors.
        let report = audit_rbr_theorem(&p, &a).unwrap();

        assert!(!report.mathematical_rs_preconditions_pass);
        assert!(!report.all_applicability_obligations_verified);
        assert!(!report.numeric_bound_emitted);

        assert!(report
            .failed_mathematical_preconditions
            .iter()
            .any(|failure| failure.contains("delta must satisfy")));

        assert!(report.theorem_rbr_error_log2_upper_bound.is_none());
        assert!(report.inverse_error_exponent_bits.is_none());
    }
}
