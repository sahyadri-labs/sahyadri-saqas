use fri_soundness::{audit_rbr_theorem, FriParams, RbrAssumptions};
use serde_json::{json, Value};
use std::{fs, path::Path};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = "reports/saqas-source-manifest.json";
    let raw = fs::read_to_string(path)?;
    let manifest: Value = serde_json::from_str(&raw)?;
    let checks = manifest
        .get("source_checks")
        .cloned()
        .unwrap_or(Value::Null);
    for key in [
        "fri_parameter_drift",
        "missing_source_files",
        "missing_markers",
    ] {
        if checks
            .get(key)
            .and_then(Value::as_array)
            .is_some_and(|x| !x.is_empty())
        {
            return Err(format!("source manifest has unresolved {key}; refusing report").into());
        }
    }
    let params = FriParams::from_manifest_str(&raw)?;
    let assumptions = RbrAssumptions::current_review_scenario();
    let audit = audit_rbr_theorem(&params, &assumptions)?;
    let output = json!({
        "schema": "sahyadri.saqas.fri-theorem-applicability.v3",
        "assessment_status": "THEOREM_APPLICABILITY_REVIEW_NOT_A_CERTIFICATION",
        "supersedes": "v2 numeric result withdrawn: theorem precondition k <= n/2 fails under the assumed degree/domain tuple",
        "source_manifest": {
            "path": path,
            "git_head": manifest.pointer("/source_repository/git_head").cloned().unwrap_or(Value::Null),
            "git_branch": manifest.pointer("/source_repository/git_branch").cloned().unwrap_or(Value::Null),
            "working_tree_dirty": manifest.pointer("/source_repository/working_tree_dirty").cloned().unwrap_or(Value::Null),
            "source_files": manifest.get("source_files").cloned().unwrap_or(Value::Null),
            "source_checks": checks
        },
        "fri_parameters": params,
        "assumptions": assumptions,
        "theorem_applicability_audit": audit,
        "fiat_shamir": {
            "status": "NOT_NUMERICALLY_EVALUATED",
            "bound": "epsilon_FS <= Q * epsilon_RBR + 3 * (Q^2 + 1) / 2^kappa",
            "missing_inputs": ["Applicable RBR bound", "Global adversary RO query bound Q", "Exact RO output length kappa", "Proof of BCS protocol hypotheses"]
        },
        "quantum_random_oracle_model": {"status": "NOT_ESTABLISHED"},
        "end_to_end_assessment": {
            "nist_category_1": "NOT_ESTABLISHED",
            "post_quantum_security_bits": null,
            "zero_knowledge_theorem": "NOT_ESTABLISHED",
            "poseidon2_quantum_cryptanalysis": "OPEN",
            "air_to_fri_proximity_reduction": "OPEN",
            "key_entropy_analysis": "OPEN",
            "authorization_forgery_game": "NOT_FORMALIZED"
        },
        "claim_boundary": "The current working RS tuple fails a mathematical precondition of the cited provable FRI theorem. No numeric FRI bound or end-to-end security level is asserted."
    });
    let out = Path::new("reports/saqas-fri-bound-v3.json");
    fs::write(out, serde_json::to_string_pretty(&output)? + "\n")?;
    println!("Report: {}", out.display());
    println!(
        "FRI domain: {} = 2^{}",
        params.domain_size()?,
        audit.domain_log2_n
    );
    println!(
        "Assumed RS degree: {} = 2^{}",
        params.assumed_degree_bound, audit.degree_bound_log2_k
    );
    println!(
        "Required condition k <= n/2; checked 2k={} <= n={}: {}",
        2 * audit.degree_bound_log2_k,
        audit.domain_log2_n,
        if audit.mathematical_rs_preconditions_pass {
            "PASS"
        } else {
            "FAIL"
        }
    );
    println!(
        "Mathematical RS preconditions pass: {}",
        audit.mathematical_rs_preconditions_pass
    );
    println!(
        "All applicability obligations verified: {}",
        audit.all_applicability_obligations_verified
    );
    println!("Theorem status: {}", audit.status);
    println!("Numeric FRI bound emitted: {}", audit.numeric_bound_emitted);
    println!("NIST Category 1: NOT ESTABLISHED");
    Ok(())
}
