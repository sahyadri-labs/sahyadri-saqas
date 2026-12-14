use p3_security::fri::FriRegime;
use p3_security::report::RegimeReport;
use p3_security::shape::{InstanceShape, StarkAirParams};
use p3_security::stark::proven_security_report;
use p3_security::GrindingSites;
use serde_json::Value;
use std::fs;

fn get_usize(root: &Value, pointer: &str) -> usize {
    root.pointer(pointer)
        .and_then(Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())
        .unwrap_or_else(|| panic!("missing or invalid integer at {pointer}"))
}

fn print_regime(name: &str, report: &RegimeReport) {
    println!("\n========== {name} ==========");
    println!("Regime: {:?}", report.regime);
    for term in report.terms() {
        println!("  {:24} {:.8} bits", term.label, term.bits.bits());
    }
    let binding = report.binding();
    println!("Binding term with zero collision credit: {} ({:.8} bits)",
        binding.label, binding.bits.bits());
}

fn main() {
    let path = std::env::args().nth(1)
        .expect("usage: saqas_d3_source_bound_report <source-binding-manifest.json>");
    let raw = fs::read_to_string(&path).expect("read D3 source-binding manifest");
    let root: Value = serde_json::from_str(&raw).expect("valid source-binding JSON");

    assert_eq!(
        root.pointer("/schema").and_then(Value::as_str),
        Some("sahyadri.saqas.d3.source_binding_manifest.v1"),
        "wrong manifest schema",
    );
    let profile_id = root.pointer("/protocol_profile/profile_id")
        .and_then(Value::as_str)
        .expect("missing SAQAS profile identifier");
    assert!(
        profile_id.starts_with("SAQAS-GOLDILOCKS-D3-"),
        "expected a D3 SAQAS profile, found {profile_id}",
    );
    assert_eq!(
        root.pointer("/security_assessment/collision_resistance_status").and_then(Value::as_str),
        Some("NOT_ESTABLISHED"),
        "this report intentionally refuses unverified collision credit",
    );

    let g = "/geometry/";
    let base_log_blowup =
        get_usize(&root, &format!("{g}fri_log_blowup"));
    let base_num_queries =
        get_usize(&root, &format!("{g}fri_num_queries"));
    let base_log_final_poly_len =
        get_usize(&root, &format!("{g}fri_log_final_poly_len"));
    let base_max_log_arity =
        get_usize(&root, &format!("{g}fri_max_log_arity"));
    let base_commit_pow_bits =
        get_usize(&root, &format!("{g}fri_commit_pow_bits"));
    let base_query_pow_bits =
        get_usize(&root, &format!("{g}fri_query_pow_bits"));

    // Optional comma-separated research sweep, for example:
    // SAQAS_D3_QUERY_SWEEP=60,80,96,112,120,122
    let query_counts: Vec<usize> =
        std::env::var("SAQAS_D3_QUERY_SWEEP")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(|part| {
                        part.trim()
                            .parse::<usize>()
                            .expect("invalid query count in SAQAS_D3_QUERY_SWEEP")
                    })
                    .collect()
            })
            .unwrap_or_else(|| vec![base_num_queries]);

    assert!(!query_counts.is_empty(), "query sweep must not be empty");
    assert!(query_counts.iter().all(|q| *q > 0), "query counts must be positive");

    let air = StarkAirParams {
        num_constraints: get_usize(&root, &format!("{g}air_constraints")),
        max_constraint_degree: get_usize(&root, &format!("{g}air_max_constraint_degree")),
        num_quotient_chunks: get_usize(&root, &format!("{g}quotient_chunks")),
        max_combo: get_usize(&root, &format!("{g}max_combo")),
    };

    let trace_height = get_usize(&root, &format!("{g}trace_height"));
    let extension_degree = get_usize(&root, "/geometry/extension_degree");
    let committed_height = get_usize(&root, &format!("{g}zk_committed_trace_height"));
    assert!(committed_height.is_power_of_two(), "committed trace height must be a power of two");
    let log_trace_length = committed_height.trailing_zeros() as usize;

    let shape = InstanceShape {
        log_trace_length,
        modulus_bits: get_usize(&root, &format!("{g}fri_field_log2_cardinality_floor")),
        // Zero means the hash collision term receives no security credit.
        // It is not a claim that the real hash has zero-bit security.
        collision_resistance: 0,
        num_batched_functions: get_usize(&root, &format!("{g}num_batched_functions")),
    };

    let grinding = GrindingSites {
        out_of_domain: get_usize(&root, &format!("{g}ood_pow_bits")),
        batch_combination: get_usize(&root, &format!("{g}batch_combination_pow_bits")),
        lookup_challenge: get_usize(&root, &format!("{g}lookup_pow_bits")),
    };

    println!("SAQAS D3 SOURCE-BOUND UDR/LDR QUERY SWEEP");
    println!("Manifest: {path}");
    println!("Profile: {profile_id}");
    println!("Committed trace height: {committed_height} (log2={log_trace_length})");
    println!("FRI field floor bits: {}", shape.modulus_bits);
    println!("AIR constraints: {}", air.num_constraints);
    println!("Quotient chunks: {}", air.num_quotient_chunks);
    println!("Batched functions: {}", shape.num_batched_functions);
    println!("FRI batch-combination grinding: {}", grinding.batch_combination);
    println!("Collision resistance input: 0 bits of credit (NOT ESTABLISHED)");

    for queries in query_counts {
        let fri = FriRegime {
            log_blowup: base_log_blowup,
            num_queries: queries,
            log_final_poly_len: base_log_final_poly_len,
            max_log_arity: base_max_log_arity,
            commit_pow_bits: base_commit_pow_bits,
            query_pow_bits: base_query_pow_bits,
        };

        let one_point_budget = 2 * (queries + extension_degree);
        let two_point_budget = 2 * (queries + 2 * extension_degree);
        let hiding_compatible = two_point_budget <= trace_height;

        let report = proven_security_report(&fri, &air, &shape, &[], &grinding);

        // Ignore the zero-credit collision term only for this diagnostic.
        // The full composite below still includes it.
        let udr_core_bits = report.udr.terms()
            .iter()
            .filter(|term| term.label != "commitment-collision")
            .map(|term| term.bits.bits())
            .fold(f64::INFINITY, f64::min);

        let ldr_core_bits = report.ldr.as_ref().map(|ldr| {
            ldr.terms()
                .iter()
                .filter(|term| term.label != "commitment-collision")
                .map(|term| term.bits.bits())
                .fold(f64::INFINITY, f64::min)
        });

        println!("\n========== QUERY COUNT {queries} ==========");
        println!("trace_mask_height={trace_height}");
        println!("hiding_one_point_budget={one_point_budget}");
        println!("hiding_two_point_budget={two_point_budget}");
        println!("hiding_compatible={hiding_compatible}");

        print_regime("UNIQUE DECODING", &report.udr);
        if let Some(ldr) = report.ldr.as_ref() {
            print_regime("LIST DECODING", ldr);
        }

        println!("UDR_CORE_BINDING_BITS={udr_core_bits:.8}");
        println!("UDR_CORE_128_BIT_PASS={}", udr_core_bits >= 128.0);

        if let Some(ldr_bits) = ldr_core_bits {
            println!("LDR_CORE_BINDING_BITS={ldr_bits:.8}");
            println!("LDR_CORE_128_BIT_PASS={}", ldr_bits >= 128.0);
        } else {
            println!("LDR_CORE_BINDING_BITS=UNAVAILABLE");
            println!("LDR_CORE_128_BIT_PASS=false");
        }

        println!("ZERO_COLLISION_COMPOSITE_BITS={:.8}", report.security_bits());
        println!("FULL_SAQAS_SECURITY=NOT_ESTABLISHED");
    }

    println!("\nNOTE: Core UDR/LDR values exclude the unestablished collision term.");
    println!("NOTE: A query count that fails the hiding budget is not production-admissible.");
    println!("NOTE: Fiat-Shamir QROM and end-to-end authorization reductions remain separate obligations.");
}
