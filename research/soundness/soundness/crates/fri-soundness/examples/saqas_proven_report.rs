use p3_security::fri::FriRegime;
use p3_security::report::RegimeReport;
use p3_security::shape::{InstanceShape, StarkAirParams};
use p3_security::stark::proven_security_report;
use p3_security::GrindingSites;

fn print_regime(name: &str, report: &RegimeReport) {
    println!();
    println!("========== {name} ==========");
    println!("Regime: {:?}", report.regime);
    println!("Attained bits: {:.8}", report.security_bits());

    println!("Error breakdown:");
    for term in report.terms() {
        println!("  {:24} {:.8} bits", term.label, term.bits.bits());
    }

    let binding = report.binding();
    println!(
        "Binding term: {} ({:.8} bits)",
        binding.label,
        binding.bits.bits()
    );
}

fn main() {
    // Runtime FRI parameters pinned from SAQAS production source.
    let fri = FriRegime {
        log_blowup: 4,
        num_queries: 60,
        log_final_poly_len: 0,
        max_log_arity: 1,
        commit_pow_bits: 0,
        query_pow_bits: 20,
    };

    // Exact symbolic AIR audit from SignaturelessAuthAir.
    let air = StarkAirParams {
        num_constraints: 2149,
        max_constraint_degree: 10,
        num_quotient_chunks: 32,
        max_combo: 2,
    };

    // Hiding PCS extends the original 128-row trace to a 256-row
    // committed polynomial domain before the FRI blowup.
    let shape = InstanceShape {
        log_trace_length: 8,
        modulus_bits: 127,
        collision_resistance: 128,
        num_batched_functions: 772,
    };

    // SAQAS source currently uses:
    // OOD grinding = 0, batch-combination grinding = 0.
    // FRI query grinding is already represented inside FriRegime.
    let grinding = GrindingSites::NONE;

    println!("SAQAS — PINNED PROVEN-SOUNDNESS MODEL");
    println!("p3-security version:       0.8.0");
    println!("Trace polynomial domain:   256");
    println!("FRI blowup:                16");
    println!("FRI LDE domain:            4096");
    println!("AIR constraints:           {}", air.num_constraints);
    println!("AIR maximum degree:        {}", air.max_constraint_degree);
    println!("Quotient chunks:           {}", air.num_quotient_chunks);
    println!("Maximum combo:             {}", air.max_combo);
    println!("Batched functions:         {}", shape.num_batched_functions);
    println!("Extension-field bits:      {}", shape.modulus_bits);
    println!("Collision cap assumption:  {} bits", shape.collision_resistance);
    println!("OOD grinding:              0");
    println!("Batch grinding:            0");
    println!("FRI query grinding:        20");

    println!();
    println!("WARNING:");
    println!("128-bit collision resistance is an explicit modelling assumption.");
    println!("It is NOT a verified Poseidon2 W8 security result.");
    println!("This calculation does NOT establish QROM or NIST Category 1 security.");

    let report = proven_security_report(
        &fri,
        &air,
        &shape,
        &[],
        &grinding,
    );

    print_regime("UNIQUE DECODING (UDR)", &report.udr);

    if let Some(ldr) = report.ldr.as_ref() {
        print_regime("LIST DECODING (LDR)", ldr);
    } else {
        println!("No valid LDR candidate for these parameters.");
    }

    let (winning_regime, winning_term) = report.binding();

    println!();
    println!("========== COMBINED RESULT ==========");
    println!("Winning regime: {:?}", winning_regime);
    println!("Binding component: {}", winning_term.label);
    println!("Binding component bits: {:.8}", winning_term.bits.bits());
    println!("P3-security attained bits: {:.8}", report.security_bits());

    println!();
    println!("Interpretation:");
    println!("This is the p3-security 0.8.0 proven-model result");
    println!("under the explicitly supplied field/hash assumptions.");
    println!("It is not a post-quantum certificate or QROM proof.");
}
