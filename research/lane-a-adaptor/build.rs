//! Compiles the pinned libsecp256k1-zkp source for the test-only
//! `zkp-crosscheck` feature. Default builds compile no C code here.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    #[cfg(feature = "zkp-crosscheck")]
    zkp::build();
}

#[cfg(feature = "zkp-crosscheck")]
mod zkp {
    use std::path::Path;
    use std::process::Command;

    /// `BlockstreamResearch/secp256k1-zkp` publishes no releases or tags.
    /// This is its `master` commit of 2026-11-20 (merge of PR 392).
    const COMMIT: &str = "a2c9ab39ce6125a707bba7a69aac66da275b344e";
    const SOURCE: &str = "LANE_A_ZKP_SOURCE";

    fn git(source: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .arg("-C")
            .arg(source)
            .args(args)
            .output()
            .expect("git checks the libsecp256k1-zkp checkout");
        assert!(output.status.success(), "git {args:?} failed");
        String::from_utf8(output.stdout).expect("git prints UTF-8")
    }

    pub(crate) fn build() {
        println!("cargo:rerun-if-env-changed={SOURCE}");
        let source = std::env::var_os(SOURCE)
            .unwrap_or_else(|| panic!("{SOURCE} must name a secp256k1-zkp checkout at {COMMIT}"));
        let source = Path::new(&source);
        let head = git(source, &["rev-parse", "--verify", "HEAD^{commit}"]);
        assert_eq!(head.trim(), COMMIT, "unexpected libsecp256k1-zkp commit");
        let changes = git(source, &["status", "--porcelain", "--untracked-files=no"]);
        assert!(
            changes.is_empty(),
            "the libsecp256k1-zkp checkout has local changes"
        );
        for directory in ["include", "src"] {
            println!(
                "cargo:rerun-if-changed={}",
                source.join(directory).display()
            );
        }
        cc::Build::new()
            .include(source.join("include"))
            .file(source.join("src/secp256k1.c"))
            .file(source.join("src/precomputed_ecmult.c"))
            .file(source.join("src/precomputed_ecmult_gen.c"))
            .define("ENABLE_MODULE_EXTRAKEYS", "1")
            .define("ENABLE_MODULE_SCHNORRSIG", "1")
            .define("ENABLE_MODULE_MUSIG", "1")
            .warnings(false)
            .compile("lane_a_secp256k1_zkp");
    }
}
