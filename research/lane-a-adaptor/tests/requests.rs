//! The signer as the parties' programs use it: one request on a line, one answer on a line.

use std::io::Write;
use std::process::{Command, Stdio};

/// What the signer answers to `input`, and whether it then ends without an error.
fn answers(arguments: &[&str], input: &str) -> (Vec<String>, bool) {
    let mut signer = Command::new(env!("CARGO_BIN_EXE_lane-a-adaptor"))
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // A signer that has refused a line does not read the rest.
    let _ = signer.stdin.take().unwrap().write_all(input.as_bytes());
    let done = signer.wait_with_output().unwrap();
    let said = String::from_utf8(done.stdout).unwrap();
    (
        said.lines().map(str::to_string).collect(),
        done.status.success(),
    )
}

#[test]
fn a_line_has_a_limit_and_an_end() {
    let refused = r#"{"error":"party_required"}"#.to_string();
    let request = |length: usize| format!(r#"{:<1$}"#, r#"{"op":"public_key"}"#, length - 1);
    let whole = format!("{}\n", request(8192));
    assert_eq!(whole.len(), 8192);
    assert_eq!(
        answers(&[], &format!("{whole}{whole}nonsense\n")),
        (
            vec![
                refused.clone(),
                refused.clone(),
                r#"{"error":"invalid_request"}"#.to_string()
            ],
            true
        )
    );
    // Nothing that comes after such a line gets an answer either.
    let long = format!("{}\n", request(8193));
    assert_eq!(
        answers(&[], &format!("{whole}{long}{whole}")),
        (vec![refused.clone()], false)
    );
    assert_eq!(
        answers(&[], &format!("{whole}{}", request(100))),
        (vec![refused], false)
    );
}

#[test]
fn a_signer_has_no_role_or_one_with_a_directory() {
    assert_eq!(answers(&[], ""), (vec![], true));
    for arguments in [
        &["depositor"][..],
        &["observer", "/"],
        &["/"],
        &["depositor", "/nowhere"],
        &["depositor", "/nowhere", "more"],
    ] {
        assert_eq!(answers(arguments, ""), (vec![], false), "{arguments:?}");
    }
}
