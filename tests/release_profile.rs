//! The release profile must unwind. Test builds always unwind, so the judge-budget tests pass
//! whatever the profile says; this test is what keeps a shipped daemon from aborting when a judge
//! runs over its budget (see the comment in `Cargo.toml`).

#[test]
fn the_release_profile_unwinds() {
    let manifest: toml::Table =
        toml::from_str(include_str!("../Cargo.toml")).expect("Cargo.toml parses");
    let panic = manifest
        .get("profile")
        .and_then(|p| p.get("release"))
        .and_then(|r| r.get("panic"))
        .and_then(toml::Value::as_str)
        .unwrap_or("unwind");
    assert_eq!(
        panic, "unwind",
        "[profile.release] panic must stay \"unwind\""
    );
}
