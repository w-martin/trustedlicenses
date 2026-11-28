//! Wizard tests, driven with scripted answers like the Python suite's `typer.confirm` stubs.

use super::*;
use crate::context::Terminal;
use crate::prompt::LineSource;
use std::collections::VecDeque;
use std::fs;
use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use trustedlicenses_core::config::load_policy;
use trustedlicenses_core::index::{IndexError, Response};

/// Feeds pre-scripted answers to `confirm`/`prompt` calls, in order, and records the output.
#[derive(Default)]
struct Script {
    output: Vec<String>,
    confirms: VecDeque<bool>,
    prompts: Option<VecDeque<String>>,
    extra_prompt: String,
}

impl Script {
    fn confirming(confirms: &[bool]) -> Self {
        Self {
            confirms: confirms.iter().copied().collect(),
            ..Self::default()
        }
    }

    fn choosing(confirms: &[bool], prompts: &[&str]) -> Self {
        Self {
            confirms: confirms.iter().copied().collect(),
            prompts: Some(prompts.iter().map(|p| (*p).to_owned()).collect()),
            ..Self::default()
        }
    }

    /// Initial setup: answers "What are you building?" with `use_case`, then `confirms`.
    fn setting_up(use_case: &str, confirms: &[bool]) -> Self {
        Self::choosing(confirms, &[use_case])
    }

    fn text(&self) -> String {
        self.output.join("\n")
    }
}

impl Prompter for Script {
    fn echo(&mut self, text: &str) {
        self.output.push(text.to_owned());
    }

    fn secho(&mut self, text: &str, _style: Style) {
        self.output.push(text.to_owned());
    }

    fn confirm(&mut self, text: &str, default: bool) -> Result<bool, PromptError> {
        self.output.push(text.to_owned());
        Ok(self.confirms.pop_front().unwrap_or(default))
    }

    fn prompt(&mut self, _text: &str, default: &str) -> Result<String, PromptError> {
        match &mut self.prompts {
            Some(prompts) => Ok(prompts.pop_front().unwrap_or_else(|| default.to_owned())),
            None => Ok(self.extra_prompt.clone()),
        }
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(30)
    }
}

/// A prompter nobody ever answers.
#[derive(Default)]
struct NeverAnswers {
    output: Vec<String>,
}

impl Prompter for NeverAnswers {
    fn echo(&mut self, text: &str) {
        self.output.push(text.to_owned());
    }

    fn secho(&mut self, text: &str, _style: Style) {
        self.output.push(text.to_owned());
    }

    fn confirm(&mut self, _text: &str, _default: bool) -> Result<bool, PromptError> {
        Err(PromptError::Timeout)
    }

    fn prompt(&mut self, _text: &str, _default: &str) -> Result<String, PromptError> {
        Err(PromptError::Timeout)
    }
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn licence(name: &str, keys: &[&str], categories: &[&str]) -> DistributionLicence {
    DistributionLicence {
        name: name.to_owned(),
        keys: set(keys),
        categories: set(categories),
        source: "x".to_owned(),
        ..DistributionLicence::default()
    }
}

fn failure(name: &str) -> DistributionLicence {
    licence(name, &[], &[])
}

fn suggesting(name: &str, statement: &str, spdx_id: &str) -> DistributionLicence {
    DistributionLicence {
        suggested: BTreeSet::from([(statement.to_owned(), spdx_id.to_owned())]),
        ..failure(name)
    }
}

fn wizard() -> InteractiveWizard {
    InteractiveWizard {
        today: Some("2026-09-18".to_owned()),
    }
}

fn setup(io: &mut Script, pyproject: &Path, detected: &[DistributionLicence]) -> Option<PathBuf> {
    wizard().run(io, pyproject, detected).expect("no abort")
}

fn project(body: &str) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempdir().expect("tempdir");
    let path = tmp.path().join("pyproject.toml");
    fs::write(&path, body).expect("write");
    (tmp, path)
}

const BARE: &str = "[project]\nname = 'x'\n";

// ---------------------------------------------------------------------------------
// Initial setup.
// ---------------------------------------------------------------------------------

#[test]
fn run_writes_the_selected_categories_to_pyproject() {
    let (_tmp, pyproject) = project(BARE);
    // setup? yes; Permissive, Public Domain, Copyleft Limited yes; Copyleft no;
    // standalone? no; write? yes.
    let mut io = Script::setting_up("p", &[true, true, true, true, false, false, true]);
    assert_eq!(setup(&mut io, &pyproject, &[]), Some(pyproject.clone()));
    let text = fs::read_to_string(&pyproject).expect("read");
    assert!(text.contains("[tool.trustedlicenses]"));
    for category in ["Permissive", "Public Domain", "Copyleft Limited"] {
        assert!(text.contains(category), "{category}");
    }
    assert!(!text.contains("\"Copyleft\""));
}

#[test]
fn run_asks_about_additional_detected_categories() {
    let (_tmp, pyproject) = project(BARE);
    let detected = [licence("somepkg", &["LicenseRef-x"], &["Proprietary Free"])];
    let mut io = Script::choosing(
        &[true, true, true, true, false, false, true],
        &["p", "Proprietary Free"],
    );
    assert_eq!(
        setup(&mut io, &pyproject, &detected),
        Some(pyproject.clone())
    );
    assert!(fs::read_to_string(&pyproject)
        .expect("read")
        .contains("Proprietary Free"));
    assert!(io
        .text()
        .contains("Also detected in your environment: Proprietary Free."));
    assert!(!io.text().contains("restrict use itself"));
}

#[test]
fn run_explains_how_source_available_licenses_differ() {
    let (_tmp, pyproject) = project(BARE);
    let detected = [licence("buslpkg", &["BUSL-1.1"], &["Source-available"])];
    let mut io = Script::setting_up("i", &[true]);
    setup(&mut io, &pyproject, &detected);
    let text = io.text();
    assert!(text.contains("Also detected in your environment: Source-available."));
    assert!(text.contains("some (BUSL, CC-BY-NC) restrict use even internally"));
    assert!(text.contains("accept the package in the review after the check"));
    assert!(!fs::read_to_string(&pyproject)
        .expect("read")
        .contains("Source-available"));
}

#[test]
fn run_keeps_copyleft_off_by_default_and_hints_for_each_use_case() {
    for (use_case, hint) in [
        (
            "i",
            "AGPL does if you modify it and people use it over a network. Others here (OSL,",
        ),
        (
            "o",
            "For an open-source package: fine if your own project is GPL.",
        ),
        (
            "p",
            "For a product: shipping copies brings in GPL's full terms;",
        ),
    ] {
        let (_tmp, pyproject) = project(BARE);
        // Only "run setup?" is answered: every category takes its suggested default.
        let mut io = Script::setting_up(use_case, &[true]);
        assert_eq!(setup(&mut io, &pyproject, &[]), Some(pyproject.clone()));
        let text = fs::read_to_string(&pyproject).expect("read");
        assert!(text.contains("Copyleft Limited"), "{use_case}");
        assert!(!text.contains("\"Copyleft\""), "{use_case}");
        assert!(io.text().contains(hint), "{use_case}");
    }
}

#[test]
fn run_saves_the_use_case_and_keeps_categories_by_default() {
    let (_tmp, pyproject) = project(BARE);
    let detected = [licence("mitpkg", &["MIT"], &["Permissive"])];
    let mut io = Script::setting_up("i", &[true]);
    assert_eq!(
        setup(&mut io, &pyproject, &detected),
        Some(pyproject.clone())
    );
    let text = fs::read_to_string(&pyproject).expect("read");
    assert!(text.contains("use-case = \"internal\""), "{text}");
    assert!(text.contains("allowed-categories"), "{text}");
    assert!(!text.contains("allowed-licenses"), "{text}");
    assert!(
        io.text().contains("  Permissive: MIT (1 package(s))"),
        "{}",
        io.text()
    );
}

#[test]
fn run_pins_to_the_detected_licenses_when_asked() {
    let (_tmp, pyproject) = project(BARE);
    let detected = [
        licence("mitpkg", &["MIT"], &["Permissive"]),
        licence("gplpkg", &["GPL-3.0-only"], &["Copyleft"]),
    ];
    // setup; Permissive, Public Domain, Copyleft Limited yes; Copyleft no; pin Permissive
    // yes; standalone no; write yes.
    let mut io = Script::setting_up("p", &[true, true, true, true, false, true, false, true]);
    assert_eq!(
        setup(&mut io, &pyproject, &detected),
        Some(pyproject.clone())
    );
    let policy = load_policy(&pyproject).expect("policy");
    assert_eq!(
        policy.allowed_categories,
        set(&["Public Domain", "Copyleft Limited"])
    );
    assert_eq!(policy.allowed_licenses, set(&["MIT"]));
    assert_eq!(policy.pinned_categories, set(&["Permissive"]));
    assert_eq!(policy.use_case, Some(UseCase::Product));
}

#[test]
fn run_offers_to_pin_each_category_in_use_and_suggests_copyleft_limited() {
    let (_tmp, pyproject) = project(BARE);
    let detected = [
        licence("mitpkg", &["MIT"], &["Permissive"]),
        licence("certifi", &["MPL-2.0"], &["Copyleft Limited"]),
        licence("chardet", &["LGPL-2.1-or-later"], &["Copyleft Limited"]),
    ];
    // Setup, then every default: Permissive, Public Domain and Copyleft Limited allowed,
    // Copyleft not; Permissive left whole, Copyleft Limited pinned.
    let mut io = Script::setting_up("i", &[true]);
    assert_eq!(
        setup(&mut io, &pyproject, &detected),
        Some(pyproject.clone())
    );
    let text = io.text();
    assert!(text.contains("  Permissive: MIT (1 package(s))"), "{text}");
    assert!(
        text.contains("  Copyleft Limited: LGPL-2.1-or-later, MPL-2.0 (2 package(s))"),
        "{text}"
    );
    // Public Domain has nothing in use, so pinning it isn't offered.
    assert!(!text.contains("Pin Public Domain?"), "{text}");
    let policy = load_policy(&pyproject).expect("policy");
    assert_eq!(
        policy.allowed_categories,
        set(&["Permissive", "Public Domain"])
    );
    assert_eq!(
        policy.allowed_licenses,
        set(&["LGPL-2.1-or-later", "MPL-2.0"])
    );
    assert_eq!(policy.pinned_categories, set(&["Copyleft Limited"]));
    assert!(trustedlicenses_core::policy::reevaluate(&detected, &policy).passed());
}

#[test]
fn run_asks_about_unlicensed_packages_and_defaults_to_no() {
    let (_tmp, pyproject) = project(BARE);
    let detected = [licence("mitpkg", &["MIT"], &["Permissive"]), failure("dbt")];
    let mut io = Script::setting_up("i", &[true]);
    setup(&mut io, &pyproject, &detected);
    let text = io.text();
    assert!(text.contains("No license at all: dbt."), "{text}");
    assert!(text.contains("Allow packages with no license?"), "{text}");
    assert!(!load_policy(&pyproject).expect("policy").allow_unlicensed);

    let (_tmp, pyproject) = project(BARE);
    // Setup; the four categories; pin Permissive no; allow unlicensed yes.
    let mut io = Script::setting_up("i", &[true, true, true, true, false, false, true]);
    setup(&mut io, &pyproject, &detected);
    assert!(load_policy(&pyproject).expect("policy").allow_unlicensed);
}

#[test]
fn run_does_not_ask_about_unlicensed_packages_when_there_are_none() {
    let (_tmp, pyproject) = project(BARE);
    let mut io = Script::setting_up("i", &[true]);
    setup(
        &mut io,
        &pyproject,
        &[licence("mitpkg", &["MIT"], &["Permissive"])],
    );
    assert!(!io.text().contains("Allow packages with no license?"));
}

#[test]
fn run_does_not_offer_to_pin_when_nothing_would_be_pinned() {
    let (_tmp, pyproject) = project(BARE);
    let mut io = Script::setting_up("o", &[true]);
    setup(&mut io, &pyproject, &[]);
    assert!(!io.text().contains("Pinning a category"));
}

#[test]
fn run_takes_a_use_case_by_its_first_letter_and_asks_again_otherwise() {
    let (_tmp, pyproject) = project(BARE);
    let mut io = Script::choosing(&[true], &["", "x", "  Internal tooling"]);
    assert_eq!(setup(&mut io, &pyproject, &[]), Some(pyproject.clone()));
    let text = io.text();
    assert_eq!(text.matches("Type i, o or p (not sure? p).").count(), 2);
    assert!(text.contains("For internal use:"));
}

#[test]
fn run_reports_the_detected_license_count_before_asking_anything() {
    let (_tmp, pyproject) = project(BARE);
    let detected = [
        licence("haslicense", &["MIT"], &["Permissive"]),
        failure("nolicense"),
    ];
    let mut io = Script::setting_up("p", &[false]);
    setup(&mut io, &pyproject, &detected);
    assert!(io.output[0].contains("Detected licenses for 1 of 2 installed packages"));
}

#[test]
fn run_reports_per_category_counts_naming_one_or_two() {
    let (_tmp, pyproject) = project(BARE);
    let mut detected = vec![licence("gplpkg", &["GPL-3.0-only"], &["Copyleft"])];
    detected.extend((0..5).map(|i| licence(&format!("pkg{i}"), &["MIT"], &["Permissive"])));
    let mut io = Script::setting_up("p", &[true, false, false, false, false]);
    setup(&mut io, &pyproject, &detected);
    assert!(io.text().contains("(5 detected)"));
    assert!(io.text().contains("(1 detected: gplpkg (GPL-3.0-only))"));
}

#[test]
fn run_does_not_count_a_package_already_covered_by_an_earlier_allowance() {
    let (_tmp, pyproject) = project(BARE);
    let scipy_like = licence(
        "scipy",
        &["BSD-3-Clause", "GPL-3.0-or-later"],
        &["Permissive", "Copyleft"],
    );
    let mut io = Script::setting_up("p", &[true, true, false, false, false]);
    setup(&mut io, &pyproject, &[scipy_like]);
    let copyleft_section = io
        .text()
        .split("Copyleft:")
        .nth(1)
        .expect("section")
        .to_owned();
    assert!(!copyleft_section.contains("scipy"));
    assert!(copyleft_section.contains("(none detected in your environment)"));
}

#[test]
fn run_returns_none_and_writes_nothing_when_declined_or_empty() {
    for confirms in [
        vec![false],
        vec![true, false, false, false, false],
        vec![true, true, false, false, false, false, false],
    ] {
        let (_tmp, pyproject) = project(BARE);
        let mut io = Script::setting_up("p", &confirms);
        assert_eq!(setup(&mut io, &pyproject, &[]), None, "{confirms:?}");
        assert!(!fs::read_to_string(&pyproject)
            .expect("read")
            .contains("[tool.trustedlicenses]"));
    }
}

#[test]
fn run_forces_a_standalone_file_when_pyproject_is_missing() {
    let tmp = tempdir().expect("tempdir");
    let pyproject = tmp.path().join("pyproject.toml");
    // No "save to standalone?" question: setup + 4 categories + write.
    let mut io = Script::setting_up("p", &[true, true, false, false, false, true]);
    let written = setup(&mut io, &pyproject, &[]).expect("written");
    assert_eq!(written, tmp.path().join("trustedlicenses.toml"));
    assert!(written.is_file());
    assert!(!pyproject.is_file());
    assert!(io
        .text()
        .contains("doesn't exist -- writing a separate trustedlicenses.toml."));
}

#[test]
fn run_writes_a_standalone_file_when_explicitly_chosen() {
    let (tmp, pyproject) = project(BARE);
    let original = fs::read_to_string(&pyproject).expect("read");
    let mut io = Script::setting_up("p", &[true, true, false, false, false, true, true]);
    let written = setup(&mut io, &pyproject, &[]).expect("written");
    assert_eq!(written, tmp.path().join("trustedlicenses.toml"));
    assert_eq!(fs::read_to_string(&pyproject).expect("read"), original);
    assert!(fs::read_to_string(&written)
        .expect("read")
        .contains("Permissive"));
}

#[test]
fn run_aborts_gracefully_when_a_prompt_is_never_answered() {
    let (_tmp, pyproject) = project(BARE);
    let mut io = NeverAnswers::default();
    let written = wizard()
        .run(&mut io, &pyproject, &[])
        .expect("not an abort");
    assert_eq!(written, None);
    let output = io.output.join("\n");
    assert!(output.contains("No answer received within"));
    assert!(output.contains("--quiet"));
    assert!(!fs::read_to_string(&pyproject)
        .expect("read")
        .contains("[tool.trustedlicenses]"));
}

// ---------------------------------------------------------------------------------
// Reviewing failures.
// ---------------------------------------------------------------------------------

const POLICY_FILE: &str =
    "[project]\nname = \"x\"\n# keep me\n\n[tool.trustedlicenses]\nallowed-categories = [\"Permissive\"]\n";

/// A stub index: `webencodings` has a newer release that declares MIT. Records requests.
#[derive(Default)]
struct FakeIndex {
    requests: Mutex<Vec<String>>,
    error: Option<IndexError>,
}

impl Client for FakeIndex {
    fn credentials_for(&self, _url: &str) -> String {
        "none".to_owned()
    }

    fn get(
        &self,
        url: &str,
        _accept: Option<&str>,
        _max: Option<usize>,
    ) -> Result<Response, IndexError> {
        self.requests.lock().expect("lock").push(url.to_owned());
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        if url.ends_with(".metadata") {
            return Ok(Response {
                url: url.to_owned(),
                content_type: "text/plain".to_owned(),
                body: b"Name: webencodings\nVersion: 0.6.0\nLicense-Expression: MIT\n".to_vec(),
            });
        }
        let files = serde_json::json!({"files": [
            {"filename": "webencodings-0.5.1-py3-none-any.whl", "url": "https://idx/a.whl", "core-metadata": true},
            {"filename": "webencodings-0.6.0-py3-none-any.whl", "url": "https://idx/b.whl", "core-metadata": true},
        ]});
        Ok(Response {
            url: url.to_owned(),
            content_type: "application/vnd.pypi.simple.v1+json".to_owned(),
            body: serde_json::to_vec(&files).expect("json"),
        })
    }
}

fn review(
    io: &mut Script,
    pyproject: &Path,
    failures: Vec<DistributionLicence>,
    index: &FakeIndex,
) -> bool {
    let policy = load_policy(pyproject).expect("policy");
    let result = PolicyResult {
        checked: failures.len(),
        failures,
        compatibility_notes: Vec::new(),
        exceptions: Vec::new(),
        pinned: false,
        pinned_categories: BTreeSet::new(),
    };
    let env = HashMap::new();
    let services = Services {
        client: index,
        env: &env,
    };
    wizard()
        .review_failures(io, &services, pyproject, &result, &policy)
        .expect("no abort")
}

fn reviewed(io: &mut Script, pyproject: &Path, failures: Vec<DistributionLicence>) -> bool {
    review(io, pyproject, failures, &FakeIndex::default())
}

#[test]
fn review_declines_up_front() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::confirming(&[false]);
    assert!(!reviewed(&mut io, &pyproject, vec![failure("catboost")]));
    assert_eq!(fs::read_to_string(&pyproject).expect("read"), POLICY_FILE);
}

#[test]
fn review_ignoring_one_writes_its_name_and_a_dated_reason() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true, true], &["i"]);
    assert!(reviewed(&mut io, &pyproject, vec![failure("catboost")]));
    let text = fs::read_to_string(&pyproject).expect("read");
    assert!(
        text.contains("# no license detected -- accepted 2026-09-18"),
        "{text}"
    );
    assert!(text.contains("# keep me"));
    assert!(load_policy(&pyproject)
        .expect("policy")
        .ignored_packages
        .contains("catboost"));
}

#[test]
fn review_ignoring_a_detected_but_disallowed_package_records_its_keys() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true, true], &["i"]);
    let gpl = licence("gplpkg", &["GPL-3.0-only"], &["Copyleft"]);
    assert!(reviewed(&mut io, &pyproject, vec![gpl]));
    assert!(fs::read_to_string(&pyproject)
        .expect("read")
        .contains("detected GPL-3.0-only -- accepted"));
}

#[test]
fn review_allowing_a_category_writes_it_not_the_package() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true, true], &["a"]);
    let cons = licence("cons", &["LGPL-3.0-or-later"], &["Copyleft Limited"]);
    assert!(reviewed(&mut io, &pyproject, vec![cons]));
    let policy = load_policy(&pyproject).expect("policy");
    assert_eq!(
        policy.allowed_categories,
        set(&["Permissive", "Copyleft Limited"])
    );
    assert!(!policy.ignored_packages.contains("cons"));
}

const PINNED_FILE: &str =
    "[project]\nname = \"x\"\n\n[tool.trustedlicenses]\nallowed-licenses = [\n    \"MIT\",\n]\n";

#[test]
fn reviewing_a_pinned_policy_adds_the_license_not_its_category() {
    let (_tmp, pyproject) = project(PINNED_FILE);
    let mut io = Script::choosing(&[true, true], &["a"]);
    let cons = licence("cons", &["LGPL-3.0-or-later"], &["Copyleft Limited"]);
    assert!(reviewed(&mut io, &pyproject, vec![cons]));
    assert!(io
        .text()
        .contains("[a]dd LGPL-3.0-or-later to allowed-licenses"));
    assert!(!io.text().contains("[a]llow"));
    let policy = load_policy(&pyproject).expect("policy");
    assert!(
        policy.allowed_categories.is_empty(),
        "the pin must survive a review"
    );
    assert_eq!(policy.allowed_licenses, set(&["LGPL-3.0-or-later", "MIT"]));
}

#[test]
fn reviewing_a_with_license_offers_to_allow_that_exact_license() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true, true], &["a"]);
    let llvm = licence("llvmpkg", &["GPL-3.0-only WITH LLVM-exception"], &[]);
    assert!(reviewed(&mut io, &pyproject, vec![llvm]));
    assert!(io
        .text()
        .contains("[a]dd GPL-3.0-only WITH LLVM-exception to allowed-licenses"));
    assert!(!io.text().contains("[b]ulk-ignore"));
    let policy = load_policy(&pyproject).expect("policy");
    assert_eq!(policy.allowed_categories, set(&["Permissive"]));
    assert_eq!(
        policy.allowed_licenses,
        set(&["GPL-3.0-only WITH LLVM-exception"])
    );
}

#[test]
fn a_pinned_policy_still_gets_the_blanket_correction_offer() {
    let (_tmp, pyproject) = project(PINNED_FILE);
    let policy = load_policy(&pyproject).expect("policy");
    let mit = suggesting("pkg", "MIT License", "MIT");
    assert!(would_pass_if_corrected(&mit, &policy));
    let apache = suggesting("pkg", "Apache License", "Apache-2.0");
    assert!(!would_pass_if_corrected(&apache, &policy));
}

#[test]
fn review_verifying_a_package_pins_its_exact_statement() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true, true], &["v"]);
    let catboost = suggesting("catboost", "Apache License, Version 2.0", "Apache-2.0");
    assert!(reviewed(&mut io, &pyproject, vec![catboost]));
    let policy = load_policy(&pyproject).expect("policy");
    assert_eq!(
        policy.verified_packages.get("catboost"),
        Some(&(
            "Apache License, Version 2.0".to_owned(),
            "Apache-2.0".to_owned()
        ))
    );
    assert!(!policy.trust_corrected_licenses);
}

#[test]
fn review_trusting_a_statement_pins_it_for_any_package() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true, true], &["t"]);
    let catboost = suggesting("catboost", "Apache License, Version 2.0", "Apache-2.0");
    assert!(reviewed(&mut io, &pyproject, vec![catboost]));
    let policy = load_policy(&pyproject).expect("policy");
    assert_eq!(
        policy
            .verified_statements
            .get("Apache License, Version 2.0")
            .map(String::as_str),
        Some("Apache-2.0")
    );
    assert!(policy.verified_packages.is_empty());
}

#[test]
fn review_offers_the_blanket_toggle_at_the_threshold_and_sweeps_both() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    // review? yes; blanket? yes; write? yes. No per-failure prompts: both are swept.
    let mut io = Script::confirming(&[true, true, true]);
    let failures = vec![
        suggesting("catboost", "Apache License, Version 2.0", "Apache-2.0"),
        suggesting("apachepkg2", "Apache Version 2.0", "Apache-2.0"),
    ];
    assert!(reviewed(&mut io, &pyproject, failures));
    let policy = load_policy(&pyproject).expect("policy");
    assert!(policy.trust_corrected_licenses);
    assert!(policy.verified_packages.is_empty());
    assert!(policy.verified_statements.is_empty());
    assert!(io.text().contains("2 failure(s) would resolve if free-text license correction were enabled project-wide (catboost, apachepkg2)"));
}

#[test]
fn review_blanket_offer_excludes_a_suggestion_in_a_disallowed_category() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    // Only catboost's Apache-2.0 (Permissive) is correctable under this policy, so there is
    // no blanket offer: review? yes, then straight to per-failure prompts, then write? yes.
    let mut io = Script::choosing(&[true, true], &["v", "s"]);
    let failures = vec![
        suggesting("catboost", "Apache License, Version 2.0", "Apache-2.0"),
        suggesting(
            "mozillapkg",
            "Mozilla Public License, Version 2.0",
            "MPL-2.0",
        ),
    ];
    assert!(reviewed(&mut io, &pyproject, failures));
    let policy = load_policy(&pyproject).expect("policy");
    assert!(!policy.trust_corrected_licenses);
    assert!(policy.verified_packages.contains_key("catboost"));
}

#[test]
fn review_blanket_offer_names_a_count_above_the_naming_threshold() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::confirming(&[true, true, true]);
    let failures = vec![
        suggesting("pkg-a", "Apache License, Version 2.0", "Apache-2.0"),
        suggesting("pkg-b", "Apache Version 2.0", "Apache-2.0"),
        suggesting("pkg-c", "Zlib License", "Zlib"),
    ];
    reviewed(&mut io, &pyproject, failures);
    let text = io.text();
    assert!(text.contains("3 failure(s)"));
    assert!(text.contains("(3 packages)"));
    assert!(!text.contains("pkg-a, pkg-b, pkg-c"));
}

#[test]
fn review_declining_the_blanket_toggle_falls_through_to_per_case_choices() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true, false, true], &["v", "s"]);
    let failures = vec![
        suggesting("catboost", "Apache License, Version 2.0", "Apache-2.0"),
        suggesting("apachepkg2", "Apache Version 2.0", "Apache-2.0"),
    ];
    assert!(reviewed(&mut io, &pyproject, failures));
    let policy = load_policy(&pyproject).expect("policy");
    assert!(!policy.trust_corrected_licenses);
    assert!(policy.verified_packages.contains_key("catboost"));
    assert!(!policy.verified_packages.contains_key("apachepkg2"));
}

#[test]
fn review_bulk_ignore_sweeps_only_the_remaining_undetectable_packages() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    // "b" for pkg-a sweeps pkg-b without a prompt; "s" for pkg-c, which has a category.
    let mut io = Script::choosing(&[true, true], &["b", "s"]);
    let failures = vec![
        failure("pkg-a"),
        failure("pkg-b"),
        licence("pkg-c", &["GPL-3.0-only"], &["Copyleft"]),
    ];
    assert!(reviewed(&mut io, &pyproject, failures));
    let policy = load_policy(&pyproject).expect("policy");
    assert_eq!(policy.ignored_packages, set(&["pkg-a", "pkg-b"]));
    assert_eq!(policy.allowed_categories, set(&["Permissive"]));
}

#[test]
fn review_quit_stops_early_but_keeps_prior_decisions() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true, true], &["i", "q"]);
    assert!(reviewed(
        &mut io,
        &pyproject,
        vec![failure("pkg-a"), failure("pkg-b"), failure("pkg-c")]
    ));
    assert_eq!(
        load_policy(&pyproject).expect("policy").ignored_packages,
        set(&["pkg-a"])
    );
}

#[test]
fn review_warns_and_skips_on_a_choice_not_offered_for_that_failure() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    // "a" (allow category) isn't offered for a failure with no detected category.
    let mut io = Script::choosing(&[true], &["a"]);
    assert!(!reviewed(&mut io, &pyproject, vec![failure("catboost")]));
    assert_eq!(fs::read_to_string(&pyproject).expect("read"), POLICY_FILE);
    assert!(io
        .text()
        .contains("\"a\" isn't one of the options above -- skipping catboost."));
}

#[test]
fn review_with_nothing_selected_asks_no_final_confirmation() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true], &["s"]);
    assert!(!reviewed(&mut io, &pyproject, vec![failure("catboost")]));
    assert!(io.text().contains("Nothing selected -- nothing to write."));
    assert_eq!(fs::read_to_string(&pyproject).expect("read"), POLICY_FILE);
}

#[test]
fn review_declining_the_final_confirmation_writes_nothing() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true, false], &["i"]);
    assert!(!reviewed(&mut io, &pyproject, vec![failure("catboost")]));
    assert_eq!(fs::read_to_string(&pyproject).expect("read"), POLICY_FILE);
}

#[test]
fn review_summary_lists_every_pending_change() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true, true], &["i", "a", "v", "t"]);
    let failures = vec![
        failure("catboost"),
        licence("cons", &["LGPL-3.0-or-later"], &["Copyleft Limited"]),
        suggesting("vpkg", "Apache License, Version 2.0", "Apache-2.0"),
        suggesting("tpkg", "Mozilla Public License, Version 2.0", "MPL-2.0"),
    ];
    assert!(reviewed(&mut io, &pyproject, failures));
    let text = io.text();
    for line in [
        "About to update:",
        "  allow category \"Copyleft Limited\"",
        "  ignore catboost  # no license detected -- accepted 2026-09-18",
        "  verify vpkg as Apache-2.0 (text: \"Apache License, Version 2.0\")",
        "  trust \"Mozilla Public License, Version 2.0\" -> MPL-2.0 for any package",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
    assert!(text.contains(&format!("  -> {}", pyproject.display())));
    assert!(text.contains(&format!("Updated {}.", pyproject.display())));
}

#[test]
fn review_aborts_gracefully_when_a_prompt_is_never_answered() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let policy = load_policy(&pyproject).expect("policy");
    let result = PolicyResult {
        failures: vec![failure("catboost")],
        checked: 1,
        compatibility_notes: Vec::new(),
        exceptions: Vec::new(),
        pinned: false,
        pinned_categories: BTreeSet::new(),
    };
    let index = FakeIndex::default();
    let env = HashMap::new();
    let services = Services {
        client: &index,
        env: &env,
    };
    let mut io = NeverAnswers::default();
    let changed = wizard()
        .review_failures(&mut io, &services, &pyproject, &result, &policy)
        .expect("not an abort");
    assert!(!changed);
    assert!(io
        .output
        .join("\n")
        .contains("stopping the review. Nothing has been written."));
    assert_eq!(fs::read_to_string(&pyproject).expect("read"), POLICY_FILE);
}

// ---------------------------------------------------------------------------------
// The index check offered from a review.
// ---------------------------------------------------------------------------------

fn webencodings() -> DistributionLicence {
    DistributionLicence {
        version: "0.5.1".to_owned(),
        ..failure("webencodings")
    }
}

#[test]
fn only_undetected_failures_are_offered_the_index_check() {
    assert!(failure_options(&failure("webencodings"), false).contains("[c]heck"));
    assert!(!failure_options(&licence("mitpkg", &["MIT"], &[]), false).contains("[c]heck"));
}

#[test]
fn index_check_declined_sends_nothing_and_asks_again() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let index = FakeIndex::default();
    let mut io = Script::choosing(&[true, false], &["c", "s"]);
    assert!(!review(&mut io, &pyproject, vec![webencodings()], &index));
    assert!(index.requests.lock().expect("lock").is_empty());
    assert!(io
        .text()
        .contains("about \"webencodings\"? Only its name is sent."));
}

#[test]
fn index_check_accepted_reports_then_asks_again_and_writes_nothing() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let index = FakeIndex::default();
    let mut io = Script::choosing(&[true, true], &["c", "s"]);
    assert!(!review(&mut io, &pyproject, vec![webencodings()], &index));
    assert_eq!(fs::read_to_string(&pyproject).expect("read"), POLICY_FILE);
    assert!(!index.requests.lock().expect("lock").is_empty());
    assert!(
        io.text()
            .contains("0.6.0 is the first newer release that ships a license (declares MIT)"),
        "{}",
        io.text()
    );
}

#[test]
fn index_check_can_be_followed_by_a_real_decision() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let index = FakeIndex::default();
    let mut io = Script::choosing(&[true, true, true], &["c", "i"]);
    assert!(review(&mut io, &pyproject, vec![webencodings()], &index));
    assert!(load_policy(&pyproject)
        .expect("policy")
        .ignored_packages
        .contains("webencodings"));
}

#[test]
fn index_check_failure_is_shown_not_raised() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let index = FakeIndex {
        error: Some(IndexError::Http {
            status: 401,
            message:
                "https://nexus rejected the request (401). Credentials come from your environment."
                    .to_owned(),
        }),
        ..FakeIndex::default()
    };
    let mut io = Script::choosing(&[true, true], &["c", "s"]);
    assert!(!review(&mut io, &pyproject, vec![webencodings()], &index));
    assert!(io.text().contains("rejected the request (401)"));
}

#[test]
fn the_index_check_choice_is_invalid_for_a_detected_package() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let index = FakeIndex::default();
    let mut io = Script::choosing(&[true], &["c"]);
    let gpl = licence("gplpkg", &["GPL-3.0-only"], &["Copyleft"]);
    review(&mut io, &pyproject, vec![gpl], &index);
    assert!(index.requests.lock().expect("lock").is_empty());
    assert!(io.text().contains("isn't one of the options"));
}

// ---------------------------------------------------------------------------------
// Small pieces, and the real terminal prompts.
// ---------------------------------------------------------------------------------

#[test]
fn civil_dates_match_python() {
    for (days, expected) in [
        (0, "1970-01-01"),
        (59, "1970-03-01"),
        (60, "1970-03-02"),
        (365, "1971-01-01"),
        (11_016, "2000-02-29"),
        (19_000, "2022-01-08"),
        (20_000, "2024-10-04"),
        (25_000, "2038-06-13"),
        (-1, "1969-12-31"),
    ] {
        assert_eq!(civil_date(days), expected, "{days}");
    }
}

#[test]
fn a_mixed_batch_keeps_first_seen_order_and_replaces_in_place() {
    let mut entries = vec![("a".to_owned(), 1), ("b".to_owned(), 2)];
    set_ordered(&mut entries, "a".to_owned(), 9);
    set_ordered(&mut entries, "c".to_owned(), 3);
    assert_eq!(
        entries,
        [
            ("a".to_owned(), 9),
            ("b".to_owned(), 2),
            ("c".to_owned(), 3)
        ]
    );
}

#[derive(Clone, Default)]
struct Out(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Out {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn terminal(input: &str, tty: bool) -> (Terminal, Out) {
    let out = Out::default();
    let term = Terminal {
        out: Box::new(out.clone()),
        err: Box::new(Out::default()),
        input: LineSource::Direct(Box::new(Cursor::new(input.as_bytes().to_vec()))),
        prompt_timeout: Duration::from_millis(50),
        color: false,
        stdin_is_tty: tty,
    };
    (term, out)
}

fn written(out: &Out) -> String {
    String::from_utf8_lossy(&out.0.lock().expect("lock")).into_owned()
}

#[test]
fn terminal_confirm_follows_click_conventions() {
    let (mut term, out) = terminal("y\n\nNO\nmaybe\nyes\n", false);
    assert_eq!(term.confirm("Go?", true), Ok(true));
    assert_eq!(
        term.confirm("Go?", false),
        Ok(false),
        "empty answer takes the default"
    );
    assert_eq!(term.confirm("Go?", true), Ok(false));
    assert_eq!(
        term.confirm("Go?", false),
        Ok(true),
        "invalid input is re-asked"
    );
    let text = written(&out);
    assert!(text.starts_with("Go? [Y/n]: y\n"), "{text}");
    assert!(text.contains("Go? [y/N]: \n"));
    assert!(
        text.contains("Error: invalid input\nGo? [y/N]: yes\n"),
        "{text}"
    );
}

#[test]
fn terminal_prompt_returns_the_default_for_an_empty_answer() {
    let (mut term, out) = terminal("\ntext, more\n", true);
    assert_eq!(term.prompt("  Choice", "s"), Ok("s".to_owned()));
    assert_eq!(term.prompt("  Choice", "s"), Ok("text, more".to_owned()));
    assert_eq!(
        written(&out),
        "  Choice: ".to_owned() + "  Choice: ",
        "a real terminal echoes its own input"
    );
}

#[test]
fn terminal_input_that_ends_aborts() {
    let (mut term, _out) = terminal("", false);
    assert_eq!(term.confirm("Go?", true), Err(PromptError::Aborted));
    assert_eq!(term.prompt("Name", ""), Err(PromptError::Aborted));
}

#[test]
fn a_prompt_nobody_answers_times_out_instead_of_hanging() {
    let (_keep_open, receiver) = {
        let (sender, receiver) = std::sync::mpsc::channel::<String>();
        (sender, receiver)
    };
    let mut term = terminal("", false).0;
    term.input = LineSource::Threaded(receiver);
    assert_eq!(term.confirm("Go?", true), Err(PromptError::Timeout));
    assert_eq!(term.prompt("Name", ""), Err(PromptError::Timeout));
}

#[test]
fn a_threaded_reader_delivers_lines_in_order() {
    let mut term = terminal("", false).0;
    term.prompt_timeout = Duration::from_secs(5);
    term.input = LineSource::threaded(Box::new(Cursor::new(b"one\ntwo\n".to_vec())));
    assert_eq!(term.prompt("a", ""), Ok("one".to_owned()));
    assert_eq!(term.prompt("b", ""), Ok("two".to_owned()));
    assert_eq!(
        term.prompt("c", ""),
        Err(PromptError::Aborted),
        "end of input once the reader finishes"
    );
}

#[test]
fn review_accepting_a_license_writes_that_package_and_license_only() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true, true], &["l"]);
    let certifi = licence("certifi", &["MPL-2.0"], &["Copyleft Limited"]);
    assert!(reviewed(&mut io, &pyproject, vec![certifi]));
    let policy = load_policy(&pyproject).expect("policy");
    assert_eq!(policy.accepted_licenses["certifi"], set(&["MPL-2.0"]));
    assert!(policy.ignored_packages.is_empty() || !policy.ignored_packages.contains("certifi"));
    assert!(!policy.allowed_categories.contains("Copyleft Limited"));
    assert!(
        io.text().contains("accept MPL-2.0 for certifi only"),
        "{}",
        io.text()
    );
}

#[test]
fn review_offers_the_license_option_only_for_a_detected_license() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true], &["s"]);
    reviewed(&mut io, &pyproject, vec![failure("bare")]);
    assert!(!io.text().contains("[l]ccept"), "{}", io.text());
    assert!(
        io.text().contains("[u]nlicensed packages are fine"),
        "{}",
        io.text()
    );

    let mut io = Script::choosing(&[true], &["s"]);
    let certifi = licence("certifi", &["MPL-2.0"], &["Copyleft Limited"]);
    reviewed(&mut io, &pyproject, vec![certifi]);
    assert!(
        io.text().contains("[l]ccept MPL-2.0 for this package only"),
        "{}",
        io.text()
    );
    assert!(!io.text().contains("[u]nlicensed"), "{}", io.text());
}

#[test]
fn review_allowing_unlicensed_writes_the_key_and_stops_asking_about_the_rest() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    // One answer: the second unlicensed package must not prompt.
    let mut io = Script::choosing(&[true, true], &["u"]);
    assert!(reviewed(
        &mut io,
        &pyproject,
        vec![failure("internal-a"), failure("internal-b")]
    ));
    let policy = load_policy(&pyproject).expect("policy");
    assert!(policy.allow_unlicensed);
    assert!(policy.ignored_packages.is_empty());
}

#[test]
fn review_unlicensed_is_not_offered_for_a_free_text_statement() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true], &["u"]);
    let wordy = suggesting("wordy", "Apache License, Version 2.0", "Apache-2.0");
    assert!(!reviewed(&mut io, &pyproject, vec![wordy]));
    assert!(!load_policy(&pyproject).expect("policy").allow_unlicensed);
}

const NEXUS: &str = "https://nexus.example.com/repository/pypi-internal/simple";

fn from_index(mut result: DistributionLicence, index: &str) -> DistributionLicence {
    result.index = Some(index.to_owned());
    result
}

#[test]
fn run_offers_to_trust_an_internal_index_serving_unlicensed_packages() {
    let (_tmp, pyproject) = project(BARE);
    let detected = [
        from_index(
            licence("requests", &["Apache-2.0"], &["Permissive"]),
            "https://pypi.org/simple",
        ),
        from_index(failure("acme-core"), NEXUS),
        from_index(failure("acme-etl"), NEXUS),
        from_index(failure("stray"), "https://pypi.org/simple"),
    ];
    let mut io = Script::setting_up("i", &[true]);
    setup(&mut io, &pyproject, &detected);
    let text = io.text();
    assert!(
        text.contains(&format!(
            "No identifiable license, from {NEXUS}: acme-core, acme-etl."
        )),
        "{text}"
    );
    assert!(
        text.contains("If this is your own internal index"),
        "{text}"
    );
    // PyPI is never offered; its unlicensed package goes to the allow-unlicensed question.
    assert!(!text.contains("from https://pypi.org/simple?"), "{text}");
    assert!(text.contains("No license at all: stray."), "{text}");
    let policy = load_policy(&pyproject).expect("policy");
    assert_eq!(policy.trusted_indexes, set(&[NEXUS]));
    assert!(!policy.allow_unlicensed);
    assert!(trustedlicenses_core::policy::reevaluate(&detected[..3], &policy).passed());
}

#[test]
fn run_warns_that_an_index_serving_licensed_packages_may_be_a_proxy() {
    let (_tmp, pyproject) = project(BARE);
    let detected = [
        from_index(licence("requests", &["Apache-2.0"], &["Permissive"]), NEXUS),
        from_index(failure("acme-core"), NEXUS),
    ];
    let mut io = Script::setting_up("i", &[true]);
    setup(&mut io, &pyproject, &detected);
    let text = io.text();
    assert!(text.contains("so it may proxy PyPI"), "{text}");
    // Defaults to not trusting it.
    assert!(load_policy(&pyproject)
        .expect("policy")
        .trusted_indexes
        .is_empty());
}

#[test]
fn review_can_trust_the_index_a_failure_came_from_and_skips_the_rest_from_it() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true, true], &["o"]);
    assert!(reviewed(
        &mut io,
        &pyproject,
        vec![
            from_index(failure("acme-core"), NEXUS),
            from_index(failure("acme-etl"), NEXUS)
        ],
    ));
    let text = io.text();
    assert!(
        text.contains(&format!(
            "[o]ur index: pass every package with no identified license from {NEXUS}"
        )),
        "{text}"
    );
    assert_eq!(
        text.matches("acme-etl: no license detected").count(),
        0,
        "{text}"
    );
    assert_eq!(
        load_policy(&pyproject).expect("policy").trusted_indexes,
        set(&[NEXUS])
    );
}

#[test]
fn review_doesnt_offer_to_trust_pypi() {
    let (_tmp, pyproject) = project(POLICY_FILE);
    let mut io = Script::choosing(&[true], &["s"]);
    reviewed(
        &mut io,
        &pyproject,
        vec![from_index(failure("stray"), "https://pypi.org/simple")],
    );
    assert!(!io.text().contains("[o]ur index"), "{}", io.text());
}

const CONFIGURED: &str =
    "[project]\nname = 'x'\n\n[tool.trustedlicenses]\nuse-case = \"internal\"\n\
    allowed-categories = [\"Permissive\", \"Public Domain\"]\n\
    allowed-licenses = [\"MPL-2.0\", \"LicenseRef-acme\"]\n\
    pinned-categories = [\"Copyleft Limited\"]\n\
    trusted-indexes = [\"https://nexus.example.com/repository/pypi-internal/simple\"]\n\n\
    [tool.trustedlicenses.accepted-licenses]\nchardet = [\"LGPL-2.1-or-later\"]\n";

fn configured_detections() -> Vec<DistributionLicence> {
    vec![
        licence("requests", &["MIT"], &["Permissive"]),
        licence("certifi", &["MPL-2.0"], &["Copyleft Limited"]),
        licence("chardet", &["LGPL-2.1-or-later"], &["Copyleft Limited"]),
        from_index(failure("acme-core"), NEXUS),
    ]
}

fn rerun(io: &mut Script, pyproject: &Path, detected: &[DistributionLicence]) -> Option<PathBuf> {
    let prior = load_policy(pyproject).expect("policy");
    wizard()
        .setup(io, pyproject, detected, Some(&prior))
        .expect("no abort")
}

#[test]
fn rerunning_setup_and_pressing_enter_throughout_keeps_the_policy() {
    let (_tmp, pyproject) = project(CONFIGURED);
    let before = load_policy(&pyproject).expect("policy");
    let mut io = Script::choosing(&[], &[]);
    assert_eq!(
        rerun(&mut io, &pyproject, &configured_detections()),
        Some(pyproject.clone())
    );
    let text = io.text();
    assert!(!text.contains("No policy configured yet"), "{text}");
    assert!(text.contains("Each answer defaults to what"), "{text}");
    assert!(text.contains("chardet"), "{text}");
    let after = load_policy(&pyproject).expect("policy");
    assert_eq!(after.use_case, before.use_case);
    assert_eq!(after.allowed_categories, before.allowed_categories);
    assert_eq!(after.pinned_categories, before.pinned_categories);
    assert_eq!(after.allowed_licenses, before.allowed_licenses);
    assert_eq!(after.trusted_indexes, before.trusted_indexes);
    assert_eq!(after.accepted_licenses, before.accepted_licenses);
}

#[test]
fn rerunning_setup_can_drop_the_package_by_package_decisions() {
    let (_tmp, pyproject) = project(CONFIGURED);
    // Categories and pins as they are; trust the index; drop package decisions; rewrite.
    let mut io = Script::choosing(
        &[true, true, true, false, false, true, true, false, true],
        &[],
    );
    rerun(&mut io, &pyproject, &configured_detections());
    let after = load_policy(&pyproject).expect("policy");
    assert!(after.accepted_licenses.is_empty());
    assert_eq!(after.pinned_categories, set(&["Copyleft Limited"]));
    // chardet's license was accepted for chardet alone; dropping that doesn't widen the pin.
    assert_eq!(after.allowed_licenses, set(&["LicenseRef-acme", "MPL-2.0"]));
}

#[test]
fn rerunning_setup_keeps_a_pinned_category_nothing_uses_pinned() {
    let (_tmp, pyproject) = project(CONFIGURED);
    let mut io = Script::choosing(&[], &[]);
    rerun(
        &mut io,
        &pyproject,
        &[licence("requests", &["MIT"], &["Permissive"])],
    );
    assert!(
        io.text()
            .contains("  Copyleft Limited: pinned now, to MPL-2.0"),
        "{}",
        io.text()
    );
    let after = load_policy(&pyproject).expect("policy");
    assert_eq!(after.pinned_categories, set(&["Copyleft Limited"]));
    assert!(!after.allowed_categories.contains("Copyleft Limited"));
    assert_eq!(after.allowed_licenses, set(&["LicenseRef-acme", "MPL-2.0"]));
}

#[test]
fn rerunning_setup_and_unpinning_a_category_says_which_licenses_go() {
    let (_tmp, pyproject) = project(CONFIGURED);
    // Permissive, Public Domain, Copyleft Limited allowed, Copyleft not; Permissive and
    // Copyleft Limited left unpinned.
    let mut io = Script::choosing(&[true, true, true, false, false, false], &[]);
    rerun(&mut io, &pyproject, &configured_detections());
    assert!(
        io.text().contains(
            "No longer listed in allowed-licenses, as your answers above decide them: MPL-2.0."
        ),
        "{}",
        io.text()
    );
    let after = load_policy(&pyproject).expect("policy");
    assert!(after.allowed_categories.contains("Copyleft Limited"));
    assert!(after.pinned_categories.is_empty());
    assert_eq!(after.allowed_licenses, set(&["LicenseRef-acme"]));
}

fn reevaluated(pyproject: &Path, detected: &[DistributionLicence]) -> PolicyResult {
    trustedlicenses_core::policy::reevaluate(detected, &load_policy(pyproject).expect("policy"))
}

const PINNED_BY_V050: &str =
    "[project]\nname = 'x'\n\n[tool.trustedlicenses]\nuse-case = \"internal\"\n\
    allowed-licenses = [\n    \"MIT\",\n    \"MPL-2.0\",\n]\n";

fn mit_and_mpl() -> Vec<DistributionLicence> {
    vec![
        licence("requests", &["MIT"], &["Permissive"]),
        licence("certifi", &["MPL-2.0"], &["Copyleft Limited"]),
    ]
}

#[test]
fn rerunning_setup_over_a_policy_pinned_before_pinned_categories_keeps_it_pinned() {
    let newcomer = [licence("newpkg", &["BSD-2-Clause"], &["Permissive"])];
    for confirms in [&[][..], &[true][..]] {
        let (_tmp, pyproject) = project(PINNED_BY_V050);
        let mut io = Script::choosing(confirms, &[]);
        assert_eq!(
            rerun(&mut io, &pyproject, &mit_and_mpl()),
            Some(pyproject.clone()),
            "{}",
            io.text()
        );
        let after = load_policy(&pyproject).expect("policy");
        assert!(after.allowed_categories.is_empty(), "{after:?}");
        assert_eq!(after.allowed_licenses, set(&["MIT", "MPL-2.0"]));
        assert_eq!(
            after.pinned_categories,
            set(&["Copyleft Limited", "Permissive"])
        );
        assert!(reevaluated(&pyproject, &mit_and_mpl()).passed());
        assert!(!reevaluated(&pyproject, &newcomer).passed());
    }
}

#[test]
fn rerunning_setup_keeps_licenses_listed_by_hand_alongside_categories() {
    let (_tmp, pyproject) = project(
        "[tool.trustedlicenses]\nuse-case = \"internal\"\nallowed-categories = [\"Permissive\"]\n\
         allowed-licenses = [\"MPL-2.0\", \"GPL-3.0-only\", \"MIT\"]\n",
    );
    let detected = [
        licence("requests", &["MIT"], &["Permissive"]),
        licence("certifi", &["MPL-2.0"], &["Copyleft Limited"]),
        licence("gplpkg", &["GPL-3.0-only"], &["Copyleft"]),
    ];
    let before = load_policy(&pyproject).expect("policy");
    let mut io = Script::choosing(&[], &[]);
    rerun(&mut io, &pyproject, &detected);
    let after = load_policy(&pyproject).expect("policy");
    assert_eq!(after.allowed_categories, before.allowed_categories);
    assert_eq!(after.allowed_licenses, before.allowed_licenses);
    assert!(!io.text().contains("No longer listed"), "{}", io.text());
    assert!(reevaluated(&pyproject, &detected).passed());
}

#[test]
fn pinning_in_setup_counts_licenses_that_pass_through_a_trusted_correction() {
    let (_tmp, pyproject) = project(
        "[tool.trustedlicenses]\nuse-case = \"internal\"\nallowed-categories = [\"Permissive\"]\n\
         trust-corrected-licenses = true\n",
    );
    let corrected = DistributionLicence {
        name: "foo".to_owned(),
        suggested: BTreeSet::from([("Apache License 2.0".to_owned(), "Apache-2.0".to_owned())]),
        declares_license: true,
        source: "x".to_owned(),
        ..DistributionLicence::default()
    };
    let detected = [licence("requests", &["MIT"], &["Permissive"]), corrected];
    assert!(reevaluated(&pyproject, &detected).passed());
    // Permissive yes; Public Domain, Copyleft Limited, Copyleft no; pin Permissive.
    let mut io = Script::choosing(&[true, false, false, false, true], &[]);
    rerun(&mut io, &pyproject, &detected);
    let after = load_policy(&pyproject).expect("policy");
    assert_eq!(after.allowed_licenses, set(&["Apache-2.0", "MIT"]));
    assert!(reevaluated(&pyproject, &detected).passed());
}

#[test]
fn rerunning_setup_can_leave_an_unrecorded_use_case_unrecorded() {
    let (_tmp, pyproject) =
        project("[tool.trustedlicenses]\nallowed-categories = [\"Permissive\"]\n");
    let mut io = Script::choosing(&[], &[]);
    rerun(
        &mut io,
        &pyproject,
        &[licence("requests", &["MIT"], &["Permissive"])],
    );
    assert!(
        io.text().contains("press Enter to leave it that way"),
        "{}",
        io.text()
    );
    assert_eq!(load_policy(&pyproject).expect("policy").use_case, None);
}

// ---------------------------------------------------------------------------------
// Questions setup gained since a policy was set up.
// ---------------------------------------------------------------------------------

const SET_UP_BEFORE: &str =
    "[project]\nname = 'x'\n\n[tool.trustedlicenses]\n# agreed with legal\n\
    allowed-categories = [\"Permissive\", \"Copyleft Limited\"]\n\n\
    [tool.trustedlicenses.accepted-licenses]\nchardet = [\"LGPL-2.1-or-later\"]\n";

fn set_up_before_detections() -> Vec<DistributionLicence> {
    vec![
        licence("requests", &["MIT"], &["Permissive"]),
        licence("certifi", &["MPL-2.0"], &["Copyleft Limited"]),
        from_index(failure("acme-core"), NEXUS),
    ]
}

fn missed(body: &str, detected: &[DistributionLicence]) -> Vec<SetupQuestion> {
    let (_tmp, pyproject) = project(body);
    missed_questions(&load_policy(&pyproject).expect("policy"), detected)
}

#[test]
fn every_setup_question_dates_from_a_release_no_newer_than_this_one() {
    for question in SetupQuestion::ALL {
        assert!(
            release(question.since()).is_some()
                && release(question.since()) <= release(SETUP_VERSION),
            "{question:?}"
        );
    }
}

#[test]
fn a_policy_set_up_before_a_question_misses_it_only_where_it_would_ask_something() {
    let detected = set_up_before_detections();
    assert_eq!(
        missed(SET_UP_BEFORE, &detected),
        SetupQuestion::ALL.to_vec()
    );

    let stamped = |version: &str| {
        SET_UP_BEFORE.replace(
            "# agreed with legal\n",
            &format!("setup-version = \"{version}\"\n"),
        )
    };
    assert_eq!(
        missed(&stamped("0.5.0"), &detected),
        [SetupQuestion::Pins, SetupQuestion::Unlicensed]
    );
    assert!(missed(&stamped(SETUP_VERSION), &detected).is_empty());
    assert!(missed(&stamped("99.0.0"), &detected).is_empty());

    let with_use_case = SET_UP_BEFORE.replace("# agreed", "use-case = \"internal\"\n# agreed");
    assert_eq!(
        missed(&with_use_case, &detected),
        [SetupQuestion::Pins, SetupQuestion::Unlicensed]
    );

    // Nothing pinnable, no package without a license: only the use case is left to ask.
    assert_eq!(missed(SET_UP_BEFORE, &[]), [SetupQuestion::UseCase]);
    let trusted = SET_UP_BEFORE.replace(
        "# agreed",
        &format!("trusted-indexes = [\"{NEXUS}\"]\n# agreed"),
    );
    assert_eq!(
        missed(&trusted, &detected),
        [SetupQuestion::UseCase, SetupQuestion::Pins]
    );
}

fn upgrade(io: &mut Script, pyproject: &Path, detected: &[DistributionLicence]) -> Upgrade {
    let prior = load_policy(pyproject).expect("policy");
    let missed = missed_questions(&prior, detected);
    wizard()
        .upgrade(io, pyproject, detected, &prior, &missed)
        .expect("no abort")
}

#[test]
fn upgrading_asks_only_the_missed_questions_with_a_new_setups_defaults() {
    let (_tmp, pyproject) = project(SET_UP_BEFORE);
    let detected = set_up_before_detections();
    let mut io = Script::choosing(&[], &["i"]);
    assert_eq!(
        upgrade(&mut io, &pyproject, &detected),
        Upgrade::Written(pyproject.clone())
    );
    let text = io.text();
    assert!(text.contains("Guided setup has asked more since"), "{text}");
    assert!(text.contains("What are you building?"), "{text}");
    assert!(text.contains("Pin Copyleft Limited?"), "{text}");
    assert!(
        text.contains("Trust packages with no license from"),
        "{text}"
    );
    assert!(!text.contains("Allow Permissive licenses?"), "{text}");
    assert!(!text.contains("Keep these?"), "{text}");

    let written = fs::read_to_string(&pyproject).expect("read");
    assert!(
        written.contains("# agreed with legal\nallowed-categories = [\"Permissive\"]"),
        "{written}"
    );
    assert!(
        written.contains(&format!("setup-version = \"{SETUP_VERSION}\"")),
        "{written}"
    );
    let after = load_policy(&pyproject).expect("policy");
    assert_eq!(after.use_case, Some(UseCase::Internal));
    assert_eq!(after.pinned_categories, set(&["Copyleft Limited"]));
    assert_eq!(after.allowed_licenses, set(&["MPL-2.0"]));
    assert_eq!(after.trusted_indexes, set(&[NEXUS]));
    assert!(after.accepted_licenses.contains_key("chardet"));
    assert!(missed_questions(&after, &detected).is_empty());
}

#[test]
fn upgrading_keeps_what_it_doesnt_ask_about() {
    let body = SET_UP_BEFORE.replace(
        "# agreed",
        &format!("trusted-indexes = [\"{NEXUS}\"]\nallow-unlicensed = true\n# agreed"),
    );
    let (_tmp, pyproject) = project(&body);
    let detected = set_up_before_detections();
    // Answer; use case "p"; pin neither Permissive nor Copyleft Limited.
    let mut io = Script::choosing(&[true, false, false], &["p"]);
    upgrade(&mut io, &pyproject, &detected);
    assert!(
        !io.text().contains("Trust packages with no license"),
        "{}",
        io.text()
    );
    let after = load_policy(&pyproject).expect("policy");
    assert_eq!(after.use_case, Some(UseCase::Product));
    assert!(after.pinned_categories.is_empty());
    assert_eq!(
        after.allowed_categories,
        set(&["Permissive", "Copyleft Limited"])
    );
    assert_eq!(after.trusted_indexes, set(&[NEXUS]));
    assert!(after.allow_unlicensed);
}

#[test]
fn declining_or_ignoring_an_upgrade_writes_nothing() {
    let (_tmp, pyproject) = project(SET_UP_BEFORE);
    let detected = set_up_before_detections();
    let mut io = Script::confirming(&[false]);
    assert_eq!(upgrade(&mut io, &pyproject, &detected), Upgrade::Declined);
    assert_eq!(fs::read_to_string(&pyproject).expect("read"), SET_UP_BEFORE);

    let prior = load_policy(&pyproject).expect("policy");
    let mut silent = NeverAnswers::default();
    let outcome = wizard()
        .upgrade(
            &mut silent,
            &pyproject,
            &detected,
            &prior,
            &SetupQuestion::ALL,
        )
        .expect("no abort");
    assert_eq!(outcome, Upgrade::Declined);
    assert!(silent
        .output
        .join("\n")
        .contains("Nothing has been written"));
    assert_eq!(fs::read_to_string(&pyproject).expect("read"), SET_UP_BEFORE);

    // Answer; pin Permissive? no; Copyleft Limited? yes; trust the index; don't rewrite.
    let mut io = Script::choosing(&[true, false, true, true, false], &["i"]);
    assert_eq!(upgrade(&mut io, &pyproject, &detected), Upgrade::NotWritten);
    assert_eq!(fs::read_to_string(&pyproject).expect("read"), SET_UP_BEFORE);
}

#[test]
fn setup_records_the_release_that_wrote_the_policy() {
    let (_tmp, pyproject) = project(BARE);
    let mut io = Script::setting_up("p", &[true, true, true, true, false, false, true]);
    setup(&mut io, &pyproject, &[]);
    assert_eq!(
        load_policy(&pyproject)
            .expect("policy")
            .setup_version
            .as_deref(),
        Some(SETUP_VERSION)
    );
    let (_tmp, pyproject) = project(SET_UP_BEFORE);
    rerun(&mut Script::choosing(&[], &["i"]), &pyproject, &[]);
    assert_eq!(
        load_policy(&pyproject)
            .expect("policy")
            .setup_version
            .as_deref(),
        Some(SETUP_VERSION)
    );
}
