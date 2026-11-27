//! The node API's surface is what `docs/node-api.md` says it is: every `Command` and `Query` variant has a row
//! with its reason, the headings give the counts, and each command's class is the one `Command::class()` gives.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &str) -> String {
    std::fs::read_to_string(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The variant names of `pub enum <name>` in `source`, in order: the lines one level in that start with a capital.
fn variants(source: &str, name: &str) -> Vec<String> {
    let head = format!("pub enum {name} {{");
    let body = source
        .split_once(&head)
        .unwrap_or_else(|| panic!("no {head}"))
        .1;
    let mut out = Vec::new();
    for line in body.lines() {
        if line.starts_with('}') {
            break;
        }
        let Some(rest) = line.strip_prefix("    ") else {
            continue;
        };
        if rest.starts_with(|c: char| c.is_ascii_uppercase()) {
            let ident: String = rest
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect();
            out.push(ident);
        }
    }
    out
}

/// Each command's classes, from the arms of `Command::class()`: `Command::X` up to `=> CommandClass::Y`.
fn classes(source: &str) -> BTreeMap<String, BTreeSet<String>> {
    let body = source
        .split_once("pub fn class(&self) -> CommandClass {")
        .expect("Command::class")
        .1;
    let body = body.replace("\r\n", "\n");
    let (body, _) = body.split_once("\n    }\n").expect("end of class()");
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut pending = Vec::new();
    for token in body.split(|c: char| !(c.is_ascii_alphanumeric() || c == ':')) {
        if let Some(v) = token.strip_prefix("Command::") {
            pending.push(v.to_owned());
        } else if let Some(class) = token.strip_prefix("CommandClass::") {
            for v in pending.drain(..) {
                out.entry(v).or_default().insert(class.to_owned());
            }
        }
    }
    assert!(pending.is_empty(), "an arm without a class: {pending:?}");
    out
}

struct Section {
    count: usize,
    /// Name, its cells after the name.
    rows: Vec<(String, Vec<String>)>,
}

/// The `## <title> (N)` section of the doc: its stated count and its table rows whose first cell is a `Variant`.
fn section(doc: &str, title: &str) -> Section {
    let head = format!("## {title} (");
    let start = doc
        .find(&head)
        .unwrap_or_else(|| panic!("no section {head}"));
    let rest = &doc[start + head.len()..];
    let count = rest[..rest.find(')').unwrap()]
        .parse()
        .expect("a count in the heading");
    let end = rest.find("\n## ").unwrap_or(rest.len());
    let rows = rest[..end]
        .lines()
        .filter_map(|l| {
            let cells: Vec<&str> = l
                .trim()
                .strip_prefix('|')?
                .strip_suffix('|')?
                .split('|')
                .collect();
            let name = cells.first()?.trim().strip_prefix('`')?.strip_suffix('`')?;
            Some((
                name.to_owned(),
                cells[1..].iter().map(|c| c.trim().to_owned()).collect(),
            ))
        })
        .collect();
    Section { count, rows }
}

fn check(kind: &str, code: &[String], doc: &Section) {
    let in_code: BTreeSet<&str> = code.iter().map(String::as_str).collect();
    let in_doc: BTreeSet<&str> = doc.rows.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        in_code.len(),
        code.len(),
        "{kind}: a variant twice in the code"
    );
    assert_eq!(
        in_doc.len(),
        doc.rows.len(),
        "{kind}: a variant twice in the doc"
    );
    let missing: Vec<_> = in_code.difference(&in_doc).collect();
    let stale: Vec<_> = in_doc.difference(&in_code).collect();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "docs/node-api.md {kind}: missing rows {missing:?}, rows of no variant {stale:?}"
    );
    assert_eq!(
        doc.count,
        code.len(),
        "docs/node-api.md: the {kind} heading says {}, the enum has {}",
        doc.count,
        code.len()
    );
    for (name, cells) in &doc.rows {
        assert!(
            cells.last().is_some_and(|reason| reason.len() > 10),
            "{kind} {name}: no reason"
        );
    }
}

#[test]
fn every_command_is_documented_with_its_class_and_reason() {
    let source = read("crates/han-node/src/api/command.rs");
    let doc = read("docs/node-api.md");
    let code = variants(&source, "Command");
    let section = section(&doc, "Commands");
    check("Command", &code, &section);
    let classes = classes(&source);
    for (name, cells) in &section.rows {
        let doc_classes: BTreeSet<String> =
            cells[0].split('/').map(|c| c.trim().to_owned()).collect();
        assert_eq!(
            Some(&doc_classes),
            classes.get(name),
            "docs/node-api.md: the class of {name}"
        );
    }
}

#[test]
fn every_query_is_documented_with_its_reason() {
    let source = read("crates/han-node/src/api/query.rs");
    let doc = read("docs/node-api.md");
    check(
        "Query",
        &variants(&source, "Query"),
        &section(&doc, "Queries"),
    );
}
