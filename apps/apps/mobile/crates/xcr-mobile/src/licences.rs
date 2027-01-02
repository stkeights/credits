// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! The licences shown in Settings → Open-source licences: the app's own, those of every
//! third-party crate compiled into the platform build (`xcr-ios` or `xcr-android`), and those of
//! the fonts and icons `xcr-ui` embeds.
//!
//! Each platform repository (`xcr-ios`, `xcr-android`) registers its own repository URL and
//! target-specific `assets/licences.txt` via [`install_platform_notices`], and verifies it in CI
//! via [`audit::verify_or_update_notices`] with zero duplicated audit code.

use std::sync::OnceLock;

/// Default source URL when running shared `xcr-mobile` unit tests standalone.
pub const SOURCE_URL: &str = "https://github.com/stkeights/credits";

/// The project's AGPL-3.0-only licence text with Section 7 Additional Permission (see `LICENSE` and `LICENSING.md`).
pub const APP_STORE_LICENCE: &str = include_str!("../assets/AGPL-3.0.txt");

const BUNDLED: &str = include_str!("../assets/licences.txt");

static PLATFORM_SOURCE_URL: OnceLock<&'static str> = OnceLock::new();
static PLATFORM_RAW_NOTICES: OnceLock<&'static str> = OnceLock::new();

/// Installs the running platform app's source repository URL (normally
/// `https://github.com/stkeights/credits`) and its target-specific `licences.txt` before the
/// UI opens Settings → Open-source licences.
pub fn install_platform_notices(source_url: &'static str, raw_notices: &'static str) {
    let _ = PLATFORM_SOURCE_URL.set(source_url);
    let _ = PLATFORM_RAW_NOTICES.set(raw_notices);
}

/// Returns the active platform app's source repository URL.
pub fn source_url() -> &'static str {
    PLATFORM_SOURCE_URL.get().copied().unwrap_or(SOURCE_URL)
}

/// One third-party crate in the app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Component {
    pub name: String,
    pub version: String,
    /// The crate's licence, as it declares it (an SPDX expression).
    pub licence: String,
    /// The licence or licences the app uses it under, one per `OR` choice.
    pub used_under: String,
    /// Indexes into [`Notices::texts`].
    pub texts: Vec<usize>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Notices {
    pub components: Vec<Component>,
    /// Licence texts, each stored once however many crates share it.
    pub texts: Vec<String>,
}

/// The notices bundled into this build.
pub fn bundled() -> &'static Notices {
    static NOTICES: OnceLock<Notices> = OnceLock::new();
    NOTICES.get_or_init(|| {
        let raw = PLATFORM_RAW_NOTICES.get().copied().unwrap_or(BUNDLED);
        parse(raw).expect("bundled licences.txt is well formed")
    })
}

/// Parses the `licences.txt` format:
///
/// ```text
/// # comments, before the first record
/// @@ crate <name> <version> | <licence> | <used under> | <text ids>
/// @@ text <id>
/// <licence text, up to the next "@@ " line>
/// ```
pub fn parse(src: &str) -> Result<Notices, String> {
    let mut notices = Notices::default();
    let mut body: Option<Vec<&str>> = None;
    let finish = |body: &mut Option<Vec<&str>>, texts: &mut Vec<String>| {
        if let Some(lines) = body.take() {
            texts.push(lines.join("\n").trim_matches('\n').to_owned());
        }
    };
    for line in src.lines() {
        if let Some(rest) = line.strip_prefix("@@ crate ") {
            finish(&mut body, &mut notices.texts);
            let mut fields = rest.split(" | ");
            let (Some(id), Some(licence), Some(used_under), Some(ids), None) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                return Err(format!("bad crate line: {line}"));
            };
            let (name, version) = id
                .split_once(' ')
                .ok_or_else(|| format!("bad crate name and version: {line}"))?;
            let texts = ids
                .split_whitespace()
                .map(|n| n.parse().map_err(|_| format!("bad text id in: {line}")))
                .collect::<Result<Vec<usize>, _>>()?;
            notices.components.push(Component {
                name: name.to_owned(),
                version: version.to_owned(),
                licence: licence.to_owned(),
                used_under: used_under.to_owned(),
                texts,
            });
        } else if let Some(id) = line.strip_prefix("@@ text ") {
            finish(&mut body, &mut notices.texts);
            if id.trim().parse::<usize>() != Ok(notices.texts.len()) {
                return Err(format!("texts out of order at: {line}"));
            }
            body = Some(Vec::new());
        } else if let Some(lines) = body.as_mut() {
            lines.push(line);
        } else if !line.starts_with('#') && !line.trim().is_empty() {
            return Err(format!("unexpected line: {line}"));
        }
    }
    finish(&mut body, &mut notices.texts);
    for c in &notices.components {
        if c.texts.is_empty() || c.texts.iter().any(|&t| t >= notices.texts.len()) {
            return Err(format!(
                "{} {} has no valid licence text",
                c.name, c.version
            ));
        }
    }
    Ok(notices)
}

/// Shared `cargo tree` licence-notice auditor & generator used by `xcr-ui`, `xcr-ios`, and
/// `xcr-android` integration tests so none of the three repositories duplicate audit logic.
#[doc(hidden)]
pub mod audit {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const PREFERENCE: &[&str] = &[
        "MIT",
        "Zlib",
        "ISC",
        "0BSD",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "Apache-2.0",
        "Unlicense",
        "CC0-1.0",
        "BSL-1.0",
        "Unicode-3.0",
        "MPL-2.0",
        "OFL-1.1",
        "Ubuntu-font-1.0",
        // The Mozilla root certificate list (`webpki-roots`), which HTTPS to other chains'
        // servers is checked against. A permissive data licence.
        "CDLA-Permissive-2.0",
    ];

    const MIT_BODY: &str =
        "Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the \"Software\"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.";

    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct Package {
        name: String,
        version: String,
        licence: String,
    }

    pub fn used_under(expr: &str) -> Vec<&'static str> {
        expr.split(" AND ")
            .map(|part| {
                let options: Vec<&str> = part
                    .trim()
                    .trim_matches(|c| c == '(' || c == ')')
                    .split(" OR ")
                    .flat_map(|o| o.split('/'))
                    .map(str::trim)
                    .collect();
                *PREFERENCE
                    .iter()
                    .find(|p| options.contains(p))
                    .unwrap_or_else(|| {
                        panic!("no known licence in `{part}` of `{expr}`; add it to PREFERENCE")
                    })
            })
            .collect()
    }

    fn shipped_packages(
        workspace_root: &Path,
        package: &str,
        targets: &[&str],
    ) -> BTreeSet<Package> {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut out = BTreeSet::new();
        for target in targets {
            let o = Command::new(&cargo)
                .current_dir(workspace_root)
                .args([
                    "tree",
                    "--locked",
                    "-p",
                    package,
                    "--target",
                    target,
                    "-e",
                    "normal",
                    "--no-dedupe",
                    "--prefix",
                    "depth",
                    "--format",
                    "{p}|{l}",
                ])
                .output()
                .expect("run cargo tree");
            assert!(
                o.status.success(),
                "cargo tree failed for {package} ({target}):\n{}",
                String::from_utf8_lossy(&o.stderr)
            );
            let mut skip_below: Option<usize> = None;
            for line in String::from_utf8(o.stdout).unwrap().lines() {
                let digits = line
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(line.len());
                let depth: usize = line[..digits].parse().expect("depth prefix");
                if skip_below.is_some_and(|d| depth > d) {
                    continue;
                }
                skip_below = None;
                let (pkg, licence) = line[digits..].split_once('|').expect("{p}|{l}");
                if pkg.contains("(proc-macro)") {
                    skip_below = Some(depth);
                    continue;
                }
                // Workspace and git crates carry `(path)` or `(https://github.com/stkeights/...)`.
                if pkg.contains('(') {
                    continue;
                }
                let (name, version) = pkg.trim().split_once(" v").expect("name vX.Y.Z");
                out.insert(Package {
                    name: name.to_owned(),
                    version: version.to_owned(),
                    licence: licence.trim().to_owned(),
                });
            }
        }
        for asset in xcr_ui::BUNDLED_ASSETS {
            out.insert(Package {
                name: asset.name.to_owned(),
                version: asset.version.to_owned(),
                licence: asset.licence.to_owned(),
            });
        }
        out
    }

    fn kinds(file_name: &str, body: &str) -> BTreeSet<&'static str> {
        let name = file_name.to_ascii_lowercase();
        let by_name: &[(&str, &[&'static str])] = &[
            ("unlicense", &["Unlicense"]),
            ("mit", &["MIT"]),
            ("apache", &["Apache-2.0"]),
            ("zlib", &["Zlib"]),
            ("bsd", &["BSD-2-Clause", "BSD-3-Clause"]),
            ("isc", &["ISC"]),
            ("unicode", &["Unicode-3.0"]),
            ("boost", &["BSL-1.0"]),
            ("bsl", &["BSL-1.0"]),
            ("mpl", &["MPL-2.0"]),
            ("ofl", &["OFL-1.1"]),
            ("ufl", &["Ubuntu-font-1.0"]),
            ("cc0", &["CC0-1.0"]),
            ("cdla", &["CDLA-Permissive-2.0"]),
        ];
        let named: BTreeSet<_> = by_name
            .iter()
            .filter(|(k, _)| name.contains(k))
            .flat_map(|(_, v)| v.iter().copied())
            .collect();
        if !named.is_empty() {
            return named;
        }
        let text = body.to_ascii_lowercase();
        let by_text: &[(&str, &[&'static str])] = &[
            ("permission is hereby granted, free of charge", &["MIT"]),
            ("apache license", &["Apache-2.0"]),
            (
                "redistribution and use in source and binary forms",
                &["BSD-2-Clause", "BSD-3-Clause"],
            ),
            (
                "permission to use, copy, modify, and/or distribute",
                &["ISC", "0BSD"],
            ),
            ("provided 'as-is'", &["Zlib"]),
            ("unicode, inc.", &["Unicode-3.0"]),
            ("unicode license", &["Unicode-3.0"]),
            ("boost software license", &["BSL-1.0"]),
            ("mozilla public license", &["MPL-2.0"]),
            ("this is free and unencumbered software", &["Unlicense"]),
            ("cc0", &["CC0-1.0"]),
            ("sil open font license", &["OFL-1.1"]),
            ("ubuntu font licence", &["Ubuntu-font-1.0"]),
            ("community data license agreement", &["CDLA-Permissive-2.0"]),
        ];
        by_text
            .iter()
            .filter(|(k, _)| text.contains(k))
            .flat_map(|(_, v)| v.iter().copied())
            .collect()
    }

    fn normalise(text: &str) -> String {
        let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
        let out = lines.join("\n").trim_matches('\n').to_owned();
        assert!(
            !out.lines().any(|l| l.starts_with("@@ ")),
            "licence text has a line starting with the record marker"
        );
        out
    }

    fn registry_dir(pkg: &Package) -> PathBuf {
        let home = std::env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(
                    std::env::var_os("USERPROFILE")
                        .or_else(|| std::env::var_os("HOME"))
                        .expect("home directory"),
                )
                .join(".cargo")
            });
        let wanted = format!("{}-{}", pkg.name, pkg.version);
        std::fs::read_dir(home.join("registry/src"))
            .expect("cargo registry sources")
            .flatten()
            .map(|index| index.path().join(&wanted))
            .find(|p| p.is_dir())
            .unwrap_or_else(|| {
                panic!("{wanted} isn't in the cargo registry; run `cargo fetch` first")
            })
    }

    fn licence_files(dir: &Path) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for sub in ["", "LICENSES", "fonts"] {
            let Ok(entries) = std::fs::read_dir(dir.join(sub)) else {
                continue;
            };
            let mut entries: Vec<_> = entries.flatten().filter(|e| e.path().is_file()).collect();
            entries.sort_by_key(|e| e.file_name());
            for e in entries {
                let name = e.file_name().to_string_lossy().into_owned();
                let lower = name.to_ascii_lowercase();
                let wanted = match sub {
                    "fonts" => lower.ends_with(".txt"),
                    "LICENSES" => true,
                    _ => [
                        "license",
                        "licence",
                        "copying",
                        "notice",
                        "unlicense",
                        "copyright",
                    ]
                    .iter()
                    .any(|p| lower.starts_with(p)),
                };
                if !wanted {
                    continue;
                }
                let Ok(body) = std::fs::read_to_string(e.path()) else {
                    continue;
                };
                let rel = if sub.is_empty() {
                    name
                } else {
                    format!("{sub}/{name}")
                };
                out.push((rel, body));
            }
        }
        out
    }

    fn authors(dir: &Path, pkg: &Package) -> String {
        let toml = std::fs::read_to_string(dir.join("Cargo.toml")).unwrap_or_default();
        let names: Vec<String> = toml
            .split_once("authors = [")
            .and_then(|(_, rest)| rest.split_once(']'))
            .map(|(list, _)| {
                list.split('"')
                    .skip(1)
                    .step_by(2)
                    .map(|a| a.split('<').next().unwrap_or(a).trim().to_owned())
                    .filter(|a| !a.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if names.is_empty() {
            format!("the {} developers", pkg.name)
        } else {
            names.join(", ")
        }
    }

    fn texts_for(pkg: &Package) -> Vec<String> {
        if let Some(asset) = xcr_ui::BUNDLED_ASSETS
            .iter()
            .find(|a| a.name == pkg.name && a.version == pkg.version)
        {
            return vec![normalise(asset.notice)];
        }
        let chosen = used_under(&pkg.licence);
        let dir = registry_dir(pkg);
        let mut picked = Vec::new();
        let mut covered = BTreeSet::new();
        for (rel, body) in licence_files(&dir) {
            let file_name = rel.rsplit('/').next().unwrap_or(&rel);
            let found = kinds(file_name, &body);
            let is_font = rel.starts_with("fonts/");
            let is_notice = file_name.to_ascii_lowercase().starts_with("notice");
            let relevant = found.iter().any(|k| chosen.contains(k));
            if is_font || relevant || (is_notice && chosen.contains(&"Apache-2.0")) {
                picked.push(normalise(&body));
                covered.extend(
                    found
                        .into_iter()
                        .filter(|k| chosen.contains(k))
                        .filter(|k| !is_font || matches!(*k, "OFL-1.1" | "Ubuntu-font-1.0")),
                );
            }
        }
        for missing in chosen.iter().filter(|k| !covered.contains(*k)) {
            let who = authors(&dir, pkg);
            let text = match *missing {
                "MIT" => format!("Copyright (c) {who}\n\n{MIT_BODY}"),
                "Apache-2.0" => {
                    let terms = super::APP_STORE_LICENCE
                        .split("END OF TERMS AND CONDITIONS")
                        .next()
                        .unwrap();
                    format!("Copyright {who}\n\n{}END OF TERMS AND CONDITIONS", terms)
                }
                "CC0-1.0" => format!(
                    "{} is dedicated to the public domain by {who} under CC0 1.0 Universal:\n\
                     https://creativecommons.org/publicdomain/zero/1.0/",
                    pkg.name
                ),
                "Unlicense" => format!(
                    "{} is released into the public domain by {who} under the Unlicense:\n\
                     https://unlicense.org/",
                    pkg.name
                ),
                other => panic!(
                    "{} {} is used under {other} but ships no {other} licence file; add its text",
                    pkg.name, pkg.version
                ),
            };
            picked.push(normalise(&text));
        }
        picked
    }

    fn write_notices(packages: &BTreeSet<Package>, asset_path: &Path, package: &str, label: &str) {
        let mut texts: Vec<String> = Vec::new();
        let mut ids: BTreeMap<String, usize> = BTreeMap::new();
        let mut out = format!(
            "# Open-source licences in {label}.\n\
             # Generated by `XCR_UPDATE_LICENCES=1 cargo test -p {package} --test licence_notices`.\n\
             # Don't edit by hand.\n"
        );
        for pkg in packages {
            let mut refs = Vec::new();
            for text in texts_for(pkg) {
                let id = *ids.entry(text.clone()).or_insert_with(|| {
                    texts.push(text);
                    texts.len() - 1
                });
                if !refs.contains(&id) {
                    refs.push(id);
                }
            }
            let refs: Vec<String> = refs.iter().map(usize::to_string).collect();
            out.push_str(&format!(
                "@@ crate {} {} | {} | {} | {}\n",
                pkg.name,
                pkg.version,
                pkg.licence,
                used_under(&pkg.licence).join(" AND "),
                refs.join(" ")
            ));
        }
        for (i, text) in texts.iter().enumerate() {
            out.push_str(&format!("@@ text {i}\n{text}\n"));
        }
        if let Some(parent) = asset_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(asset_path, out).expect("write licences.txt");
    }

    /// Verifies (or updates when `XCR_UPDATE_LICENCES=1`) `asset_path` against `cargo tree` for
    /// `package` across `targets`.
    pub fn verify_or_update_notices(
        workspace_root: &Path,
        package: &str,
        targets: &[&str],
        asset_path: &Path,
        label: &str,
    ) {
        let shipped = shipped_packages(workspace_root, package, targets);
        if std::env::var_os("XCR_UPDATE_LICENCES").is_some() {
            write_notices(&shipped, asset_path, package, label);
        }
        let text = std::fs::read_to_string(asset_path).expect("read licences.txt");
        let bundled = super::parse(&text).expect("licences.txt parses");
        let listed: BTreeSet<Package> = bundled
            .components
            .iter()
            .map(|c| Package {
                name: c.name.clone(),
                version: c.version.clone(),
                licence: c.licence.clone(),
            })
            .collect();
        let missing: Vec<_> = shipped.difference(&listed).collect();
        let gone: Vec<_> = listed.difference(&shipped).collect();
        assert!(
            missing.is_empty() && gone.is_empty(),
            "assets/licences.txt is out of date. Run\n  \
             XCR_UPDATE_LICENCES=1 cargo test -p {package} --test licence_notices\n\
             and commit the result.\nNot listed: {missing:#?}\nNo longer shipped: {gone:#?}"
        );
        for c in &bundled.components {
            assert_eq!(
                c.used_under,
                used_under(&c.licence).join(" AND "),
                "{}",
                c.name
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_records_and_shared_texts() {
        let n = parse(
            "# header\n\
             @@ crate a 1.0.0 | MIT OR Apache-2.0 | MIT | 0\n\
             @@ crate b 2.1.0 | (MIT OR Apache-2.0) AND ISC | MIT AND ISC | 0 1\n\
             @@ text 0\n\
             MIT text\n\
             \n\
             second paragraph\n\
             @@ text 1\n\
             ISC text\n",
        )
        .unwrap();
        assert_eq!(n.components.len(), 2);
        assert_eq!(n.components[1].name, "b");
        assert_eq!(n.components[1].version, "2.1.0");
        assert_eq!(n.components[1].texts, vec![0, 1]);
        assert_eq!(n.texts[0], "MIT text\n\nsecond paragraph");
        assert_eq!(n.texts[1], "ISC text");
    }

    #[test]
    fn rejects_dangling_text_ids() {
        assert!(parse("@@ crate a 1.0.0 | MIT | MIT | 3\n@@ text 0\nx\n").is_err());
        assert!(parse("@@ crate a 1.0.0 | MIT | MIT | \n@@ text 0\nx\n").is_err());
    }

    #[test]
    fn used_under_picks_one_licence_per_choice() {
        use audit::used_under;
        assert_eq!(used_under("MIT OR Apache-2.0"), ["MIT"]);
        assert_eq!(used_under("MIT/Apache-2.0"), ["MIT"]);
        assert_eq!(
            used_under("Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT"),
            ["MIT"]
        );
        assert_eq!(used_under("Apache-2.0 OR BSD-3-Clause"), ["BSD-3-Clause"]);
        assert_eq!(used_under("(MIT OR Apache-2.0) AND ISC"), ["MIT", "ISC"]);
        assert_eq!(used_under("Apache-2.0 AND MIT"), ["Apache-2.0", "MIT"]);
        assert_eq!(
            used_under("(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0"),
            ["MIT", "OFL-1.1", "Ubuntu-font-1.0"]
        );
    }

    #[test]
    fn bundled_notices_are_complete() {
        let n = bundled();
        assert!(
            n.components.len() > 40,
            "only {} crates",
            n.components.len()
        );
        assert!(n.components.iter().any(|c| c.name == "egui"));
        for asset in xcr_ui::BUNDLED_ASSETS {
            assert!(
                n.components.iter().any(|c| c.name == asset.name),
                "{} is embedded but not listed",
                asset.name
            );
        }
        assert!(APP_STORE_LICENCE.contains("GNU AFFERO GENERAL PUBLIC LICENSE"));
        assert!(APP_STORE_LICENCE.contains("Additional Permission under GNU AGPL version 3 section 7"));
        assert!(APP_STORE_LICENCE.contains("Sam Keightley"));
    }
}
