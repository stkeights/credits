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
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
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

//! How the system is told to open `xcr:` links with Credits: the Linux desktop entry and the
//! Windows installer's URL protocol, checked against what the app reads.

use super::{Launch, launch};

/// The desktop entry a package installs and the one the Linux installer writes are the same,
/// and both hand the link to the app as one argument.
#[test]
fn the_linux_entry_opens_xcr_links_with_the_app() {
    const TEMPLATE: &str = include_str!("../../../../packaging/linux/xcr-credits.desktop");
    const INSTALLER: &str = include_str!("../../../../scripts/install-desktop.sh");
    let entry = |text: &str| -> Vec<String> {
        text.lines()
            .skip_while(|l| *l != "[Desktop Entry]")
            .take_while(|l| !l.is_empty() && *l != "ENTRY")
            .map(|l| l.trim().to_owned())
            .collect()
    };
    let template = entry(TEMPLATE);
    let installed = entry(&INSTALLER[INSTALLER.find("<<ENTRY").unwrap()..]);
    assert!(template.contains(&String::from("MimeType=x-scheme-handler/xcr;")));
    assert!(template.contains(&String::from("Exec=xcr-desktop %u")));
    assert_eq!(installed.len(), template.len(), "{installed:#?}");
    for (t, i) in template.iter().zip(&installed) {
        if t.starts_with("Exec=") {
            assert_eq!(i, "Exec=\"${EXE}\" %u");
        } else {
            assert_eq!(t, i);
        }
    }
    assert!(INSTALLER.contains("xdg-mime default \"${DESKTOP_ID}\" x-scheme-handler/xcr"));
}

/// The Windows installer registers `xcr` for this user only, with the link as one quoted
/// argument, and its uninstaller removes it (only when it opens this copy of Credits).
#[test]
fn the_windows_installer_registers_and_removes_the_xcr_protocol() {
    const PS1: &str = include_str!("../../../../scripts/install-desktop.ps1");
    assert!(PS1.contains(r#"$LinkKeyPath = "Software\Classes\xcr""#));
    assert!(PS1.contains("[Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($LinkKeyPath)"));
    assert!(PS1.contains(r#"$Root.SetValue("URL Protocol", "")"#));
    assert!(PS1.contains(r#"$Command.SetValue("", "`"$Exe`" `"%1`"")"#));
    assert!(!PS1.contains("LocalMachine"), "never for every user");
    let uninstall = &PS1[PS1.find("if ($Uninstall) {").unwrap()..];
    assert!(uninstall.contains("Unregister-CreditsLinks $TargetExe"));
    assert!(PS1.contains("DeleteSubKeyTree($LinkKeyPath, $false)"));
    // The app reads what Windows runs, `"xcr-desktop.exe" "<link>"`, as a link.
    let line = [String::from("xcr:@maya.xcr?chips=5")];
    assert_eq!(
        launch(&line),
        Launch::App {
            link: Some("xcr:@maya.xcr?chips=5")
        }
    );
}
