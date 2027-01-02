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

//! One window per person, in one process: the hand-off between two starts of the app over the
//! real local socket, what the open window accepts from it, and what it ignores.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(windows)]
use uds_windows::{UnixListener, UnixStream};

use super::{HEADER, MAX_MESSAGE, Start, message, read_message, start_at};
use crate::links::{Inbox, Incoming};
use crate::pay_link::{LinkError, MAX_LINK_BYTES, parse_link};

/// A fresh folder for one test's socket, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        // Not `temp_dir()` on Unix: on macOS it is a long `/var/folders/...` path, and a socket
        // path must fit in about 100 bytes (`MAX_SOCKET_PATH`).
        #[cfg(unix)]
        let base = PathBuf::from("/tmp");
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let d = base.join(format!("xcr-links-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Self(d)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("c.sock")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn first(path: &Path, link: Option<Incoming>) -> Inbox {
    match start_at(path, link) {
        Start::Here(inbox) => inbox,
        Start::HandedOff => panic!("nothing was open to hand the link to"),
    }
}

/// Waits for the listening thread to put a link in `inbox`.
fn arrives(inbox: &Inbox) -> Incoming {
    let start = Instant::now();
    loop {
        if let Some(l) = inbox.take() {
            return l;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "no link arrived");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Sends raw bytes as some other program on the same account might, and returns the answer.
fn raw(path: &Path, bytes: &[u8]) -> Vec<u8> {
    let mut s = UnixStream::connect(path).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let _ = s.write_all(bytes);
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut answer = Vec::new();
    let _ = s.read_to_end(&mut answer);
    answer
}

#[test]
fn a_second_start_hands_its_link_to_the_open_window() {
    let dir = Dir::new("handoff");
    let path = dir.socket();
    // The first start, from a link: it keeps the link itself.
    let inbox = first(&path, Some(parse_link("xcr:@first.xcr")));
    assert_eq!(inbox.take().unwrap().unwrap().recipient, "@first.xcr");

    for url in [
        "xcr:@maya.xcr?chips=2500&memo=Lunch",
        "https://xcr-credits.com/pay#xcr%3A%40maya.xcr%3Fchips%3D2500%26memo%3DLunch",
    ] {
        let link = parse_link(url);
        assert!(matches!(
            start_at(&path, Some(link.clone())),
            Start::HandedOff
        ));
        let got = arrives(&inbox);
        assert_eq!(got, link);
        let req = got.unwrap();
        assert_eq!(req.recipient, "@maya.xcr");
        assert_eq!(req.memo.as_deref(), Some("Lunch"));
    }

    // A refused link is handed over as the reason only, so the window can say why.
    let secret = "ab".repeat(32);
    let cash = parse_link(&format!("xcr://claim#{secret}"));
    let wire = message(&cash);
    assert!(
        !String::from_utf8_lossy(&wire).contains("ab"),
        "the secret left"
    );
    assert!(matches!(start_at(&path, Some(cash)), Start::HandedOff));
    assert_eq!(arrives(&inbox), Err(LinkError::CashLink));
}

#[test]
fn a_second_start_without_a_link_opens_as_before() {
    let dir = Dir::new("plain");
    let path = dir.socket();
    let inbox = first(&path, None);
    // A plain second start opens its own window and doesn't take the socket over.
    let second = first(&path, None);
    assert!(second.take().is_none());
    assert!(matches!(
        start_at(&path, Some(parse_link("xcr:@maya.xcr"))),
        Start::HandedOff
    ));
    assert!(arrives(&inbox).is_ok());
    assert!(second.take().is_none());
}

#[test]
fn a_socket_left_by_a_closed_window_is_taken_over() {
    let dir = Dir::new("stale");
    let path = dir.socket();
    drop(UnixListener::bind(&path).unwrap());
    assert!(path.exists(), "the closed window's socket is still there");
    // Nobody answers it: this start opens the window and listens.
    let inbox = first(&path, Some(parse_link("xcr:@first.xcr")));
    assert!(inbox.take().is_some());
    assert!(matches!(
        start_at(&path, Some(parse_link("xcr:@maya.xcr"))),
        Start::HandedOff
    ));
    assert!(arrives(&inbox).is_ok());
}

#[cfg(unix)]
#[test]
fn only_this_user_can_reach_the_socket() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let dir = Dir::new("modes");
    let data = dir.0.join("data");
    let runtime = dir.0.join("runtime");
    std::fs::create_dir_all(&runtime).unwrap();

    // A runtime folder others can enter isn't used: `run/` in the data folder is, made 0700.
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
    let run = super::unix_socket_dir(&data, Some(runtime.clone())).unwrap();
    assert_eq!(run, data.join("run"));
    assert_eq!(mode(&run), 0o700);
    // Nor a relative one.
    assert_eq!(
        super::unix_socket_dir(&data, Some(PathBuf::from("rt"))),
        Some(data.join("run"))
    );
    // The session's own private runtime folder is.
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        super::unix_socket_dir(&data, Some(runtime.clone())),
        Some(runtime.clone())
    );

    // The socket itself is 0600, one per data folder, the same each time, and short enough.
    let path = super::socket_path(&data).unwrap();
    assert_eq!(super::socket_path(&data), Some(path.clone()));
    assert_ne!(super::socket_path(&dir.0.join("other")), Some(path.clone()));
    assert!(path.as_os_str().len() <= super::MAX_SOCKET_PATH);
    let mine = run.join("c.sock");
    let _inbox = first(&mine, None);
    assert_eq!(mode(&mine), 0o600);
}

#[test]
fn the_open_window_ignores_what_isnt_a_hand_off() {
    let dir = Dir::new("junk");
    let path = dir.socket();
    let inbox = first(&path, None);
    // A connection that only checks the window is there, random bytes, another protocol.
    for junk in [
        &b""[..],
        b"hello",
        b"GET / HTTP/1.1\r\n\r\n",
        b"XCR-LINK/2\nxcr:@maya.xcr\n",
    ] {
        assert!(raw(&path, junk).is_empty(), "{junk:?} was answered");
    }
    // A slow sender is given up on, and the window still answers the next start.
    let idle = UnixStream::connect(&path).unwrap();
    assert!(matches!(
        start_at(&path, Some(parse_link("xcr:@maya.xcr"))),
        Start::HandedOff
    ));
    drop(idle);
    assert_eq!(arrives(&inbox).unwrap().recipient, "@maya.xcr");
    assert!(inbox.take().is_none());
}

#[test]
fn what_arrives_is_read_as_strictly_as_any_link() {
    let dir = Dir::new("strict");
    let path = dir.socket();
    let inbox = first(&path, None);
    let send = |body: &[u8]| {
        let mut m = HEADER.to_vec();
        m.extend_from_slice(body);
        raw(&path, &m)
    };
    // Another program on the account can't slip in what a link couldn't.
    assert_eq!(send(b"xcr:@maya.xcr?chips=5&chips=5000\n"), b"ok\n");
    assert_eq!(arrives(&inbox), Err(LinkError::Damaged));
    assert_eq!(send(b"xcr://claim#00\n"), b"ok\n");
    assert_eq!(arrives(&inbox), Err(LinkError::CashLink));
    assert_eq!(send(b"\xff\xfe\n"), b"ok\n");
    assert_eq!(arrives(&inbox), Err(LinkError::NotPaymentRequest));
    assert_eq!(send(b"xcr:@maya.xcr\nxcr:@other.xcr\n"), b"ok\n");
    assert_eq!(arrives(&inbox), Err(LinkError::NotPaymentRequest));
    // Over the size limit: refused as too long, without reading the rest.
    let huge = vec![b'a'; MAX_MESSAGE + 4096];
    let _ = send(&huge);
    assert_eq!(arrives(&inbox), Err(LinkError::TooLong));
}

#[test]
fn every_hand_off_reads_back_as_what_was_sent() {
    let shop_addr =
        xcr_crypto::format_payable_address(&xcr_primitives::Address::from_bytes([0x9f; 32]));
    let shop_url = format!("xcr:{shop_addr}?bits=1500&inv=POS-104");
    for url in [
        "xcr:@maya.xcr?chips=2500&memo=Lunch+on+Friday",
        shop_url.as_str(),
        "xcr:@cafe.xcr?amount=4.95",
        "xcr:@cafe.xcr",
        "xcr://claim#00",
        "https://evil.example/",
        "xcr:@maya.xcr?memo=%E2%80%AE5",
        "xcr:maya",
    ] {
        let link = parse_link(url);
        assert_eq!(read_message(&message(&link)), Some(link), "{url}");
    }
    let long = format!("xcr:@maya.xcr?memo={}", "a".repeat(MAX_LINK_BYTES));
    let link = parse_link(&long);
    assert_eq!(link, Err(LinkError::TooLong));
    assert_eq!(read_message(&message(&link)), Some(link));
    assert_eq!(read_message(b"nonsense"), None);
}
