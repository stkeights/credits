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

//! One Credits window per person: a later start of the app with a link hands the link to the
//! window that is already open, and exits.
//!
//! The open window listens on a local socket that only the same user can reach:
//!
//! - Linux (and macOS, where it builds): a Unix domain socket named after the app's data
//!   folder, in the session's private runtime folder (`$XDG_RUNTIME_DIR`, mode 0700) or, without
//!   one, in `run/` inside the app's data folder, created 0700. The socket itself is 0600.
//! - Windows: the same kind of socket (`AF_UNIX`, Windows 10 1803 and later), in
//!   `%LOCALAPPDATA%\Credits\run`, inside the user's own profile, which other users can't open.
//!
//! The later start reads the link itself first and sends only a payment request, or the word
//! for why it refused one, never a cash link's secret. The window reads what arrives as text
//! from a stranger all the same: a fixed first line, a size limit, a time limit, and the link
//! read again as strictly as any other ([`crate::pay_link::parse_link`]). Anything else on the
//! socket is ignored.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(windows)]
use uds_windows::{UnixListener, UnixStream};

use super::{Inbox, Incoming, refusal_code, refusal_from_code};
use crate::pay_link::{self, LinkError, MAX_LINK_BYTES};

/// The first line of every hand-off: what it is and its version.
const HEADER: &[u8] = b"XCR-LINK/1\n";

/// The longest hand-off read: the first line, a link of the longest length read at all, and
/// its line end.
const MAX_MESSAGE: usize = HEADER.len() + MAX_LINK_BYTES + 1;

/// How long the open window gives one hand-off, in all: a sender that dawdles can't hold up
/// the next one for longer.
const SERVER_PATIENCE: Duration = Duration::from_secs(1);

/// How long a later start waits for the open window to say it has the link: longer than the
/// window gives anything ahead of it in the queue.
const PATIENCE: Duration = Duration::from_secs(5);

/// The longest socket path used: Unix domain socket addresses hold about 100 bytes.
const MAX_SOCKET_PATH: usize = 100;

/// What this start of the app does next.
pub enum Start {
    /// The open window took the link: this start exits.
    HandedOff,
    /// This start opens the window; links arrive in the inbox.
    Here(Inbox),
}

/// Claims the socket for this window, or hands `link` to the window that holds it.
///
/// Without a link, a start while another window is open opens a second window as it always
/// did (the first keeps receiving links). When the socket can't be used at all, links still
/// open, each in a window of its own.
pub fn start(data_dir: &Path, link: Option<Incoming>) -> Start {
    match socket_path(data_dir) {
        Some(path) => start_at(&path, link),
        None => here(None, link),
    }
}

/// [`start`] with the socket at `path`.
pub(crate) fn start_at(path: &Path, link: Option<Incoming>) -> Start {
    match claim(path) {
        Ok(Some(listener)) => here(Some(listener), link),
        Ok(None) => match link {
            Some(l) => match hand_off(path, &l) {
                Ok(()) => Start::HandedOff,
                // The open window didn't answer: open the link here rather than lose it.
                Err(_) => here(None, Some(l)),
            },
            None => here(None, None),
        },
        Err(_) => here(None, link),
    }
}

fn here(listener: Option<UnixListener>, link: Option<Incoming>) -> Start {
    let inbox = Inbox::default();
    if let Some(l) = link {
        inbox.put(l);
    }
    if let Some(listener) = listener {
        let inbox = inbox.clone();
        // Without the thread, later links open windows of their own.
        let _ = std::thread::Builder::new()
            .name(String::from("credits-links"))
            .spawn(move || serve(&listener, &inbox));
    }
    Start::Here(inbox)
}

/// The socket's path for the app data folder `data_dir`: one per data folder, so a second
/// copy of the app run with its own data never takes the first one's links.
fn socket_path(data_dir: &Path) -> Option<PathBuf> {
    let id = xcr_crypto::domain_hash(
        "XCR.DESKTOP.LINK_SOCKET.V1",
        &[data_dir.as_os_str().as_encoded_bytes()],
    );
    let name: String = id.0[..8].iter().map(|b| format!("{b:02x}")).collect();
    let path = socket_dir(data_dir)?.join(format!("credits-links-{name}.sock"));
    (path.as_os_str().len() <= MAX_SOCKET_PATH).then_some(path)
}

#[cfg(unix)]
fn socket_dir(data_dir: &Path) -> Option<PathBuf> {
    unix_socket_dir(
        data_dir,
        std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
    )
}

/// The session's runtime folder `runtime` if only this user can enter it, else `run/` in the
/// data folder, made so.
#[cfg(unix)]
fn unix_socket_dir(data_dir: &Path, runtime: Option<PathBuf>) -> Option<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    std::fs::create_dir_all(data_dir).ok()?;
    let me = std::fs::metadata(data_dir).ok()?.uid();
    // Only this user may enter the folder, so nobody else can reach or replace the socket.
    let private = |dir: &Path| {
        std::fs::symlink_metadata(dir)
            .is_ok_and(|m| m.is_dir() && m.uid() == me && m.permissions().mode() & 0o077 == 0)
    };
    if let Some(runtime) = runtime
        && runtime.is_absolute()
        && private(&runtime)
    {
        return Some(runtime);
    }
    let run = data_dir.join("run");
    if !run.exists() {
        std::fs::DirBuilder::new().mode(0o700).create(&run).ok()?;
    }
    private(&run).then_some(run)
}

#[cfg(windows)]
fn socket_dir(data_dir: &Path) -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|p| p.join("Credits"))
        .unwrap_or_else(|| data_dir.to_path_buf());
    xcr_secrets::ensure_owner_only_dir(&base).ok()?;
    let run = base.join("run");
    xcr_secrets::ensure_owner_only_dir(&run).ok()?;
    Some(run)
}

#[cfg(not(any(unix, windows)))]
fn socket_dir(_data_dir: &Path) -> Option<PathBuf> {
    None
}

/// Listens at `path`, or `Ok(None)` when another window already does. A socket left behind by
/// a window that has closed is replaced.
fn claim(path: &Path) -> io::Result<Option<UnixListener>> {
    for _ in 0..3 {
        match UnixListener::bind(path) {
            Ok(listener) => {
                restrict(path)?;
                return Ok(Some(listener));
            }
            Err(e) if std::fs::symlink_metadata(path).is_err() => return Err(e),
            Err(_) => {
                if UnixStream::connect(path).is_ok() {
                    return Ok(None);
                }
                // Nobody answers: a socket from a window that closed.
                let _ = std::fs::remove_file(path);
            }
        }
    }
    Err(io::Error::from(io::ErrorKind::AddrInUse))
}

#[cfg(unix)]
fn restrict(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

/// On Windows the folder's access list (the user's own profile) is what keeps others out.
#[cfg(not(unix))]
fn restrict(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// What a later start sends for `link`: the request as the SDK writes it, or `!` and the word
/// for why it was refused.
pub(crate) fn message(link: &Incoming) -> Vec<u8> {
    let body = match link {
        Ok(request) => request.to_uri(),
        Err(e) => format!("!{}", refusal_code(*e)),
    };
    let mut m = HEADER.to_vec();
    m.extend_from_slice(body.as_bytes());
    m.push(b'\n');
    m
}

/// Reads a hand-off as the open window receives it: `None` for anything that isn't one.
pub(crate) fn read_message(bytes: &[u8]) -> Option<Incoming> {
    let body = bytes.strip_prefix(HEADER)?;
    if bytes.len() > MAX_MESSAGE {
        return Some(Err(LinkError::TooLong));
    }
    let body = body.strip_suffix(b"\n").unwrap_or(body);
    let Ok(text) = std::str::from_utf8(body) else {
        return Some(Err(LinkError::NotPaymentRequest));
    };
    Some(match text.strip_prefix('!') {
        Some(code) => Err(refusal_from_code(code)),
        None => pay_link::parse_link(text),
    })
}

/// Sends `link` to the window listening at `path` and waits for it to say it has it.
pub(crate) fn hand_off(path: &Path, link: &Incoming) -> io::Result<()> {
    let mut s = UnixStream::connect(path)?;
    s.set_write_timeout(Some(PATIENCE))?;
    s.set_read_timeout(Some(PATIENCE))?;
    s.write_all(&message(link))?;
    s.shutdown(Shutdown::Write)?;
    let mut answer = Vec::new();
    (&mut s).take(8).read_to_end(&mut answer)?;
    if answer == b"ok\n" {
        Ok(())
    } else {
        Err(io::Error::from(io::ErrorKind::InvalidData))
    }
}

/// The open window's side: one hand-off at a time, each limited in size and in time.
fn serve(listener: &UnixListener, inbox: &Inbox) {
    for stream in listener.incoming() {
        match stream {
            Ok(s) => receive(s, inbox),
            // A failed accept (too many open files, say): wait a little rather than spin.
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

fn receive(mut s: UnixStream, inbox: &Inbox) {
    let deadline = Instant::now() + SERVER_PATIENCE;
    let mut bytes = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || s.set_read_timeout(Some(left)).is_err() {
            return;
        }
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                bytes.extend_from_slice(&buf[..n]);
                // One byte over the limit is enough to know a message is too long.
                if bytes.len() > MAX_MESSAGE {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
    if let Some(link) = read_message(&bytes) {
        inbox.put(link);
        let _ = s.set_write_timeout(Some(SERVER_PATIENCE));
        let _ = s.write_all(b"ok\n");
    }
}

#[cfg(test)]
mod tests;
