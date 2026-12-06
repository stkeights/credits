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

//! Binds a UDP socket with `IPV6_V6ONLY` cleared on IPv6 addresses so a node bound to `[::]` can
//! exchange IPv4-mapped datagrams on Windows, macOS and Linux without external socket crates.

use std::io;
use std::net::{SocketAddr, UdpSocket};

/// Binds a UDP socket at `bind_addr`, clearing `IPV6_V6ONLY` before `bind` when `bind_addr` is IPv6.
pub fn bind_dual_stack_udp(bind_addr: SocketAddr) -> io::Result<UdpSocket> {
    match bind_addr {
        SocketAddr::V4(_) => UdpSocket::bind(bind_addr),
        SocketAddr::V6(v6) => imp::bind_v6(v6),
    }
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::net::{SocketAddrV6, UdpSocket};
    use std::os::windows::io::{FromRawSocket, RawSocket};
    use std::sync::OnceLock;

    const AF_INET6: i32 = 23;
    const SOCK_DGRAM: i32 = 2;
    const IPPROTO_UDP: i32 = 17;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_V6ONLY: i32 = 27;
    const WSA_FLAG_OVERLAPPED: u32 = 0x01;
    const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;
    const INVALID_SOCKET: usize = usize::MAX;

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSASocketW(
            af: i32,
            socket_type: i32,
            protocol: i32,
            protocol_info: *const core::ffi::c_void,
            group: u32,
            flags: u32,
        ) -> usize;
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        fn bind(s: usize, name: *const SockAddrIn6, namelen: i32) -> i32;
        fn closesocket(s: usize) -> i32;
    }

    fn ensure_winsock() {
        static INIT: OnceLock<()> = OnceLock::new();
        INIT.get_or_init(|| {
            // `std::net` initialises Winsock once for the process on its first socket operation.
            let _ = UdpSocket::bind("127.0.0.1:0");
        });
    }

    pub(super) fn bind_v6(v6: SocketAddrV6) -> io::Result<UdpSocket> {
        ensure_winsock();
        // SAFETY: Winsock is initialised above; null protocol_info and group 0 are standard.
        let sock = unsafe {
            WSASocketW(
                AF_INET6,
                SOCK_DGRAM,
                IPPROTO_UDP,
                core::ptr::null(),
                0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        if sock == INVALID_SOCKET {
            return Err(io::Error::last_os_error());
        }
        let zero: i32 = 0;
        // SAFETY: `sock` is a valid IPv6 socket and `zero` is a 4-byte `DWORD`/`BOOL`.
        let _ = unsafe {
            setsockopt(
                sock,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&raw const zero).cast::<u8>(),
                core::mem::size_of::<i32>() as i32,
            )
        };
        let raw = SockAddrIn6 {
            sin6_family: AF_INET6 as u16,
            sin6_port: v6.port().to_be(),
            sin6_flowinfo: v6.flowinfo(),
            sin6_addr: v6.ip().octets(),
            sin6_scope_id: v6.scope_id(),
        };
        // SAFETY: `raw` is a properly aligned 28-byte `SOCKADDR_IN6`.
        let rc = unsafe {
            bind(
                sock,
                &raw const raw,
                core::mem::size_of::<SockAddrIn6>() as i32,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            // SAFETY: `sock` is owned here and not yet wrapped in `UdpSocket`.
            unsafe { closesocket(sock) };
            return Err(err);
        }
        // SAFETY: `sock` is a bound, overlapped UDP socket owned solely by this caller.
        Ok(unsafe { UdpSocket::from_raw_socket(sock as RawSocket) })
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::io;
    use std::net::{SocketAddrV6, UdpSocket};
    use std::os::fd::FromRawFd;

    const AF_INET6: i32 = 10;
    const SOCK_DGRAM: i32 = 2;
    const SOCK_CLOEXEC: i32 = 0o2_000_000;
    const IPPROTO_UDP: i32 = 17;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_V6ONLY: i32 = 26;

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    unsafe extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn setsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *const core::ffi::c_void,
            optlen: u32,
        ) -> i32;
        fn bind(fd: i32, addr: *const SockAddrIn6, addrlen: u32) -> i32;
        fn close(fd: i32) -> i32;
    }

    pub(super) fn bind_v6(v6: SocketAddrV6) -> io::Result<UdpSocket> {
        // SAFETY: Standard POSIX `socket` call with `SOCK_CLOEXEC`.
        let fd = unsafe { socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let zero: i32 = 0;
        // SAFETY: `fd` is a valid IPv6 socket and `zero` is a 4-byte `int`.
        let _ = unsafe {
            setsockopt(
                fd,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&raw const zero).cast::<core::ffi::c_void>(),
                core::mem::size_of::<i32>() as u32,
            )
        };
        let raw = SockAddrIn6 {
            sin6_family: AF_INET6 as u16,
            sin6_port: v6.port().to_be(),
            sin6_flowinfo: v6.flowinfo(),
            sin6_addr: v6.ip().octets(),
            sin6_scope_id: v6.scope_id(),
        };
        // SAFETY: `raw` is a valid `sockaddr_in6` of 28 bytes.
        let rc = unsafe {
            bind(
                fd,
                &raw const raw,
                core::mem::size_of::<SockAddrIn6>() as u32,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            // SAFETY: `fd` is owned here and not yet wrapped in `UdpSocket`.
            unsafe { close(fd) };
            return Err(err);
        }
        // SAFETY: `fd` is a valid, newly created UDP file descriptor owned solely here.
        Ok(unsafe { UdpSocket::from_raw_fd(fd) })
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::io;
    use std::net::{SocketAddrV6, UdpSocket};
    use std::os::fd::FromRawFd;

    const AF_INET6: i32 = 30;
    const SOCK_DGRAM: i32 = 2;
    const IPPROTO_UDP: i32 = 17;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_V6ONLY: i32 = 27;
    const F_SETFD: i32 = 2;
    const FD_CLOEXEC: i32 = 1;

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_len: u8,
        sin6_family: u8,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    unsafe extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
        fn setsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *const core::ffi::c_void,
            optlen: u32,
        ) -> i32;
        fn bind(fd: i32, addr: *const SockAddrIn6, addrlen: u32) -> i32;
        fn close(fd: i32) -> i32;
    }

    pub(super) fn bind_v6(v6: SocketAddrV6) -> io::Result<UdpSocket> {
        // SAFETY: Standard Darwin `socket` call, followed immediately by `FD_CLOEXEC`.
        let fd = unsafe { socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a valid descriptor.
        let _ = unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) };
        let zero: i32 = 0;
        // SAFETY: `fd` is a valid IPv6 socket and `zero` is a 4-byte `int`.
        let _ = unsafe {
            setsockopt(
                fd,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&raw const zero).cast::<core::ffi::c_void>(),
                core::mem::size_of::<i32>() as u32,
            )
        };
        let raw = SockAddrIn6 {
            sin6_len: core::mem::size_of::<SockAddrIn6>() as u8,
            sin6_family: AF_INET6 as u8,
            sin6_port: v6.port().to_be(),
            sin6_flowinfo: v6.flowinfo(),
            sin6_addr: v6.ip().octets(),
            sin6_scope_id: v6.scope_id(),
        };
        // SAFETY: `raw` is a valid Darwin `sockaddr_in6` of 28 bytes.
        let rc = unsafe {
            bind(
                fd,
                &raw const raw,
                core::mem::size_of::<SockAddrIn6>() as u32,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            // SAFETY: `fd` is owned here and not yet wrapped in `UdpSocket`.
            unsafe { close(fd) };
            return Err(err);
        }
        // SAFETY: `fd` is a valid, newly created UDP file descriptor owned solely here.
        Ok(unsafe { UdpSocket::from_raw_fd(fd) })
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
mod imp {
    use std::io;
    use std::net::{SocketAddr, SocketAddrV6, UdpSocket};

    pub(super) fn bind_v6(v6: SocketAddrV6) -> io::Result<UdpSocket> {
        UdpSocket::bind(SocketAddr::V6(v6))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
    use std::time::Duration;

    use super::bind_dual_stack_udp;

    #[test]
    fn dual_stack_ipv6_udp_reaches_ipv4_loopback() {
        let Ok(v6) = bind_dual_stack_udp("[::]:0".parse().unwrap()) else {
            return;
        };
        v6.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        v4.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let v4_port = v4.local_addr().unwrap().port();
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1),
            v4_port,
            0,
            0,
        ));
        v6.send_to(b"ping", mapped)
            .expect("send v4-mapped from [::]");
        let mut buf = [0u8; 8];
        let (n, _) = v4.recv_from(&mut buf).expect("recv on 127.0.0.1");
        assert_eq!(&buf[..n], b"ping");

        let v6_port = v6.local_addr().unwrap().port();
        let v4_to_v6 = SocketAddr::new(IpAddr::from([127, 0, 0, 1]), v6_port);
        v4.send_to(b"pong", v4_to_v6)
            .expect("reply to dual-stack port");
        let (n, _) = v6.recv_from(&mut buf).expect("recv on [::]");
        assert_eq!(&buf[..n], b"pong");
    }
}
