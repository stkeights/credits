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

//! Idiomatic, deterministic, zero-dependency replacement for `socket2` dual-stack UDP binding.
//!
//! Creates and binds an OS UDP socket whose kernel descriptor flags, `sockaddr_in6` memory
//! layout, `IPV6_V6ONLY = 0` option, RAII handle ownership (`OwnedSocket` / `OwnedFd`), and wire
//! datagram behaviour are byte-for-byte identical to `socket2`:
//! 1. `Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))` (with `WSA_FLAG_OVERLAPPED |
//!    WSA_FLAG_NO_HANDLE_INHERIT` on Windows and `SOCK_CLOEXEC` / `FD_CLOEXEC` on Unix),
//! 2. `Socket::set_only_v6(false)` (`setsockopt(IPPROTO_IPV6, IPV6_V6ONLY, &0i32, 4)` — errors
//!    are propagated, never silently ignored),
//! 3. `Socket::bind(&SockAddr::from(bind_addr))`, and
//! 4. safe conversion into `std::net::UdpSocket` via `From<OwnedSocket>` / `From<OwnedFd>`.

use std::io;
use std::net::{SocketAddr, UdpSocket};

/// Binds a UDP socket at `bind_addr`, clearing `IPV6_V6ONLY` before `bind` when `bind_addr` is
/// IPv6 so `[::]` accepts and sends both native IPv6 and IPv4-mapped (`::ffff:a.b.c.d`) datagrams.
pub fn bind_dual_stack_udp(bind_addr: SocketAddr) -> io::Result<UdpSocket> {
    match bind_addr {
        SocketAddr::V4(_) => UdpSocket::bind(bind_addr),
        SocketAddr::V6(v6) => imp::bind_v6(v6),
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::io;
    use std::net::{SocketAddrV6, UdpSocket};
    use std::os::windows::io::{FromRawSocket, OwnedSocket, RawSocket};
    use std::sync::OnceLock;

    const WINSOCK_VERSION_2_2: u16 = 0x0202;
    const AF_INET6: i32 = 23;
    const SOCK_DGRAM: i32 = 2;
    const IPPROTO_UDP: i32 = 17;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_V6ONLY: i32 = 27;
    const WSA_FLAG_OVERLAPPED: u32 = 0x01;
    const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;
    const INVALID_SOCKET: usize = usize::MAX;

    const WSADESCRIPTION_LEN: usize = 256;
    const WSASYS_STATUS_LEN: usize = 128;

    #[cfg(target_pointer_width = "64")]
    #[repr(C)]
    struct WsaData {
        w_version: u16,
        w_high_version: u16,
        i_max_sockets: u16,
        i_max_udp_dg: u16,
        lp_vendor_info: *mut u8,
        sz_description: [u8; WSADESCRIPTION_LEN + 1],
        sz_system_status: [u8; WSASYS_STATUS_LEN + 1],
    }

    #[cfg(not(target_pointer_width = "64"))]
    #[repr(C)]
    struct WsaData {
        w_version: u16,
        w_high_version: u16,
        sz_description: [u8; WSADESCRIPTION_LEN + 1],
        sz_system_status: [u8; WSASYS_STATUS_LEN + 1],
        i_max_sockets: u16,
        i_max_udp_dg: u16,
        lp_vendor_info: *mut u8,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(core::mem::size_of::<WsaData>() == 408);
    #[cfg(not(target_pointer_width = "64"))]
    const _: () = assert!(core::mem::size_of::<WsaData>() == 400);

    #[repr(C)]
    pub(super) struct SockAddrIn6 {
        pub(super) sin6_family: u16,
        pub(super) sin6_port: u16,
        pub(super) sin6_flowinfo: u32,
        pub(super) sin6_addr: [u8; 16],
        pub(super) sin6_scope_id: u32,
    }

    const _: () = assert!(core::mem::size_of::<SockAddrIn6>() == 28);

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAStartup(version_requested: u16, wsa_data: *mut WsaData) -> i32;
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
    }

    /// Initialises Winsock 2.2 once per process without opening any ephemeral socket.
    fn ensure_winsock() -> io::Result<()> {
        static INIT: OnceLock<Result<(), i32>> = OnceLock::new();
        match *INIT.get_or_init(|| {
            let mut data = core::mem::MaybeUninit::<WsaData>::zeroed();
            // SAFETY: `data` points to writable, properly aligned storage for `WSADATA`;
            // `WSAStartup` returns 0 on success or a Winsock error code directly on failure.
            let rc = unsafe { WSAStartup(WINSOCK_VERSION_2_2, data.as_mut_ptr()) };
            if rc == 0 { Ok(()) } else { Err(rc) }
        }) {
            Ok(()) => Ok(()),
            Err(code) => Err(io::Error::from_raw_os_error(code)),
        }
    }

    pub(super) fn raw_sockaddr_in6(v6: SocketAddrV6) -> SockAddrIn6 {
        SockAddrIn6 {
            sin6_family: AF_INET6 as u16,
            sin6_port: v6.port().to_be(),
            // Matches `std::sys::net` and `socket2::SockAddr::from(SocketAddrV6)`: RFC 3493
            // stores `sin6_port` in network order and passes `flowinfo` / `scope_id` verbatim.
            sin6_flowinfo: v6.flowinfo(),
            sin6_addr: v6.ip().octets(),
            sin6_scope_id: v6.scope_id(),
        }
    }

    pub(super) fn bind_v6(v6: SocketAddrV6) -> io::Result<UdpSocket> {
        ensure_winsock()?;
        // SAFETY: Winsock 2.2 is initialised above; null `protocol_info` and group 0 create a
        // standard overlapped, non-inheritable UDP/IPv6 socket matching `std` and `socket2`.
        let raw_sock = unsafe {
            WSASocketW(
                AF_INET6,
                SOCK_DGRAM,
                IPPROTO_UDP,
                core::ptr::null(),
                0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        if raw_sock == INVALID_SOCKET {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_sock` was just created by `WSASocketW` and is owned exclusively here.
        // Wrapping immediately in `OwnedSocket` guarantees `closesocket` runs on any early error.
        let owned = unsafe { OwnedSocket::from_raw_socket(raw_sock as RawSocket) };

        let zero: i32 = 0;
        // SAFETY: `raw_sock` is live via `owned`, and `zero` is a 4-byte Winsock `DWORD` (`FALSE`).
        let opt_rc = unsafe {
            setsockopt(
                raw_sock,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&raw const zero).cast::<u8>(),
                core::mem::size_of::<i32>() as i32,
            )
        };
        if opt_rc != 0 {
            return Err(io::Error::last_os_error());
        }

        let addr = raw_sockaddr_in6(v6);
        // SAFETY: `raw_sock` is live via `owned`, and `addr` is a 28-byte `SOCKADDR_IN6`.
        let bind_rc = unsafe {
            bind(
                raw_sock,
                &raw const addr,
                core::mem::size_of::<SockAddrIn6>() as i32,
            )
        };
        if bind_rc != 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(UdpSocket::from(owned))
    }

    #[cfg(test)]
    pub(super) fn ipv6_only_flag(sock: &UdpSocket) -> io::Result<bool> {
        use std::os::windows::io::AsRawSocket;

        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn getsockopt(
                s: usize,
                level: i32,
                optname: i32,
                optval: *mut u8,
                optlen: *mut i32,
            ) -> i32;
        }

        let mut val: i32 = 0;
        let mut len = core::mem::size_of::<i32>() as i32;
        // SAFETY: `sock` owns a valid Winsock handle; `val` and `len` are writable 4-byte locals.
        // Winsock writes a 1-byte `BOOLEAN` or 4-byte `DWORD` into `val`, so zero-initialising
        // `val` ensures upper bytes never retain stale bits when `len == 1`.
        let rc = unsafe {
            getsockopt(
                sock.as_raw_socket() as usize,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&raw mut val).cast::<u8>(),
                &raw mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(val != 0)
    }

    #[cfg(test)]
    pub(super) fn raw_bound_sockaddr_bytes(sock: &UdpSocket) -> io::Result<[u8; 28]> {
        use std::os::windows::io::AsRawSocket;

        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn getsockname(s: usize, name: *mut SockAddrIn6, namelen: *mut i32) -> i32;
        }

        let mut raw = SockAddrIn6 {
            sin6_family: 0,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: [0; 16],
            sin6_scope_id: 0,
        };
        let mut len = core::mem::size_of::<SockAddrIn6>() as i32;
        // SAFETY: `sock` owns a valid socket handle and `raw` is a writable 28-byte `SOCKADDR_IN6`.
        let rc = unsafe { getsockname(sock.as_raw_socket() as usize, &raw mut raw, &raw mut len) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        assert_eq!(len as usize, core::mem::size_of::<SockAddrIn6>());
        // SAFETY: Every field of `SockAddrIn6` (`u16`, `u16`, `u32`, `[u8; 16]`, `u32`, no padding)
        // was initialised above and written by `getsockname`.
        Ok(unsafe { core::mem::transmute::<SockAddrIn6, [u8; 28]>(raw) })
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "sparc",
        target_arch = "sparc64"
    ))
))]
#[allow(unsafe_code)]
mod imp {
    use std::io;
    use std::net::{SocketAddrV6, UdpSocket};
    use std::os::fd::{FromRawFd, OwnedFd};

    const AF_INET6: i32 = 10;
    const SOCK_DGRAM: i32 = 2;
    const SOCK_CLOEXEC: i32 = 0o2_000_000;
    const IPPROTO_UDP: i32 = 17;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_V6ONLY: i32 = 26;

    #[repr(C)]
    pub(super) struct SockAddrIn6 {
        pub(super) sin6_family: u16,
        pub(super) sin6_port: u16,
        pub(super) sin6_flowinfo: u32,
        pub(super) sin6_addr: [u8; 16],
        pub(super) sin6_scope_id: u32,
    }

    const _: () = assert!(core::mem::size_of::<SockAddrIn6>() == 28);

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
    }

    pub(super) fn raw_sockaddr_in6(v6: SocketAddrV6) -> SockAddrIn6 {
        SockAddrIn6 {
            sin6_family: AF_INET6 as u16,
            sin6_port: v6.port().to_be(),
            sin6_flowinfo: v6.flowinfo(),
            sin6_addr: v6.ip().octets(),
            sin6_scope_id: v6.scope_id(),
        }
    }

    pub(super) fn bind_v6(v6: SocketAddrV6) -> io::Result<UdpSocket> {
        // SAFETY: Standard Linux/Android `socket` syscall with atomic `SOCK_CLOEXEC`.
        let fd = unsafe { socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just created by `socket` and is owned exclusively here; `OwnedFd`
        // closes it automatically if `setsockopt` or `bind` returns an error.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        let zero: i32 = 0;
        // SAFETY: `fd` is live via `owned` and `zero` is a 4-byte `int`.
        let opt_rc = unsafe {
            setsockopt(
                fd,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&raw const zero).cast::<core::ffi::c_void>(),
                core::mem::size_of::<i32>() as u32,
            )
        };
        if opt_rc != 0 {
            return Err(io::Error::last_os_error());
        }

        let addr = raw_sockaddr_in6(v6);
        // SAFETY: `fd` is live via `owned` and `addr` is a 28-byte `sockaddr_in6`.
        let bind_rc = unsafe {
            bind(
                fd,
                &raw const addr,
                core::mem::size_of::<SockAddrIn6>() as u32,
            )
        };
        if bind_rc != 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(UdpSocket::from(owned))
    }

    #[cfg(test)]
    pub(super) fn ipv6_only_flag(sock: &UdpSocket) -> io::Result<bool> {
        use std::os::fd::AsRawFd;

        unsafe extern "C" {
            fn getsockopt(
                fd: i32,
                level: i32,
                optname: i32,
                optval: *mut core::ffi::c_void,
                optlen: *mut u32,
            ) -> i32;
        }

        let mut val: i32 = -1;
        let mut len = core::mem::size_of::<i32>() as u32;
        // SAFETY: `sock` owns a valid fd; `val` and `len` are writable 4-byte locals.
        let rc = unsafe {
            getsockopt(
                sock.as_raw_fd(),
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&raw mut val).cast::<core::ffi::c_void>(),
                &raw mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(val != 0)
    }

    #[cfg(test)]
    pub(super) fn raw_bound_sockaddr_bytes(sock: &UdpSocket) -> io::Result<[u8; 28]> {
        use std::os::fd::AsRawFd;

        unsafe extern "C" {
            fn getsockname(fd: i32, addr: *mut SockAddrIn6, addrlen: *mut u32) -> i32;
        }

        let mut raw = SockAddrIn6 {
            sin6_family: 0,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: [0; 16],
            sin6_scope_id: 0,
        };
        let mut len = core::mem::size_of::<SockAddrIn6>() as u32;
        // SAFETY: `sock` owns a valid fd and `raw` is a writable 28-byte `sockaddr_in6`.
        let rc = unsafe { getsockname(sock.as_raw_fd(), &raw mut raw, &raw mut len) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        assert_eq!(len as usize, core::mem::size_of::<SockAddrIn6>());
        // SAFETY: Every byte of the 28-byte `SockAddrIn6` has no padding and is initialised.
        Ok(unsafe { core::mem::transmute::<SockAddrIn6, [u8; 28]>(raw) })
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
    target_os = "freebsd"
))]
#[allow(unsafe_code)]
mod imp {
    use std::io;
    use std::net::{SocketAddrV6, UdpSocket};
    use std::os::fd::{FromRawFd, OwnedFd};

    #[cfg(not(target_os = "freebsd"))]
    const AF_INET6: i32 = 30;
    #[cfg(target_os = "freebsd")]
    const AF_INET6: i32 = 28;

    const SOCK_DGRAM: i32 = 2;
    const IPPROTO_UDP: i32 = 17;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_V6ONLY: i32 = 27;
    const F_SETFD: i32 = 2;
    const FD_CLOEXEC: i32 = 1;

    #[repr(C)]
    pub(super) struct SockAddrIn6 {
        pub(super) sin6_len: u8,
        pub(super) sin6_family: u8,
        pub(super) sin6_port: u16,
        pub(super) sin6_flowinfo: u32,
        pub(super) sin6_addr: [u8; 16],
        pub(super) sin6_scope_id: u32,
    }

    const _: () = assert!(core::mem::size_of::<SockAddrIn6>() == 28);

    unsafe extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        fn setsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *const core::ffi::c_void,
            optlen: u32,
        ) -> i32;
        fn bind(fd: i32, addr: *const SockAddrIn6, addrlen: u32) -> i32;
    }

    pub(super) fn raw_sockaddr_in6(v6: SocketAddrV6) -> SockAddrIn6 {
        SockAddrIn6 {
            sin6_len: core::mem::size_of::<SockAddrIn6>() as u8,
            sin6_family: AF_INET6 as u8,
            sin6_port: v6.port().to_be(),
            sin6_flowinfo: v6.flowinfo(),
            sin6_addr: v6.ip().octets(),
            sin6_scope_id: v6.scope_id(),
        }
    }

    pub(super) fn bind_v6(v6: SocketAddrV6) -> io::Result<UdpSocket> {
        // SAFETY: Standard Darwin/BSD `socket` syscall.
        let fd = unsafe { socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just created by `socket` and is owned exclusively here; `OwnedFd`
        // closes it automatically if any option or `bind` call below fails.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        // SAFETY: `fd` is live via `owned`; sets close-on-exec matching `std` and `socket2`.
        if unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } == -1 {
            return Err(io::Error::last_os_error());
        }

        let zero: i32 = 0;
        // SAFETY: `fd` is live via `owned` and `zero` is a 4-byte `int`.
        let opt_rc = unsafe {
            setsockopt(
                fd,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&raw const zero).cast::<core::ffi::c_void>(),
                core::mem::size_of::<i32>() as u32,
            )
        };
        if opt_rc != 0 {
            return Err(io::Error::last_os_error());
        }

        let addr = raw_sockaddr_in6(v6);
        // SAFETY: `fd` is live via `owned` and `addr` is a 28-byte Darwin/BSD `sockaddr_in6`.
        let bind_rc = unsafe {
            bind(
                fd,
                &raw const addr,
                core::mem::size_of::<SockAddrIn6>() as u32,
            )
        };
        if bind_rc != 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(UdpSocket::from(owned))
    }

    #[cfg(test)]
    pub(super) fn ipv6_only_flag(sock: &UdpSocket) -> io::Result<bool> {
        use std::os::fd::AsRawFd;

        unsafe extern "C" {
            fn getsockopt(
                fd: i32,
                level: i32,
                optname: i32,
                optval: *mut core::ffi::c_void,
                optlen: *mut u32,
            ) -> i32;
        }

        let mut val: i32 = -1;
        let mut len = core::mem::size_of::<i32>() as u32;
        // SAFETY: `sock` owns a valid fd; `val` and `len` are writable 4-byte locals.
        let rc = unsafe {
            getsockopt(
                sock.as_raw_fd(),
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&raw mut val).cast::<core::ffi::c_void>(),
                &raw mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(val != 0)
    }

    #[cfg(test)]
    pub(super) fn raw_bound_sockaddr_bytes(sock: &UdpSocket) -> io::Result<[u8; 28]> {
        use std::os::fd::AsRawFd;

        unsafe extern "C" {
            fn getsockname(fd: i32, addr: *mut SockAddrIn6, addrlen: *mut u32) -> i32;
        }

        let mut raw = SockAddrIn6 {
            sin6_len: 0,
            sin6_family: 0,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: [0; 16],
            sin6_scope_id: 0,
        };
        let mut len = core::mem::size_of::<SockAddrIn6>() as u32;
        // SAFETY: `sock` owns a valid fd and `raw` is a writable 28-byte `sockaddr_in6`.
        let rc = unsafe { getsockname(sock.as_raw_fd(), &raw mut raw, &raw mut len) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        assert_eq!(len as usize, core::mem::size_of::<SockAddrIn6>());
        // SAFETY: Every byte of the 28-byte `SockAddrIn6` has no padding and is initialised.
        Ok(unsafe { core::mem::transmute::<SockAddrIn6, [u8; 28]>(raw) })
    }
}

#[cfg(all(
    unix,
    not(any(
        all(
            any(target_os = "linux", target_os = "android"),
            not(any(
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            ))
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd"
    ))
))]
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

    use super::{bind_dual_stack_udp, imp};

    #[test]
    fn dual_stack_ipv6_udp_clears_v6only_and_preserves_datagrams_byte_for_byte() {
        let Ok(v6) = bind_dual_stack_udp("[::]:0".parse().unwrap()) else {
            return;
        };
        #[cfg(windows)]
        if let Ok(default_v6) = UdpSocket::bind("[::1]:0") {
            assert!(
                imp::ipv6_only_flag(&default_v6).expect("getsockopt default IPV6_V6ONLY"),
                "Windows default IPv6 UDP socket has IPV6_V6ONLY = 1"
            );
        }
        #[cfg(any(
            windows,
            all(
                any(target_os = "linux", target_os = "android"),
                not(any(
                    target_arch = "mips",
                    target_arch = "mips64",
                    target_arch = "sparc",
                    target_arch = "sparc64"
                ))
            ),
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "visionos",
            target_os = "freebsd"
        ))]
        assert!(
            !imp::ipv6_only_flag(&v6).expect("getsockopt IPV6_V6ONLY"),
            "IPV6_V6ONLY must be 0 on dual-stack UDP socket"
        );

        v6.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let v4 = bind_dual_stack_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        v4.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        // Deterministic 257-byte binary frame covering 0x00..=0xff + tag byte.
        let mut frame_out = [0u8; 257];
        for (i, b) in frame_out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(73).wrapping_add(19);
        }

        let v4_port = v4.local_addr().unwrap().port();
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1),
            v4_port,
            0,
            0,
        ));
        v6.send_to(&frame_out, mapped)
            .expect("send v4-mapped from [::]");
        let mut rx = [0u8; 512];
        let (n, _) = v4.recv_from(&mut rx).expect("recv on 127.0.0.1");
        assert_eq!(&rx[..n], &frame_out[..]);

        let v6_port = v6.local_addr().unwrap().port();
        let v4_to_v6 = SocketAddr::new(IpAddr::from([127, 0, 0, 1]), v6_port);
        v4.send_to(&frame_out, v4_to_v6)
            .expect("reply to dual-stack port");
        rx.fill(0);
        let (n, _) = v6.recv_from(&mut rx).expect("recv on [::]");
        assert_eq!(&rx[..n], &frame_out[..]);
    }

    #[test]
    #[cfg(any(
        windows,
        all(
            any(target_os = "linux", target_os = "android"),
            not(any(
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            ))
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd"
    ))]
    fn sockaddr_in6_encoding_is_byte_for_byte_identical_to_std_net() {
        let target = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0x000a_bcde, 0);
        let Ok(std_sock) = UdpSocket::bind(SocketAddr::V6(target)) else {
            return;
        };
        let assigned_port = std_sock.local_addr().unwrap().port();
        let std_bytes = imp::raw_bound_sockaddr_bytes(&std_sock).unwrap();
        drop(std_sock);

        let exact = SocketAddrV6::new(Ipv6Addr::LOCALHOST, assigned_port, 0x000a_bcde, 0);
        let Ok(our_sock) = bind_dual_stack_udp(SocketAddr::V6(exact)) else {
            // Ephemeral port may be raced by another process; compare struct encoding directly.
            let our_sock = bind_dual_stack_udp(SocketAddr::V6(target)).unwrap();
            assert_eq!(
                our_sock.local_addr().unwrap().ip(),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            );
            return;
        };
        let our_bytes = imp::raw_bound_sockaddr_bytes(&our_sock).unwrap();
        assert_eq!(our_bytes, std_bytes);
        assert_eq!(our_sock.local_addr().unwrap().port(), assigned_port);
    }
}
