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
use std::net::{IpAddr, SocketAddr, UdpSocket};

/// Best-effort kernel UDP `SO_RCVBUF` / `SO_SNDBUF` sizing cascade (16 MiB → 8 MiB → 4 MiB → 1 MiB)
/// so burst consensus and gossip datagrams do not silently overflow tiny OS defaults (e.g. 64 KiB
/// on Windows or 212 KiB on Linux).
pub const UDP_SOCKET_BUFFER_CASCADE: [usize; 4] = [
    16 * 1024 * 1024,
    8 * 1024 * 1024,
    4 * 1024 * 1024,
    1024 * 1024,
];

/// Best-effort raises `SO_RCVBUF` and `SO_SNDBUF` on `socket` using [`UDP_SOCKET_BUFFER_CASCADE`],
/// stepping down from 16 MiB to 1 MiB and never failing if OS limits (`rmem_max` / `maxsockbuf`)
/// are smaller.
pub fn configure_udp_buffers(socket: &UdpSocket) {
    imp::configure_buffers(socket);
}

/// Returns `true` iff `addr` is strictly a loopback address (`127.0.0.0/8`, `::1`, or IPv4-mapped
/// loopback `::ffff:127.0.0.0/104`). Returns `false` for wildcard (`0.0.0.0`, `::`) and all
/// non-loopback addresses.
#[inline]
pub fn is_loopback_addr(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Returns `true` iff `socket` is bound strictly to a loopback interface (never wildcard `0.0.0.0`
/// or `::`), guaranteeing every datagram it receives arrived over loopback rather than from a
/// spoofed remote source address.
#[inline]
pub fn is_socket_bound_loopback(socket: &UdpSocket) -> bool {
    socket.local_addr().is_ok_and(is_loopback_addr)
}

/// Returns `true` iff BOTH the local socket bind address and the peer source address are strictly
/// loopback addresses.
#[inline]
pub fn received_strictly_on_loopback(local_addr: SocketAddr, src: SocketAddr) -> bool {
    is_loopback_addr(local_addr) && is_loopback_addr(src)
}

/// Probes local OS routing tables via zero-packet UDP `connect` calls against private/multicast
/// targets (zero hardcoded public IPv4 addresses, zero network traffic emitted) to discover
/// active non-loopback local interface IPs suitable for LAN discovery when a node binds wildcard
/// `0.0.0.0` or `[::]`.
#[must_use]
pub fn detect_local_non_loopback_ips() -> Vec<IpAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr};

    let mut out = Vec::new();
    let mut push_unique = |ip: IpAddr| {
        let canonical = match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            v4 => v4,
        };
        let usable = match canonical {
            IpAddr::V4(v4) => {
                !v4.is_loopback()
                    && !v4.is_unspecified()
                    && !v4.is_multicast()
                    && !v4.is_broadcast()
            }
            IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast(),
        };
        if usable && !out.contains(&canonical) {
            out.push(canonical);
        }
    };

    // Private RFC1918 and administratively-scoped LAN multicast targets only (never public IPv4s).
    let v4_probes: [SocketAddr; 4] = [
        SocketAddr::from((Ipv4Addr::new(10, 255, 255, 254), 9)),
        SocketAddr::from((Ipv4Addr::new(192, 168, 255, 254), 9)),
        SocketAddr::from((Ipv4Addr::new(172, 16, 255, 254), 9)),
        SocketAddr::from((Ipv4Addr::new(239, 255, 88, 67), 9_509)),
    ];
    for probe in v4_probes {
        if let Ok(sock) = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
            && sock.connect(probe).is_ok()
            && let Ok(local) = sock.local_addr()
        {
            push_unique(local.ip());
        }
    }

    // Unique-local IPv6 (RFC 4193) and link-local all-nodes multicast targets.
    let v6_probes: [SocketAddr; 2] = [
        SocketAddr::from((Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1), 9)),
        SocketAddr::from((Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), 9_509)),
    ];
    for probe in v6_probes {
        if let Ok(sock) = UdpSocket::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))
            && sock.connect(probe).is_ok()
            && let Ok(local) = sock.local_addr()
        {
            push_unique(local.ip());
        }
    }

    out
}

/// Resolves concrete non-loopback local `SocketAddr`s reachable on the LAN for `bind_addr`.
///
/// - If `bind_addr` is bound to a specific non-loopback IP, returns `[bind_addr]`.
/// - If `bind_addr` is bound to wildcard `0.0.0.0:port` or `[::]:port`, resolves concrete active
///   local interface IPs via [`detect_local_non_loopback_ips`] filtered to compatible families
///   (IPv4-only for `0.0.0.0`; both IPv4 and IPv6 for dual-stack `[::]`).
/// - Returns empty for loopback binds or port `0`.
#[must_use]
pub fn resolve_local_lan_addrs(bind_addr: SocketAddr) -> Vec<SocketAddr> {
    let port = bind_addr.port();
    if port == 0 || is_loopback_addr(bind_addr) {
        return Vec::new();
    }
    if !bind_addr.ip().is_unspecified() {
        return vec![bind_addr];
    }
    let allow_v6 = bind_addr.is_ipv6();
    detect_local_non_loopback_ips()
        .into_iter()
        .filter(|ip| allow_v6 || ip.is_ipv4())
        .map(|ip| SocketAddr::new(ip, port))
        .collect()
}

/// Whether this target supports clearing `IPV6_V6ONLY = 0` on wildcard `[::]` UDP sockets so a
/// single socket accepts both native IPv6 and IPv4-mapped (`::ffff:a.b.c.d`) datagrams.
#[inline]
pub const fn supports_dual_stack_ipv6_udp() -> bool {
    imp::SUPPORTS_DUAL_STACK_IPV6
}

/// Returns `true` iff the given Rust `target_arch` uses the generic Linux socket ABI constants
/// (`AF_INET6 = 10`, `SOL_SOCKET = 1`, `SO_SNDBUF = 7`, `SO_RCVBUF = 8`, `SOCK_CLOEXEC = 0o2000000`).
///
/// Architectures with divergent Linux kernel socket ABIs (`mips`, `mips64`, `sparc`, `sparc64`,
/// `alpha`, `parisc`, `m68k`) are explicitly excluded so we never pass mismatched `setsockopt`
/// numbers to the kernel.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn linux_uses_generic_socket_abi(arch: &str) -> bool {
    matches!(
        arch,
        "x86"
            | "x86_64"
            | "arm"
            | "aarch64"
            | "riscv32"
            | "riscv64"
            | "powerpc"
            | "powerpc64"
            | "s390x"
            | "loongarch64"
    )
}

/// Binds a UDP socket at `bind_addr`, clearing `IPV6_V6ONLY` before `bind` when `bind_addr` is
/// IPv6 so `[::]` accepts and sends both native IPv6 and IPv4-mapped (`::ffff:a.b.c.d`) datagrams,
/// applying Windows `SO_EXCLUSIVEADDRUSE` + `SIO_UDP_CONNRESET = FALSE` hardening, and applying
/// best-effort [`configure_udp_buffers`] sizing.
///
/// On platforms that cannot clear `IPV6_V6ONLY` (such as OpenBSD or NetBSD), binding a wildcard
/// `[::]` address returns [`io::ErrorKind::Unsupported`] rather than silently returning an
/// IPv6-only socket.
pub fn bind_dual_stack_udp(bind_addr: SocketAddr) -> io::Result<UdpSocket> {
    let sock = match bind_addr {
        SocketAddr::V4(v4) => imp::bind_v4(v4)?,
        SocketAddr::V6(v6) => imp::bind_v6(v6)?,
    };
    configure_udp_buffers(&sock);
    Ok(sock)
}

/// Like [`bind_dual_stack_udp`], also returning a boolean indicating whether dual-stack IPv4+IPv6
/// reception (`IPV6_V6ONLY = 0`) is active on the bound socket.
pub fn bind_dual_stack_udp_with_status(bind_addr: SocketAddr) -> io::Result<(UdpSocket, bool)> {
    let sock = bind_dual_stack_udp(bind_addr)?;
    let dual_stack = bind_addr.is_ipv6() && supports_dual_stack_ipv6_udp();
    Ok((sock, dual_stack))
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::ffi::c_void;
    use std::io;
    use std::net::{SocketAddrV4, SocketAddrV6, UdpSocket};
    use std::os::windows::io::{AsRawSocket, FromRawSocket, OwnedSocket, RawSocket};
    use std::sync::Mutex;

    pub(super) const SUPPORTS_DUAL_STACK_IPV6: bool = true;

    const WINSOCK_VERSION_2_2: u16 = 0x0202;
    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 23;
    const SOCK_DGRAM: i32 = 2;
    const IPPROTO_UDP: i32 = 17;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_V6ONLY: i32 = 27;
    const SOL_SOCKET: i32 = 0xffff;
    /// Winsock2 `SO_EXCLUSIVEADDRUSE = (int)(~SO_REUSEADDR) = !0x0004 = -5` (`0xFFFF_FFFB`).
    /// Prevents another unprivileged local Windows user from binding a more-specific loopback
    /// address (`127.0.0.1:<port>` / `[::1]:<port>`) alongside a wildcard node socket.
    const SO_EXCLUSIVEADDRUSE: i32 = !0x0004;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;
    /// Winsock2 `SIO_UDP_CONNRESET = IOC_IN | IOC_VENDOR | 12` (`0x9800_000C`).
    /// Disabling prevents ICMP Port Unreachable from a closed peer from returning `WSAECONNRESET`
    /// and poisoning subsequent UDP `recv_from` calls.
    const SIO_UDP_CONNRESET: u32 = 0x9800_000c;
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
    pub(super) struct SockAddrIn {
        pub(super) sin_family: u16,
        pub(super) sin_port: u16,
        pub(super) sin_addr: [u8; 4],
        pub(super) sin_zero: [u8; 8],
    }

    const _: () = assert!(core::mem::size_of::<SockAddrIn>() == 16);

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
        fn WSAGetLastError() -> i32;
        fn WSASocketW(
            af: i32,
            socket_type: i32,
            protocol: i32,
            protocol_info: *const c_void,
            group: u32,
            flags: u32,
        ) -> usize;
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        fn getsockopt(s: usize, level: i32, optname: i32, optval: *mut u8, optlen: *mut i32)
        -> i32;
        fn WSAIoctl(
            s: usize,
            io_control_code: u32,
            in_buffer: *const c_void,
            in_buffer_len: u32,
            out_buffer: *mut c_void,
            out_buffer_len: u32,
            bytes_returned: *mut u32,
            overlapped: *mut c_void,
            completion_routine: *mut c_void,
        ) -> i32;
        fn bind(s: usize, name: *const c_void, namelen: i32) -> i32;
    }

    #[inline]
    fn wsa_last_error() -> io::Error {
        // SAFETY: `WSAGetLastError` reads the calling thread's last Winsock error code with no
        // pointer arguments or preconditions.
        io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
    }

    /// Initialises Winsock 2.2 once per process without caching transient failures.
    fn ensure_winsock() -> io::Result<()> {
        static INIT: Mutex<bool> = Mutex::new(false);
        let mut ready = INIT.lock().unwrap_or_else(|e| e.into_inner());
        if *ready {
            return Ok(());
        }
        let mut data = core::mem::MaybeUninit::<WsaData>::zeroed();
        // SAFETY: `data` points to writable, properly aligned storage for `WSADATA`;
        // `WSAStartup` returns 0 on success or a Winsock error code directly on failure.
        let rc = unsafe { WSAStartup(WINSOCK_VERSION_2_2, data.as_mut_ptr()) };
        if rc == 0 {
            *ready = true;
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(rc))
        }
    }

    fn apply_windows_udp_hardening(raw_sock: usize) -> io::Result<()> {
        // 1. Set `SO_EXCLUSIVEADDRUSE = 1` BEFORE `bind()` so no local process can steal loopback
        //    traffic by binding a specific `127.0.0.1:<port>` / `[::1]:<port>` alongside wildcard.
        let enable: i32 = 1;
        // SAFETY: `raw_sock` is a live Winsock handle owned by the caller's `OwnedSocket`, and
        // `enable` is a valid 4-byte `BOOL` (`TRUE`).
        let excl_rc = unsafe {
            setsockopt(
                raw_sock,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&raw const enable).cast::<u8>(),
                core::mem::size_of::<i32>() as i32,
            )
        };
        if excl_rc != 0 {
            return Err(wsa_last_error());
        }

        // 2. Disable `SIO_UDP_CONNRESET` (`FALSE`) so ICMP Port Unreachable from dead peers does
        //    not surface as `WSAECONNRESET` on unrelated `recv_from` calls.
        let disable: i32 = 0;
        let mut bytes_returned: u32 = 0;
        // SAFETY: `raw_sock` is a live Winsock handle; `disable` is a valid 4-byte `BOOL` input
        // buffer, output buffer is unused (null / 0), `bytes_returned` is a valid writable `u32`,
        // and synchronous invocation passes null overlapped / completion routine pointers.
        let ioctl_rc = unsafe {
            WSAIoctl(
                raw_sock,
                SIO_UDP_CONNRESET,
                (&raw const disable).cast::<c_void>(),
                core::mem::size_of::<i32>() as u32,
                core::ptr::null_mut(),
                0,
                &raw mut bytes_returned,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        if ioctl_rc != 0 {
            return Err(wsa_last_error());
        }
        Ok(())
    }

    pub(super) fn raw_sockaddr_in(v4: SocketAddrV4) -> SockAddrIn {
        SockAddrIn {
            sin_family: AF_INET as u16,
            sin_port: v4.port().to_be(),
            sin_addr: v4.ip().octets(),
            sin_zero: [0; 8],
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

    pub(super) fn bind_v4(v4: SocketAddrV4) -> io::Result<UdpSocket> {
        ensure_winsock()?;
        // SAFETY: Winsock 2.2 is initialised above; null `protocol_info` and group 0 create a
        // standard overlapped, non-inheritable UDP/IPv4 socket matching `std`.
        let raw_sock = unsafe {
            WSASocketW(
                AF_INET,
                SOCK_DGRAM,
                IPPROTO_UDP,
                core::ptr::null(),
                0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        if raw_sock == INVALID_SOCKET {
            return Err(wsa_last_error());
        }
        // SAFETY: `raw_sock` was just created by `WSASocketW` and is owned exclusively here.
        // Wrapping immediately in `OwnedSocket` guarantees `closesocket` runs on any early error.
        let owned = unsafe { OwnedSocket::from_raw_socket(raw_sock as RawSocket) };

        apply_windows_udp_hardening(raw_sock)?;

        let addr = raw_sockaddr_in(v4);
        // SAFETY: `raw_sock` is live via `owned`, and `addr` is a 16-byte `SOCKADDR_IN`.
        let bind_rc = unsafe {
            bind(
                raw_sock,
                (&raw const addr).cast::<c_void>(),
                core::mem::size_of::<SockAddrIn>() as i32,
            )
        };
        if bind_rc != 0 {
            return Err(wsa_last_error());
        }

        let sock = UdpSocket::from(owned);
        if !exclusive_addr_use_flag(&sock)? {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kernel did not enable SO_EXCLUSIVEADDRUSE on Windows IPv4 UDP socket",
            ));
        }
        Ok(sock)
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
            return Err(wsa_last_error());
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
            return Err(wsa_last_error());
        }

        apply_windows_udp_hardening(raw_sock)?;

        let addr = raw_sockaddr_in6(v6);
        // SAFETY: `raw_sock` is live via `owned`, and `addr` is a 28-byte `SOCKADDR_IN6`.
        let bind_rc = unsafe {
            bind(
                raw_sock,
                (&raw const addr).cast::<c_void>(),
                core::mem::size_of::<SockAddrIn6>() as i32,
            )
        };
        if bind_rc != 0 {
            return Err(wsa_last_error());
        }

        let sock = UdpSocket::from(owned);
        if !exclusive_addr_use_flag(&sock)? {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kernel did not enable SO_EXCLUSIVEADDRUSE on Windows IPv6 UDP socket",
            ));
        }
        if ipv6_only_flag(&sock)? {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kernel refused to clear IPV6_V6ONLY for dual-stack IPv6 UDP socket",
            ));
        }
        Ok(sock)
    }

    pub(super) fn configure_buffers(sock: &UdpSocket) {
        let raw = sock.as_raw_socket() as usize;
        for opt in [SO_RCVBUF, SO_SNDBUF] {
            for &size in &super::UDP_SOCKET_BUFFER_CASCADE {
                let val = size as i32;
                // SAFETY: `sock` owns a valid Winsock handle, and `val` is a 4-byte `int` (`DWORD`).
                let rc = unsafe {
                    setsockopt(
                        raw,
                        SOL_SOCKET,
                        opt,
                        (&raw const val).cast::<u8>(),
                        core::mem::size_of::<i32>() as i32,
                    )
                };
                if rc == 0 {
                    break;
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn socket_buffer_sizes(sock: &UdpSocket) -> io::Result<(usize, usize)> {
        let raw = sock.as_raw_socket() as usize;
        let read_opt = |opt: i32| -> io::Result<usize> {
            let mut val: i32 = 0;
            let mut len = core::mem::size_of::<i32>() as i32;
            // SAFETY: `sock` owns a valid Winsock handle; `val` and `len` are writable 4-byte locals.
            let rc = unsafe {
                getsockopt(
                    raw,
                    SOL_SOCKET,
                    opt,
                    (&raw mut val).cast::<u8>(),
                    &raw mut len,
                )
            };
            if rc != 0 {
                return Err(wsa_last_error());
            }
            if len <= 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "getsockopt returned empty buffer size option",
                ));
            }
            Ok(usize::try_from(val).unwrap_or(0))
        };
        Ok((read_opt(SO_RCVBUF)?, read_opt(SO_SNDBUF)?))
    }

    pub(super) fn ipv6_only_flag(sock: &UdpSocket) -> io::Result<bool> {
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
            return Err(wsa_last_error());
        }
        if len <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "getsockopt(IPV6_V6ONLY) returned empty option buffer",
            ));
        }
        Ok(val != 0)
    }

    pub(super) fn exclusive_addr_use_flag(sock: &UdpSocket) -> io::Result<bool> {
        let mut val: i32 = 0;
        let mut len = core::mem::size_of::<i32>() as i32;
        // SAFETY: `sock` owns a valid Winsock handle; `val` and `len` are writable 4-byte locals.
        let rc = unsafe {
            getsockopt(
                sock.as_raw_socket() as usize,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&raw mut val).cast::<u8>(),
                &raw mut len,
            )
        };
        if rc != 0 {
            return Err(wsa_last_error());
        }
        if len <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "getsockopt(SO_EXCLUSIVEADDRUSE) returned empty option buffer",
            ));
        }
        Ok(val != 0)
    }

    #[cfg(test)]
    pub(super) fn raw_bound_sockaddr_bytes(sock: &UdpSocket) -> io::Result<[u8; 28]> {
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
            return Err(wsa_last_error());
        }
        assert_eq!(len as usize, core::mem::size_of::<SockAddrIn6>());
        // SAFETY: Every field of `SockAddrIn6` (`u16`, `u16`, `u32`, `[u8; 16]`, `u32`, no padding)
        // was initialised above and written by `getsockname`.
        Ok(unsafe { core::mem::transmute::<SockAddrIn6, [u8; 28]>(raw) })
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
#[allow(unsafe_code)]
mod imp {
    use std::io;
    use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    pub(super) const SUPPORTS_DUAL_STACK_IPV6: bool = true;

    const AF_INET6: i32 = 10;
    const SOCK_DGRAM: i32 = 2;
    const SOCK_CLOEXEC: i32 = 0o2_000_000;
    const IPPROTO_UDP: i32 = 17;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_V6ONLY: i32 = 26;
    const SOL_SOCKET: i32 = 1;
    const SO_SNDBUF: i32 = 7;
    const SO_RCVBUF: i32 = 8;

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
        fn getsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *mut core::ffi::c_void,
            optlen: *mut u32,
        ) -> i32;
        fn bind(fd: i32, addr: *const SockAddrIn6, addrlen: u32) -> i32;
    }

    pub(super) fn bind_v4(v4: SocketAddrV4) -> io::Result<UdpSocket> {
        UdpSocket::bind(SocketAddr::V4(v4))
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

        let sock = UdpSocket::from(owned);
        if ipv6_only_flag(&sock)? {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kernel refused to clear IPV6_V6ONLY for dual-stack IPv6 UDP socket",
            ));
        }
        Ok(sock)
    }

    pub(super) fn configure_buffers(sock: &UdpSocket) {
        let fd = sock.as_raw_fd();
        for opt in [SO_RCVBUF, SO_SNDBUF] {
            for &size in &super::UDP_SOCKET_BUFFER_CASCADE {
                let val = size as i32;
                // SAFETY: `sock` owns a valid fd, and `val` is a 4-byte `int`.
                let rc = unsafe {
                    setsockopt(
                        fd,
                        SOL_SOCKET,
                        opt,
                        (&raw const val).cast::<core::ffi::c_void>(),
                        core::mem::size_of::<i32>() as u32,
                    )
                };
                if rc == 0 {
                    break;
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn socket_buffer_sizes(sock: &UdpSocket) -> io::Result<(usize, usize)> {
        let fd = sock.as_raw_fd();
        let read_opt = |opt: i32| -> io::Result<usize> {
            let mut val: i32 = 0;
            let mut len = core::mem::size_of::<i32>() as u32;
            // SAFETY: `sock` owns a valid fd; `val` and `len` are writable 4-byte locals.
            let rc = unsafe {
                getsockopt(
                    fd,
                    SOL_SOCKET,
                    opt,
                    (&raw mut val).cast::<core::ffi::c_void>(),
                    &raw mut len,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            if len as usize != core::mem::size_of::<i32>() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "getsockopt returned unexpected option length",
                ));
            }
            Ok(usize::try_from(val).unwrap_or(0))
        };
        Ok((read_opt(SO_RCVBUF)?, read_opt(SO_SNDBUF)?))
    }

    pub(super) fn ipv6_only_flag(sock: &UdpSocket) -> io::Result<bool> {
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
        if len as usize != core::mem::size_of::<i32>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "getsockopt(IPV6_V6ONLY) returned unexpected option length",
            ));
        }
        Ok(val != 0)
    }

    #[cfg(test)]
    pub(super) fn raw_bound_sockaddr_bytes(sock: &UdpSocket) -> io::Result<[u8; 28]> {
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
    use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    pub(super) const SUPPORTS_DUAL_STACK_IPV6: bool = true;

    #[cfg(not(target_os = "freebsd"))]
    const AF_INET6: i32 = 30;
    #[cfg(target_os = "freebsd")]
    const AF_INET6: i32 = 28;
    #[cfg(target_os = "freebsd")]
    const SOCK_CLOEXEC: i32 = 0x1000_0000;

    const SOCK_DGRAM: i32 = 2;
    const IPPROTO_UDP: i32 = 17;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_V6ONLY: i32 = 27;
    const SOL_SOCKET: i32 = 0xffff;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;
    #[cfg(not(target_os = "freebsd"))]
    const F_SETFD: i32 = 2;
    #[cfg(not(target_os = "freebsd"))]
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
        #[cfg(not(target_os = "freebsd"))]
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        fn setsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *const core::ffi::c_void,
            optlen: u32,
        ) -> i32;
        fn getsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *mut core::ffi::c_void,
            optlen: *mut u32,
        ) -> i32;
        fn bind(fd: i32, addr: *const SockAddrIn6, addrlen: u32) -> i32;
    }

    pub(super) fn bind_v4(v4: SocketAddrV4) -> io::Result<UdpSocket> {
        UdpSocket::bind(SocketAddr::V4(v4))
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
        #[cfg(target_os = "freebsd")]
        let sock_type = SOCK_DGRAM | SOCK_CLOEXEC;
        #[cfg(not(target_os = "freebsd"))]
        let sock_type = SOCK_DGRAM;
        // SAFETY: Standard Darwin/BSD `socket` syscall (atomic `SOCK_CLOEXEC` on FreeBSD).
        let fd = unsafe { socket(AF_INET6, sock_type, IPPROTO_UDP) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just created by `socket` and is owned exclusively here; `OwnedFd`
        // closes it automatically if any option or `bind` call below fails.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        #[cfg(not(target_os = "freebsd"))]
        {
            // SAFETY: `fd` is live via `owned`; sets close-on-exec matching `std` and `socket2`.
            if unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } == -1 {
                return Err(io::Error::last_os_error());
            }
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

        let sock = UdpSocket::from(owned);
        if ipv6_only_flag(&sock)? {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kernel refused to clear IPV6_V6ONLY for dual-stack IPv6 UDP socket",
            ));
        }
        Ok(sock)
    }

    pub(super) fn configure_buffers(sock: &UdpSocket) {
        let fd = sock.as_raw_fd();
        for opt in [SO_RCVBUF, SO_SNDBUF] {
            for &size in &super::UDP_SOCKET_BUFFER_CASCADE {
                let val = size as i32;
                // SAFETY: `sock` owns a valid fd, and `val` is a 4-byte `int`.
                let rc = unsafe {
                    setsockopt(
                        fd,
                        SOL_SOCKET,
                        opt,
                        (&raw const val).cast::<core::ffi::c_void>(),
                        core::mem::size_of::<i32>() as u32,
                    )
                };
                if rc == 0 {
                    break;
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn socket_buffer_sizes(sock: &UdpSocket) -> io::Result<(usize, usize)> {
        let fd = sock.as_raw_fd();
        let read_opt = |opt: i32| -> io::Result<usize> {
            let mut val: i32 = 0;
            let mut len = core::mem::size_of::<i32>() as u32;
            // SAFETY: `sock` owns a valid fd; `val` and `len` are writable 4-byte locals.
            let rc = unsafe {
                getsockopt(
                    fd,
                    SOL_SOCKET,
                    opt,
                    (&raw mut val).cast::<core::ffi::c_void>(),
                    &raw mut len,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            if len as usize != core::mem::size_of::<i32>() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "getsockopt returned unexpected option length",
                ));
            }
            Ok(usize::try_from(val).unwrap_or(0))
        };
        Ok((read_opt(SO_RCVBUF)?, read_opt(SO_SNDBUF)?))
    }

    pub(super) fn ipv6_only_flag(sock: &UdpSocket) -> io::Result<bool> {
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
        if len as usize != core::mem::size_of::<i32>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "getsockopt(IPV6_V6ONLY) returned unexpected option length",
            ));
        }
        Ok(val != 0)
    }

    #[cfg(test)]
    pub(super) fn raw_bound_sockaddr_bytes(sock: &UdpSocket) -> io::Result<[u8; 28]> {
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

#[cfg(not(any(
    windows,
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ),
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
    target_os = "freebsd"
)))]
mod imp {
    use std::io;
    use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};

    pub(super) const SUPPORTS_DUAL_STACK_IPV6: bool = false;

    pub(super) fn bind_v4(v4: SocketAddrV4) -> io::Result<UdpSocket> {
        UdpSocket::bind(SocketAddr::V4(v4))
    }

    pub(super) fn bind_v6(v6: SocketAddrV6) -> io::Result<UdpSocket> {
        // Platforms without verified `IPV6_V6ONLY = 0` support (e.g. OpenBSD where dual-stack
        // IPv4-mapped IPv6 is disallowed by kernel policy, NetBSD, or non-generic Linux arches)
        // must NOT silently return a v6-only socket when the caller requests wildcard `[::]`.
        if v6.ip().is_unspecified() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "dual-stack wildcard [::] UDP socket (IPV6_V6ONLY = 0) is unsupported on this platform; bind explicit IPv4 or IPv6 addresses separately",
            ));
        }
        UdpSocket::bind(SocketAddr::V6(v6))
    }

    pub(super) fn configure_buffers(_sock: &UdpSocket) {}
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
    use std::time::Duration;

    use super::{
        bind_dual_stack_udp, bind_dual_stack_udp_with_status, imp, linux_uses_generic_socket_abi,
        supports_dual_stack_ipv6_udp,
    };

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
                any(
                    target_arch = "x86",
                    target_arch = "x86_64",
                    target_arch = "arm",
                    target_arch = "aarch64",
                    target_arch = "riscv32",
                    target_arch = "riscv64",
                    target_arch = "powerpc",
                    target_arch = "powerpc64",
                    target_arch = "s390x",
                    target_arch = "loongarch64"
                )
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
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "s390x",
                target_arch = "loongarch64"
            )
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
            // Ephemeral port may be raced by another process, or the host kernel may refuse
            // clearing IPV6_V6ONLY on loopback (e.g. restricted CI runners).
            let our_sock = match bind_dual_stack_udp(SocketAddr::V6(target)) {
                Ok(s) => s,
                Err(e) if e.kind() == std::io::ErrorKind::Unsupported => return,
                Err(e) => panic!("bind_dual_stack_udp failed unexpectedly: {e}"),
            };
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

    #[test]
    #[cfg(any(
        windows,
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "s390x",
                target_arch = "loongarch64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd"
    ))]
    fn dual_stack_bind_raises_udp_rcvbuf_and_sndbuf_best_effort() {
        #[cfg(target_os = "linux")]
        fn kernel_buf_floor(sysctl_path: &str) -> usize {
            // Linux clamps unprivileged SO_RCVBUF / SO_SNDBUF to 2 * /proc/sys/net/core/{r,w}mem_max.
            std::fs::read_to_string(sysctl_path)
                .ok()
                .and_then(|s| s.trim().parse::<usize>().ok())
                .map(|max| (1024 * 1024).min(max.saturating_mul(2)))
                .unwrap_or(1024 * 1024)
        }
        #[cfg(not(target_os = "linux"))]
        fn kernel_buf_floor(_sysctl_path: &str) -> usize {
            1024 * 1024
        }

        let min_rcv = kernel_buf_floor("/proc/sys/net/core/rmem_max");
        let min_snd = kernel_buf_floor("/proc/sys/net/core/wmem_max");

        let v4 = bind_dual_stack_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let (rcv4, snd4) = imp::socket_buffer_sizes(&v4).expect("getsockopt v4 buffers");
        assert!(
            rcv4 >= min_rcv,
            "expected v4 SO_RCVBUF >= {min_rcv}, got {rcv4}"
        );
        assert!(
            snd4 >= min_snd,
            "expected v4 SO_SNDBUF >= {min_snd}, got {snd4}"
        );

        if let Ok(v6) = bind_dual_stack_udp("[::]:0".parse().unwrap()) {
            let (rcv6, snd6) = imp::socket_buffer_sizes(&v6).expect("getsockopt v6 buffers");
            assert!(
                rcv6 >= min_rcv,
                "expected v6 SO_RCVBUF >= {min_rcv}, got {rcv6}"
            );
            assert!(
                snd6 >= min_snd,
                "expected v6 SO_SNDBUF >= {min_snd}, got {snd6}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_udp_sets_exclusive_addr_use_and_blocks_loopback_hijack() {
        // Wildcard IPv4 bind must set SO_EXCLUSIVEADDRUSE and block a competing 127.0.0.1:<port> bind.
        let wild_v4 = bind_dual_stack_udp("0.0.0.0:0".parse().unwrap()).unwrap();
        assert!(
            imp::exclusive_addr_use_flag(&wild_v4).expect("getsockopt SO_EXCLUSIVEADDRUSE v4"),
            "SO_EXCLUSIVEADDRUSE must be enabled on Windows IPv4 UDP sockets"
        );
        let port4 = wild_v4.local_addr().unwrap().port();
        let hijack4 = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], port4)));
        assert!(
            hijack4.is_err(),
            "loopback 127.0.0.1:{port4} bind must fail while 0.0.0.0:{port4} holds SO_EXCLUSIVEADDRUSE"
        );

        // Wildcard IPv6 dual-stack bind must also set SO_EXCLUSIVEADDRUSE and block [::1]:<port>
        // and 127.0.0.1:<port> hijacking.
        if let Ok(wild_v6) = bind_dual_stack_udp("[::]:0".parse().unwrap()) {
            assert!(
                imp::exclusive_addr_use_flag(&wild_v6).expect("getsockopt SO_EXCLUSIVEADDRUSE v6"),
                "SO_EXCLUSIVEADDRUSE must be enabled on Windows IPv6 UDP sockets"
            );
            let port6 = wild_v6.local_addr().unwrap().port();
            assert!(
                UdpSocket::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port6))).is_err(),
                "[::1]:{port6} bind must fail while [::]:{port6} holds SO_EXCLUSIVEADDRUSE"
            );
            assert!(
                UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], port6))).is_err(),
                "127.0.0.1:{port6} bind must fail while dual-stack [::]:{port6} holds SO_EXCLUSIVEADDRUSE"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_udp_suppresses_sio_udp_connreset_on_closed_peer() {
        // Reserve and immediately release an ephemeral loopback port so it is closed.
        let closed_port = {
            let tmp = UdpSocket::bind("127.0.0.1:0").unwrap();
            tmp.local_addr().unwrap().port()
        };
        let sock = bind_dual_stack_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(60)))
            .unwrap();
        let closed_target = SocketAddr::from(([127, 0, 0, 1], closed_port));
        sock.send_to(b"probe-closed-port", closed_target).unwrap();

        let mut buf = [0u8; 64];
        let err = sock.recv_from(&mut buf).unwrap_err();
        assert_ne!(
            err.kind(),
            std::io::ErrorKind::ConnectionReset,
            "SIO_UDP_CONNRESET = FALSE must prevent ICMP Port Unreachable from returning ConnectionReset"
        );
        assert!(
            matches!(
                err.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ),
            "expected TimedOut/WouldBlock after suppressing SIO_UDP_CONNRESET, got {err:?}"
        );
    }

    #[test]
    fn linux_arch_allowlist_excludes_divergent_abis_and_status_reports_dual_stack() {
        for generic in [
            "x86",
            "x86_64",
            "arm",
            "aarch64",
            "riscv32",
            "riscv64",
            "powerpc",
            "powerpc64",
            "s390x",
            "loongarch64",
        ] {
            assert!(
                linux_uses_generic_socket_abi(generic),
                "expected {generic} in generic Linux socket ABI allowlist"
            );
        }
        for divergent in [
            "alpha", "parisc", "m68k", "mips", "mips64", "sparc", "sparc64",
        ] {
            assert!(
                !linux_uses_generic_socket_abi(divergent),
                "divergent Linux socket ABI arch {divergent} must be excluded from generic constants"
            );
        }

        let (_v4_sock, v4_dual) =
            bind_dual_stack_udp_with_status("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(!v4_dual, "IPv4 socket must report dual_stack = false");

        if let Ok((_v6_sock, v6_dual)) = bind_dual_stack_udp_with_status("[::]:0".parse().unwrap())
        {
            assert_eq!(v6_dual, supports_dual_stack_ipv6_udp());
        }
    }

    #[test]
    fn loopback_binding_check_rejects_wildcard_and_remote_addresses() {
        use super::{is_loopback_addr, is_socket_bound_loopback, received_strictly_on_loopback};

        let lo4: SocketAddr = "127.0.0.1:9400".parse().unwrap();
        let lo6: SocketAddr = "[::1]:9400".parse().unwrap();
        let lo_mapped: SocketAddr = "[::ffff:127.0.0.1]:9400".parse().unwrap();
        let any4: SocketAddr = "0.0.0.0:9400".parse().unwrap();
        let any6: SocketAddr = "[::]:9400".parse().unwrap();
        let lan: SocketAddr = "192.168.1.10:9400".parse().unwrap();

        assert!(is_loopback_addr(lo4));
        assert!(is_loopback_addr(lo6));
        assert!(is_loopback_addr(lo_mapped));
        assert!(!is_loopback_addr(any4));
        assert!(!is_loopback_addr(any6));
        assert!(!is_loopback_addr(lan));

        // Wildcard bind must NEVER treat a spoofed loopback source as strictly loopback!
        assert!(received_strictly_on_loopback(lo4, lo4));
        assert!(received_strictly_on_loopback(lo6, lo6));
        assert!(!received_strictly_on_loopback(any4, lo4));
        assert!(!received_strictly_on_loopback(any6, lo6));
        assert!(!received_strictly_on_loopback(any6, lo4));
        assert!(!received_strictly_on_loopback(lo4, lan));

        let sock_lo = bind_dual_stack_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(is_socket_bound_loopback(&sock_lo));

        let sock_any = bind_dual_stack_udp("0.0.0.0:0".parse().unwrap()).unwrap();
        assert!(!is_socket_bound_loopback(&sock_any));
    }

    #[test]
    fn resolve_local_lan_addrs_handles_wildcards_explicit_lan_and_rejects_loopback() {
        use super::{detect_local_non_loopback_ips, resolve_local_lan_addrs};

        // Port 0 and loopback addresses are never LAN-advertisable.
        assert!(resolve_local_lan_addrs("0.0.0.0:0".parse().unwrap()).is_empty());
        assert!(resolve_local_lan_addrs("[::]:0".parse().unwrap()).is_empty());
        assert!(resolve_local_lan_addrs("127.0.0.1:9501".parse().unwrap()).is_empty());
        assert!(resolve_local_lan_addrs("[::1]:9501".parse().unwrap()).is_empty());
        assert!(resolve_local_lan_addrs("[::ffff:127.0.0.1]:9501".parse().unwrap()).is_empty());

        // Specific non-loopback LAN bind is preserved directly.
        let explicit_v4: SocketAddr = "192.168.10.22:9501".parse().unwrap();
        assert_eq!(resolve_local_lan_addrs(explicit_v4), vec![explicit_v4]);
        let explicit_v6: SocketAddr = "[fd00::42]:9501".parse().unwrap();
        assert_eq!(resolve_local_lan_addrs(explicit_v6), vec![explicit_v6]);

        // Wildcard `0.0.0.0:9501` resolves only concrete non-loopback IPv4 interface addresses
        // with port 9501 (never `0.0.0.0` or `127.x.x.x`).
        let v4_resolved = resolve_local_lan_addrs("0.0.0.0:9501".parse().unwrap());
        for a in &v4_resolved {
            assert!(a.is_ipv4());
            assert_eq!(a.port(), 9501);
            assert!(!a.ip().is_unspecified());
            assert!(!a.ip().is_loopback());
        }

        // Wildcard `[::]:9501` resolves concrete non-loopback IPv4 and/or IPv6 interface addrs
        // matching `detect_local_non_loopback_ips()`.
        let detected = detect_local_non_loopback_ips();
        let v6_resolved = resolve_local_lan_addrs("[::]:9501".parse().unwrap());
        assert_eq!(v6_resolved.len(), detected.len());
        for a in &v6_resolved {
            assert_eq!(a.port(), 9501);
            assert!(!a.ip().is_unspecified());
            assert!(!a.ip().is_loopback());
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_loopback_admin_sockets_enforce_exclusive_addr_use_and_resist_hijack() {
        let lo4 = bind_dual_stack_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(
            imp::exclusive_addr_use_flag(&lo4).expect("getsockopt SO_EXCLUSIVEADDRUSE lo4"),
            "SO_EXCLUSIVEADDRUSE must be enabled on Windows loopback IPv4 sockets"
        );
        let port4 = lo4.local_addr().unwrap().port();
        assert!(
            UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], port4))).is_err(),
            "competing 127.0.0.1:{port4} bind must fail"
        );
        assert!(
            bind_dual_stack_udp(SocketAddr::from(([0, 0, 0, 0], port4))).is_err(),
            "competing exclusive 0.0.0.0:{port4} bind must fail while 127.0.0.1:{port4} holds SO_EXCLUSIVEADDRUSE"
        );
        // Even if an unprivileged peer binds default `0.0.0.0:port4` on non-loopback interfaces,
        // loopback datagrams addressed to `127.0.0.1:port4` must still route strictly to `lo4`.
        if let Ok(wild_other) = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], port4))) {
            lo4.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            wild_other
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            let sender = bind_dual_stack_udp("127.0.0.1:0".parse().unwrap()).unwrap();
            sender
                .send_to(b"admin-only", SocketAddr::from(([127, 0, 0, 1], port4)))
                .unwrap();
            let mut buf = [0u8; 32];
            let (n, _) = lo4.recv_from(&mut buf).expect("lo4 must receive loopback");
            assert_eq!(&buf[..n], b"admin-only");
            assert!(
                wild_other.recv_from(&mut buf).is_err(),
                "wildcard socket must not intercept loopback admin traffic"
            );
        }

        if let Ok(lo6) = bind_dual_stack_udp("[::1]:0".parse().unwrap()) {
            assert!(
                imp::exclusive_addr_use_flag(&lo6).expect("getsockopt SO_EXCLUSIVEADDRUSE lo6"),
                "SO_EXCLUSIVEADDRUSE must be enabled on Windows loopback IPv6 sockets"
            );
            assert!(
                !imp::ipv6_only_flag(&lo6).expect("getsockopt IPV6_V6ONLY lo6"),
                "IPV6_V6ONLY must remain 0 on bound IPv6 UDP sockets"
            );
            let port6 = lo6.local_addr().unwrap().port();
            assert!(
                UdpSocket::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port6))).is_err(),
                "competing [::1]:{port6} bind must fail"
            );
            assert!(
                bind_dual_stack_udp(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port6))).is_err(),
                "competing exclusive [::]:{port6} bind must fail while [::1]:{port6} holds SO_EXCLUSIVEADDRUSE"
            );
        }
    }

    #[test]
    fn failed_binds_release_handles_cleanly_without_leaking_or_panicking() {
        let occupied = bind_dual_stack_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = occupied.local_addr().unwrap();
        for _ in 0..64 {
            let err = bind_dual_stack_udp(addr).unwrap_err();
            assert!(
                matches!(
                    err.kind(),
                    std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                ),
                "unexpected bind conflict error: {err:?}"
            );
        }
        if let Ok(occupied_v6) = bind_dual_stack_udp("[::1]:0".parse().unwrap()) {
            let addr6 = occupied_v6.local_addr().unwrap();
            for _ in 0..64 {
                let err = bind_dual_stack_udp(addr6).unwrap_err();
                assert!(
                    matches!(
                        err.kind(),
                        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                    ),
                    "unexpected IPv6 bind conflict error: {err:?}"
                );
            }
        }
    }
}
