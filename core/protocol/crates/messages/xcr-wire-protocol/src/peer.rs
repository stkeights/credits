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

//! How a peer is described on the wire: its address, its static key and where to reach it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use xcr_primitives::Address;

/// Public routing descriptor exchanged during Kademlia DHT discovery and hole-punching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerDescriptor {
    pub address: Address,
    pub static_x25519: [u8; 32],
    pub socket_addr: SocketAddr,
}

impl PeerDescriptor {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.address.as_bytes());
        out.extend_from_slice(&self.static_x25519);
        encode_socket_addr(&self.socket_addr, out);
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let addr_end = pos.checked_add(32)?;
        let addr_slice = bytes.get(*pos..addr_end)?;
        *pos = addr_end;
        let x_end = pos.checked_add(32)?;
        let x_slice = bytes.get(*pos..x_end)?;
        *pos = x_end;
        let socket_addr = decode_socket_addr(bytes, pos)?;
        Some(Self {
            address: Address::from_bytes(addr_slice.try_into().ok()?),
            static_x25519: x_slice.try_into().ok()?,
            socket_addr,
        })
    }
}

pub fn encode_socket_addr(addr: &SocketAddr, out: &mut Vec<u8>) {
    match addr {
        SocketAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_le_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_le_bytes());
        }
    }
}

pub fn decode_socket_addr(bytes: &[u8], pos: &mut usize) -> Option<SocketAddr> {
    let family = *bytes.get(*pos)?;
    *pos = pos.checked_add(1)?;
    match family {
        4 => {
            let ip_end = pos.checked_add(4)?;
            let ip_b: [u8; 4] = bytes.get(*pos..ip_end)?.try_into().ok()?;
            *pos = ip_end;
            let port_end = pos.checked_add(2)?;
            let port = u16::from_le_bytes(bytes.get(*pos..port_end)?.try_into().ok()?);
            *pos = port_end;
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip_b)), port))
        }
        6 => {
            let ip_end = pos.checked_add(16)?;
            let ip_b: [u8; 16] = bytes.get(*pos..ip_end)?.try_into().ok()?;
            *pos = ip_end;
            let port_end = pos.checked_add(2)?;
            let port = u16::from_le_bytes(bytes.get(*pos..port_end)?.try_into().ok()?);
            *pos = port_end;
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip_b)), port))
        }
        _ => None,
    }
}
