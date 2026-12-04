//! Compact UDP wire framing for the lossy datagram path (`OU` v1).
//!
//! Exact wire parity with `internal/vks/olc/core/udpwire/wire.go`:
//!   `[0..2]   "OU"`
//!   `[2]      version (1)`
//!   `[3]      frame type (1 = Packet, 2 = Close)`
//!   `[4..12]  flow_id (u64 BE, non-zero)`
//!   `[12]     addr_type (0=None, 1=IPv4, 3=Domain, 4=IPv6)`
//!   `[13..15] port (u16 BE)`
//!   `[15]     addr_len (u8)`
//!   `[16..16+addr_len] addr bytes`
//!   `[16+addr_len..]   payload (<= 1200 bytes)`

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;

pub const VERSION: u8 = 1;
pub const MAX_PAYLOAD_SIZE: usize = 1200;
pub const MAX_HOST_LEN: usize = 255;
const HEADER_LEN: usize = 16;
const MAGIC: [u8; 2] = *b"OU";

const ADDR_NONE: u8 = 0;
const ADDR_IPV4: u8 = 1;
const ADDR_DOMAIN: u8 = 3;
const ADDR_IPV6: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Packet = 1,
    Close = 2,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub frame_type: FrameType,
    pub flow_id: u64,
    pub endpoint: Endpoint,
    pub payload: Vec<u8>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum UdpWireError {
    #[error("udpwire: frame too short")]
    FrameTooShort,
    #[error("udpwire: bad magic")]
    BadMagic,
    #[error("udpwire: unsupported version: {0}")]
    UnsupportedVersion(u8),
    #[error("udpwire: unknown frame type: {0}")]
    UnknownFrameType(u8),
    #[error("udpwire: invalid flow id")]
    InvalidFlowId,
    #[error("udpwire: invalid endpoint")]
    InvalidEndpoint,
    #[error("udpwire: payload too large")]
    PayloadTooLarge,
}

pub fn encode(frame: &Frame) -> Result<Vec<u8>, UdpWireError> {
    validate_frame(frame)?;
    let (addr_type, addr_bytes) = if frame.frame_type == FrameType::Close {
        (ADDR_NONE, Vec::new())
    } else {
        encode_host(&frame.endpoint.host)?
    };
    let mut out = Vec::with_capacity(HEADER_LEN + addr_bytes.len() + frame.payload.len());
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.push(frame.frame_type as u8);
    out.extend_from_slice(&frame.flow_id.to_be_bytes());
    out.push(addr_type);
    out.extend_from_slice(&frame.endpoint.port.to_be_bytes());
    out.push(addr_bytes.len() as u8);
    out.extend_from_slice(&addr_bytes);
    out.extend_from_slice(&frame.payload);
    Ok(out)
}

pub fn decode(data: &[u8]) -> Result<Frame, UdpWireError> {
    if data.len() < HEADER_LEN {
        return Err(UdpWireError::FrameTooShort);
    }
    if data[0] != MAGIC[0] || data[1] != MAGIC[1] {
        return Err(UdpWireError::BadMagic);
    }
    if data[2] != VERSION {
        return Err(UdpWireError::UnsupportedVersion(data[2]));
    }
    let frame_type = match data[3] {
        1 => FrameType::Packet,
        2 => FrameType::Close,
        other => return Err(UdpWireError::UnknownFrameType(other)),
    };
    let flow_id = u64::from_be_bytes(data[4..12].try_into().expect("8 bytes"));
    if flow_id == 0 {
        return Err(UdpWireError::InvalidFlowId);
    }
    let addr_type = data[12];
    let port = u16::from_be_bytes([data[13], data[14]]);
    let addr_len = data[15] as usize;
    if data.len() < HEADER_LEN + addr_len {
        return Err(UdpWireError::FrameTooShort);
    }
    let host = decode_host(addr_type, &data[HEADER_LEN..HEADER_LEN + addr_len])?;
    let payload = data[HEADER_LEN + addr_len..].to_vec();
    let frame = Frame {
        frame_type,
        flow_id,
        endpoint: Endpoint { host, port },
        payload,
    };
    validate_frame(&frame)?;
    Ok(frame)
}

fn validate_frame(f: &Frame) -> Result<(), UdpWireError> {
    if f.flow_id == 0 {
        return Err(UdpWireError::InvalidFlowId);
    }
    if f.payload.len() > MAX_PAYLOAD_SIZE {
        return Err(UdpWireError::PayloadTooLarge);
    }
    if f.frame_type == FrameType::Close {
        if !f.endpoint.host.is_empty() || f.endpoint.port != 0 || !f.payload.is_empty() {
            return Err(UdpWireError::InvalidEndpoint);
        }
        return Ok(());
    }
    if f.endpoint.port == 0 || f.endpoint.host.trim().is_empty() {
        return Err(UdpWireError::InvalidEndpoint);
    }
    Ok(())
}

fn encode_host(host: &str) -> Result<(u8, Vec<u8>), UdpWireError> {
    if host.is_empty() {
        return Ok((ADDR_NONE, Vec::new()));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => Ok((ADDR_IPV4, v4.octets().to_vec())),
            IpAddr::V6(v6) => Ok((ADDR_IPV6, v6.octets().to_vec())),
        };
    }
    if host.len() > MAX_HOST_LEN {
        return Err(UdpWireError::InvalidEndpoint);
    }
    if host.bytes().any(|b| b <= 0x20 || b > 0x7e) {
        return Err(UdpWireError::InvalidEndpoint);
    }
    Ok((ADDR_DOMAIN, host.as_bytes().to_vec()))
}

fn decode_host(addr_type: u8, raw: &[u8]) -> Result<String, UdpWireError> {
    match addr_type {
        ADDR_NONE => {
            if !raw.is_empty() {
                return Err(UdpWireError::InvalidEndpoint);
            }
            Ok(String::new())
        }
        ADDR_IPV4 => {
            let octets: [u8; 4] = raw.try_into().map_err(|_| UdpWireError::InvalidEndpoint)?;
            Ok(Ipv4Addr::from(octets).to_string())
        }
        ADDR_IPV6 => {
            let octets: [u8; 16] = raw.try_into().map_err(|_| UdpWireError::InvalidEndpoint)?;
            Ok(Ipv6Addr::from(octets).to_string())
        }
        ADDR_DOMAIN => {
            if raw.is_empty() || raw.len() > MAX_HOST_LEN {
                return Err(UdpWireError::InvalidEndpoint);
            }
            if raw.iter().any(|&b| b <= 0x20 || b > 0x7e) {
                return Err(UdpWireError::InvalidEndpoint);
            }
            String::from_utf8(raw.to_vec()).map_err(|_| UdpWireError::InvalidEndpoint)
        }
        _ => Err(UdpWireError::InvalidEndpoint),
    }
}
