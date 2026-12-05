//! The edge: it follows hubs' edge APIs and applies what they block on a router.
//! `barbican-edge` does it with nftables (OpenWrt), `barbican-edge-ipset` with iptables and ipset (older kernels,
//! such as Asuswrt-Merlin's).

pub mod backend;
pub mod daemon;
pub mod ipset;
pub mod link;
pub mod saved;
pub mod uci;
