//! The client's address, and the rate limits per address (design §8.3).
//!
//! The address is the TCP peer's, unless the peer is a proxy the server trusts (`[limits] trusted_proxies`): then
//! `X-Forwarded-For` is read from the right, past every trusted hop, and the first address that isn't trusted is
//! the client's. Without trusted proxies the header is ignored, so a client can't choose its own address.
//!
//! [`ip_gate`] judges every API request per address before it is routed to its handler: `GET /v1/sync` (the
//! WebSocket upgrade) as a connect, `/v1/admin/…` as an admin request, the probes not at all, and everything else
//! as an HTTP request. Its handlers judge the device, account and tenant scopes once they know who is asking.
//! The address also goes with the request ([`ClientIp`]), so a sync connection judges its frames per address too.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::Response;
use axum::serve::{IncomingStream, Listener};
use teisync_server_core::{Limited, Limiter, Who};

use tokio::net::TcpListener;

use crate::lifecycle::Sending;
use crate::rest::limited;
use crate::{IdleListener, TlsListener};

/// The TCP peer of a request: give `into_make_service_with_connect_info::<Peer>()` to `axum::serve`.
#[derive(Clone, Debug)]
pub struct Peer {
    /// Its address.
    pub addr: SocketAddr,
    /// When the answers its connection sends have to be gone (an [`IdleListener`]'s).
    pub(crate) sending: Option<Sending>,
}

impl Connected<IncomingStream<'_, TcpListener>> for Peer {
    fn connect_info(stream: IncomingStream<'_, TcpListener>) -> Self {
        Self { addr: *stream.remote_addr(), sending: None }
    }
}

impl<L: Listener<Addr = SocketAddr>> Connected<IncomingStream<'_, IdleListener<L>>> for Peer {
    fn connect_info(stream: IncomingStream<'_, IdleListener<L>>) -> Self {
        Self { addr: *stream.remote_addr(), sending: Some(stream.io().sending().clone()) }
    }
}

impl<L: Listener<Addr = SocketAddr>> Connected<IncomingStream<'_, TlsListener<IdleListener<L>>>> for Peer {
    fn connect_info(stream: IncomingStream<'_, TlsListener<IdleListener<L>>>) -> Self {
        Self { addr: *stream.remote_addr(), sending: Some(stream.io().get_ref().0.sending().clone()) }
    }
}

/// The client's address, as [`ip_gate`] found it (a request extension).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

/// Proxies whose `X-Forwarded-For` is believed: addresses and CIDR blocks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedProxies(Vec<(IpAddr, u8)>);

impl TrustedProxies {
    /// From `"10.0.0.0/8"`, `"192.0.2.7"` or `"2001:db8::/32"`; a bare address is a block of one.
    pub fn parse<'a>(blocks: impl IntoIterator<Item = &'a str>) -> Result<Self, String> {
        let mut out = Vec::new();
        for b in blocks {
            let (addr, bits) = b.split_once('/').map_or((b, None), |(a, n)| (a, Some(n)));
            let ip: IpAddr = addr.trim().parse().map_err(|_| format!("{b:?} is not an address or CIDR block"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let bits = match bits {
                None => max,
                Some(n) => {
                    n.trim().parse::<u8>().ok().filter(|n| *n <= max).ok_or_else(|| format!("{b:?}: bad prefix"))?
                }
            };
            out.push((ip, bits));
        }
        Ok(Self(out))
    }

    /// Whether no proxy is trusted.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `ip` is one of them.
    pub fn trusts(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        self.0.iter().any(|&(block, bits)| within(ip, canonical(block), bits))
    }

    /// The client's address for a request from `peer` with `headers`. A hop that doesn't parse ends the walk at
    /// the trusted hop before it (that proxy is then the client), so garbage in the header never removes the limit.
    pub fn client(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        if !self.trusts(peer) {
            return peer;
        }
        let hops: Vec<&str> = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .collect();
        let mut client = peer;
        for hop in hops.iter().rev() {
            if !self.trusts(client) {
                break;
            }
            match parse_hop(hop) {
                Some(ip) => client = ip,
                None => break,
            }
        }
        client
    }
}

/// An address in `X-Forwarded-For`: bare, or with a port (`192.0.2.1:443`, `[2001:db8::1]:443`).
fn parse_hop(hop: &str) -> Option<IpAddr> {
    hop.parse::<IpAddr>().ok().or_else(|| hop.parse::<SocketAddr>().ok().map(|s| s.ip()))
}

/// An IPv4-mapped IPv6 address as the IPv4 one.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn within(ip: IpAddr, block: IpAddr, bits: u8) -> bool {
    match (ip, block) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

/// What [`ip_gate`] needs.
#[derive(Debug)]
pub struct IpGate {
    /// The limits (the sync server's: [`teisync_server_core::Server::limiter`]).
    pub limiter: Arc<Limiter>,
    /// Whose `X-Forwarded-For` to believe.
    pub trusted: TrustedProxies,
}

/// The middleware: finds the client's address ([`ClientIp`]) and judges the request per address. Layer it on the
/// API routes inside [`crate::observe`] (so refusals are counted by route), with
/// `into_make_service_with_connect_info::<Peer>()`; without the peer it does nothing.
pub async fn ip_gate(State(gate): State<Arc<IpGate>>, mut req: Request, next: Next) -> Response {
    let peer = req.extensions().get::<ConnectInfo<Peer>>().map(|c| c.0.addr.ip());
    let Some(ip) = peer.map(|p| gate.trusted.client(p, req.headers())) else { return next.run(req).await };
    req.extensions_mut().insert(ClientIp(ip));
    if let Some(op) = op_of(req.uri().path())
        && let Err(r) = gate.limiter.check(op, None, &Who::ip(Some(ip))).await
    {
        return limited(&r);
    }
    next.run(req).await
}

/// What a request to `path` counts as; `None` for the probes.
fn op_of(path: &str) -> Option<Limited> {
    match path {
        "/healthz" | "/readyz" => None,
        "/v1/sync" => Some(Limited::Connect),
        p if p.starts_with("/v1/admin/") => Some(Limited::Admin),
        _ => Some(Limited::Http),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use axum::http::HeaderValue;

    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn forwarded(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append("x-forwarded-for", HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn blocks_parse_and_match() {
        let t = TrustedProxies::parse(["10.0.0.0/8", "192.0.2.7", "2001:db8::/32"]).unwrap();
        assert!(t.trusts(ip("10.200.1.1")) && t.trusts(ip("192.0.2.7")) && t.trusts(ip("2001:db8:ffff::1")));
        assert!(t.trusts(ip("::ffff:10.1.2.3")), "an IPv4-mapped address is the IPv4 one");
        assert!(!t.trusts(ip("192.0.2.8")) && !t.trusts(ip("11.0.0.1")) && !t.trusts(ip("2001:db9::1")));
        let all = TrustedProxies::parse(["0.0.0.0/0", "::/0"]).unwrap();
        assert!(all.trusts(ip("203.0.113.9")) && all.trusts(ip("2001:db8::1")));
        for bad in ["10.0.0.0/33", "::/129", "nope", "10.0.0.0/x"] {
            assert!(TrustedProxies::parse([bad]).is_err(), "{bad}");
        }
        assert!(TrustedProxies::default().is_empty());
    }

    #[test]
    fn the_client_is_the_first_untrusted_hop_from_the_right() {
        let t = TrustedProxies::parse(["10.0.0.0/8"]).unwrap();
        let proxy = ip("10.0.0.1");
        // An untrusted peer: the header is the client's to forge, so it is ignored.
        assert_eq!(t.client(ip("198.51.100.1"), &forwarded(&["203.0.113.5"])), ip("198.51.100.1"));
        // Through two trusted proxies; what the client put first doesn't count.
        let h = forwarded(&["1.2.3.4, 203.0.113.5", "10.0.0.9"]);
        assert_eq!(t.client(proxy, &h), ip("203.0.113.5"));
        assert_eq!(t.client(proxy, &forwarded(&["203.0.113.5:4433"])), ip("203.0.113.5"));
        assert_eq!(t.client(proxy, &forwarded(&["[2001:db8::5]:443"])), ip("2001:db8::5"));
        // No header, or only trusted hops: the last address seen.
        assert_eq!(t.client(proxy, &HeaderMap::new()), proxy);
        assert_eq!(t.client(proxy, &forwarded(&["10.1.1.1"])), ip("10.1.1.1"));
        // A trusted proxy forwarded garbage: the last hop that parsed, never no address.
        assert_eq!(t.client(proxy, &forwarded(&["unknown"])), proxy);
        assert_eq!(t.client(proxy, &forwarded(&["203.0.113.5, unknown", "10.0.0.9"])), ip("10.0.0.9"));
        // With nothing trusted, always the peer.
        assert_eq!(TrustedProxies::default().client(proxy, &forwarded(&["203.0.113.5"])), proxy);
    }

    #[test]
    fn routes_count_as_their_operation() {
        assert_eq!(op_of("/healthz"), None);
        assert_eq!(op_of("/v1/sync"), Some(Limited::Connect));
        assert_eq!(op_of("/v1/admin/spaces"), Some(Limited::Admin));
        assert_eq!(op_of("/v1/devices"), Some(Limited::Http));
        assert_eq!(op_of("/v1/auth/exchange"), Some(Limited::Http));
    }
}
