//! # 🦀 NAT

//! A library providing a pure Rust implementation of a client for both the NAT Port Mapping Protocol (NAT-PMP, [RFC 6886](https://www.rfc-editor.org/rfc/rfc6886)) and the Port Control Protocol (PCP, [RFC 6887](https://www.rfc-editor.org/rfc/rfc6887)).

//! This library is intended to feel like high level, idiomatic Rust, while still maintaining a strong focus on performance. It is asynchronous and uses the [tokio](https://tokio.rs) runtime to avoid blocking operations and to succinctly handle timeouts on UDP sockets.

//! ## Usage
//! ```rust,no_run
//! async {
//!     use std::{net::{IpAddr, Ipv4Addr}, num::NonZeroU16};
//!     use crab_nat::{InternetProtocol, PortMapping, PortMappingOptions};
//!     // Attempt a port mapping request through PCP first and fallback to NAT-PMP.
//!     let mapping = match PortMapping::new(
//!         Ipv4Addr::new(192, 168, 1, 1).into(), /* Address of the PCP server, often a gateway or firewall */
//!         Ipv4Addr::new(192, 168, 1, 167).into(), /* Local address of our client, which PCP requests are sent from. Only strictly necessary for PCP */
//!         InternetProtocol::Tcp, /* Protocol to map */
//!         NonZeroU16::new(8080).unwrap(), /* Internal port, cannot be zero */
//!         PortMappingOptions::default(), /* Optional configuration values, including suggested external port and lifetimes */
//!     )
//!     .await
//!     {
//!         Ok(m) => m,
//!         Err(e) => return eprintln!("Failed to map port: {e:?}"),
//!     };
//!
//!     // ...
//!
//!     // Try to safely drop the mapping.
//!     if let Err((e, m)) = mapping.try_drop().await {
//!         eprintln!("Failed to drop mapping {:?}:{}->{}: {e:?}", m.gateway(), m.external_port(), m.internal_port());
//!     } else {
//!         println!("Successfully deleted the mapping...");
//!     }
//! };
//! ```

use std::{net::IpAddr, num::NonZeroU16};

use num_enum::TryFromPrimitive;

pub mod natpmp;
pub mod pcp;

// The RFC for NAT-PMP states that connections SHOULD make up to 9 attempts, <https://www.rfc-editor.org/rfc/rfc6886#section-3.1> page 6.
// The RFC for PCP states that connections SHOULD make attempts without a limit, <https://www.rfc-editor.org/rfc/rfc6887#section-8.1.1> page 22.
// However, that would be largely impractical so we set a sane default of 3 retries after the first attempt fails.
const SANE_MAX_REQUEST_RETRIES: usize = 3;

/// The required port for NAT-PMP and its successor, PCP.
pub const GATEWAY_PORT: u16 = 5351;

/// The RFC recommended lifetime for a port mapping, <https://www.rfc-editor.org/rfc/rfc6886#section-3.3> page 12.
pub const RECOMMENDED_MAPPING_LIFETIME_SECONDS: u32 = 7200;

/// 8-bit version field in the NAT-PMP and PCP headers.
#[derive(Clone, Copy, Debug, PartialEq, TryFromPrimitive)]
#[repr(u8)]
pub enum VersionCode {
    /// NAT-PMP identifies its version with a `0` byte.
    NatPmp,

    /// PCP identifies its version with a `2` byte.
    /// The RFC explicitly states that PCP must use version `2` because non-compliant
    /// devices were created that used `1` before the creation of PCP.
    Pcp = 2,
}
impl std::fmt::Display for VersionCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VersionCode::NatPmp => write!(f, "NAT-PMP"),
            VersionCode::Pcp => write!(f, "PCP"),
        }
    }
}

/// Specifies the protocol to map a port for.
/// Values are defined to match the opcodes in the NAT-PMP RFC, here <https://www.rfc-editor.org/rfc/rfc6886#section-3.3>.
#[repr(u8)]
#[derive(Clone, Copy, Debug, displaydoc::Display)]
pub enum InternetProtocol {
    /// UDP
    Udp = 1,

    /// TCP
    Tcp,
}

/// Specifies a port mapping protocol, as well as any protocol specific parameters.
#[derive(Clone, Copy, Debug, displaydoc::Display)]
pub enum PortMappingType {
    /// NAT-PMP
    NatPmp,

    /// PCP
    Pcp {
        /// Our address as seen by the PCP server.
        client: IpAddr,

        /// The nonce used to identify this session with the PCP server.
        /// A unique nonce may be used for each mapping, see <https://www.rfc-editor.org/rfc/rfc6887#page-44>.
        nonce: pcp::Nonce,

        /// The external IP address of the client.
        external_ip: IpAddr,
    },
}

/// Specifies the address of the gateway, either IPv4 or IPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GatewayAddress {
    /// IPv4 address of the gateway.
    IpV4(std::net::Ipv4Addr),

    /// IPv6 address of the gateway, with an optional scope (zone) id for link-local addresses.
    IpV6(std::net::Ipv6Addr, Option<u32>),
}
impl From<GatewayAddress> for IpAddr {
    fn from(gateway: GatewayAddress) -> Self {
        match gateway {
            GatewayAddress::IpV4(v4) => IpAddr::V4(v4),
            GatewayAddress::IpV6(v6, _) => IpAddr::V6(v6),
        }
    }
}
impl From<IpAddr> for GatewayAddress {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => GatewayAddress::IpV4(v4),
            IpAddr::V6(v6) => GatewayAddress::IpV6(v6, None),
        }
    }
}
impl From<std::net::Ipv4Addr> for GatewayAddress {
    fn from(ip: std::net::Ipv4Addr) -> Self {
        GatewayAddress::IpV4(ip)
    }
}
impl From<std::net::Ipv6Addr> for GatewayAddress {
    fn from(ip: std::net::Ipv6Addr) -> Self {
        GatewayAddress::IpV6(ip, None)
    }
}

/// Configuration of the timing of UDP requests to the gateway.
#[derive(Clone, Copy, Debug)]
pub struct TimeoutConfig {
    /// The initial timeout for the first request. In general, the timeout will be doubled on each successive retry.
    pub initial_timeout: std::time::Duration,

    /// The maximum number of retries to attempt before giving up.
    /// Note that the first request is not considered a retry.
    pub max_retries: usize,

    /// The maximum timeout to use for a retry.
    pub max_retry_timeout: Option<std::time::Duration>,
}

/// Optional configuration values for a port mapping request.
#[derive(Clone, Copy, Debug, Default)]
pub struct PortMappingOptions {
    /// The external port to try to map. The server is not guaranteed to use this port.
    pub external_port: Option<NonZeroU16>,

    /// The lifetime of the port mapping in seconds. The server is not guaranteed to use this lifetime.
    pub lifetime_seconds: Option<u32>,

    /// The configuration of the timing of UDP requests made to the gateway.
    pub timeout_config: Option<TimeoutConfig>,
}

/// A port mapping on the gateway. Should be renewed with `.renew()` and deleted from the gateway with `.try_drop()`.
#[derive(Clone, Debug)]
pub struct PortMapping {
    /// The address of the gateway the mapping is registered with.
    gateway: GatewayAddress,

    /// The protocol the mapping is for.
    protocol: InternetProtocol,

    /// The internal/local port of the port mapping.
    internal_port: NonZeroU16,

    /// The external port of the port mapping.
    external_port: NonZeroU16,

    /// The lifetime of the port mapping in seconds.
    lifetime_seconds: u32,

    /// The datetime the port mapping is set to expire at, using this machine's clock.
    expiration: std::time::Instant,

    /// The gateway epoch time when the port mapping was created.
    /// The RFC recommends checking if this value ever decreases and assuming the gateway has rebooted if it does by a certain margin (<https://www.rfc-editor.org/info/rfc6886/#section-3.6>, <https://www.rfc-editor.org/info/rfc6887/#section-8.5>).
    /// If the gateway has rebooted, all mappings on the gateway are lost and should be renewed.
    gateway_epoch_seconds: u32,

    /// The type of mapping protocol used, as well as any protocol specific parameters.
    mapping_type: PortMappingType,

    /// The configuration of the timing of UDP requests made to the gateway.
    pub timeout_config: TimeoutConfig,
}
impl PortMapping {
    /// Attempts to map a port on the gateway using PCP first and falling back to NAT-PMP.
    /// Will request to use the given external port if specified, otherwise it will let the gateway choose.
    /// If no lifetime is specified, the NAT-PMP recommended lifetime of two hours will be used.
    /// # Errors
    /// Returns a `MappingFailure` enum which decomposes into a `NatPmp(natpmp::Failure)` or a `Pcp(pcp::Failure)` depending on which failed.
    /// Will never return `Pcp(pcp::Failure::UnsupportedVersion(VersionCode::NatPmp))` because NAT-PMP will be used as a fallback in this case.
    /// If a different `Pcp(_)` error is returned, then *NAT-PMP is likely not supported* by the gateway and this call will not attempt it.
    /// If you want to still attempt NAT-PMP after PCP fails, you can call `natpmp::port_mapping(..)` directly.
    pub async fn new(
        gateway: GatewayAddress,
        client: IpAddr,
        protocol: InternetProtocol,
        internal_port: NonZeroU16,
        mapping_options: PortMappingOptions,
    ) -> Result<Self, MappingFailure> {
        // Try to use PCP first, as recommended by the RFC in the last paragraph of section 1.1 <https://www.rfc-editor.org/rfc/rfc6886#page-5>.
        match pcp::port_mapping(
            pcp::BaseMapRequest::new(gateway, client, protocol, internal_port),
            None,
            None,
            mapping_options,
        )
        .await
        {
            // If we succeed, return the mapping.
            Ok(m) => return Ok(m),

            // If the gateway does not support PCP, but is recommending NAT-PMP, then fall back silently.
            Err(pcp::Failure::UnsupportedVersion(VersionCode::NatPmp)) => {}

            // Otherwise, return the error.
            Err(e) => return Err(e.into()),
        }

        // Fall back to the older, possibly more widely supported, NAT-PMP.
        natpmp::port_mapping(gateway, protocol, internal_port, mapping_options)
            .await
            .map_err(std::convert::Into::into)
    }

    /// Attempts to renew this port mapping on the gateway, otherwise returns an error.
    /// # Errors
    /// Returns a `MappingFailure` enum which decomposes into a `NatPmp(natpmp::Failure)` or a `Pcp(pcp::Failure)`
    /// depending on which protocol was used to create the mapping.
    pub async fn renew(&mut self) -> Result<(), MappingFailure> {
        // The optional configuration values for the port mapping request.
        let options = PortMappingOptions {
            external_port: Some(self.external_port),
            lifetime_seconds: Some(self.lifetime()),
            timeout_config: Some(self.timeout_config),
        };

        // Attempt to renew the existing port mapping on the gateway.
        match self.mapping_type {
            PortMappingType::NatPmp => {
                *self =
                    natpmp::port_mapping(self.gateway, self.protocol, self.internal_port, options)
                        .await
                        .map_err(MappingFailure::from)?;
            }
            PortMappingType::Pcp {
                client,
                nonce,
                external_ip,
            } => {
                *self = pcp::port_mapping(
                    pcp::BaseMapRequest::new(
                        self.gateway,
                        client,
                        self.protocol,
                        self.internal_port,
                    ),
                    Some(nonce),
                    Some(external_ip),
                    options,
                )
                .await
                .map_err(MappingFailure::from)?;
            }
        }
        Ok(())
    }

    /// Attempts to safely delete this port mapping on the gateway, otherwise returns an error and the `PortMapping` back.
    /// # Errors
    /// Returns a `MappingFailure` enum which decomposes into `NatPmp(natpmp::Failure)` and `Pcp(pcp::Failure)`
    /// depending on which protocol was used to create the mapping.
    pub async fn try_drop(self) -> Result<(), (MappingFailure, Self)> {
        let gateway = self.gateway();
        let protocol = self.protocol();
        let internal_port = self.internal_port();
        let mapping_type = self.mapping_type();

        // Attempt to delete the port mapping on the gateway.
        match mapping_type {
            PortMappingType::NatPmp => natpmp::try_drop_mapping(
                self.gateway(),
                self.protocol(),
                Some(internal_port),
                Some(self.timeout_config),
            )
            .await
            .map_err(|e| (MappingFailure::from(e), self)),

            PortMappingType::Pcp { client, nonce, .. } => pcp::try_drop_mapping(
                gateway,
                client,
                nonce,
                pcp::DropMappingRange::Single {
                    internal_port,
                    protocol,
                },
                Some(self.timeout_config),
            )
            .await
            .map_err(|e| (MappingFailure::from(e), self)),
        }
    }

    /// The address of the gateway the mapping is registered with, along with an optional IPv6 scope (zone) id.
    #[must_use]
    pub fn gateway(&self) -> GatewayAddress {
        self.gateway
    }
    /// The IPv6 scope (zone) id toward the gateway, if the gateway is link-local.
    /// Only returns `Some(scope_id)` if the gateway address is IPv6 and a scope ID was provided, otherwise `None`.
    #[must_use]
    pub fn gateway_scope_id(&self) -> Option<u32> {
        if let GatewayAddress::IpV6(_, scope_id) = self.gateway {
            scope_id
        } else {
            None
        }
    }
    /// The protocol the mapping is for.
    #[must_use]
    pub fn protocol(&self) -> InternetProtocol {
        self.protocol
    }
    /// The internal/local port of the port mapping.
    #[must_use]
    pub fn internal_port(&self) -> NonZeroU16 {
        self.internal_port
    }
    /// The external port of the port mapping.
    #[must_use]
    pub fn external_port(&self) -> NonZeroU16 {
        self.external_port
    }
    /// The lifetime of the port mapping in seconds.
    #[must_use]
    pub fn lifetime(&self) -> u32 {
        self.lifetime_seconds
    }
    /// The datetime the port mapping is set to expire at, using this machine's clock.
    #[must_use]
    pub fn expiration(&self) -> std::time::Instant {
        self.expiration
    }
    /// The gateway epoch time when the port mapping was created.
    #[must_use]
    pub fn gateway_epoch(&self) -> u32 {
        self.gateway_epoch_seconds
    }
    /// The type of mapping protocol used, as well as any protocol specific parameters.
    #[must_use]
    pub fn mapping_type(&self) -> PortMappingType {
        self.mapping_type
    }
}

/// Private module for shared helper functions within the library.
mod helpers {
    use crate::{GatewayAddress, TimeoutConfig};
    use std::{net::IpAddr, time::Duration};
    use tokio::net::UdpSocket;

    /// Create a new UDP socket and "connect" it to the gateway socket address for NAT-PMP or PCP.
    /// `source` is the local address to send from; the OS chooses one when it is `None` or has
    /// a different IP version than the gateway address.
    /// # Errors
    /// Will return an error if we fail to bind to a local UDP socket or connect to the gateway address.
    pub async fn new_socket(
        gateway: GatewayAddress,
        source: Option<IpAddr>,
    ) -> Result<tokio::net::UdpSocket, std::io::Error> {
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

        // Create a new UDP with an IP protocol matching that of the gateway address.
        let socket = tokio::net::UdpSocket::bind(match (&gateway, source) {
            (GatewayAddress::IpV4(_), Some(IpAddr::V4(source))) => {
                SocketAddr::V4(SocketAddrV4::new(source, 0))
            }
            (GatewayAddress::IpV6(_, scope_id), Some(IpAddr::V6(source))) => {
                SocketAddr::V6(SocketAddrV6::new(source, 0, 0, scope_id.unwrap_or(0)))
            }
            (GatewayAddress::IpV4(_), _) => {
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
            }
            (GatewayAddress::IpV6(_, _), _) => {
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
            }
        })
        .await?;
        let destination = match gateway {
            GatewayAddress::IpV4(v4) => SocketAddr::V4(SocketAddrV4::new(v4, crate::GATEWAY_PORT)),
            GatewayAddress::IpV6(v6, scope_id) => SocketAddr::V6(SocketAddrV6::new(
                v6,
                crate::GATEWAY_PORT,
                0,
                scope_id.unwrap_or(0),
            )),
        };
        socket.connect(destination).await?;

        Ok(socket)
    }

    pub enum RequestSendError {
        Socket(std::io::Error),
        Timeout,
    }

    /// Send a request and wait for a response, retrying on timeout up to `max_retries` times.
    /// Allow for a custom fuzzing function to be applied to the timeout after each retry. This is to
    /// avoid synchronization issues, but `std::convert::identity` can be used as a no-op.
    /// `fuzz_timeout` is given the timeout to be used for the next request, and can be modified in
    /// place if necessary.
    /// # Returns
    /// On success, will return the number of bytes read from the response into `recv_buf`.
    /// # Errors
    /// Will return a `Socket(..)` error if we:
    /// * Failed to send data on the socket
    /// * Failed to receive data on the socket
    ///
    /// Otherwise, will return a `Timeout` error if the gateway could not be reached after all retries.
    pub async fn try_send_until_response<B, F>(
        timeout_config: TimeoutConfig,
        socket: &UdpSocket,
        send_bytes: &[u8],
        recv_buf: &mut B,
        fuzz_timeout: F,
    ) -> Result<usize, RequestSendError>
    where
        B: bytes::BufMut,
        F: Fn(Duration) -> Duration,
    {
        // Internal helper to try sending and receiving packets; will springboard errors back to the caller.
        async fn send_and_recv<B: bytes::BufMut>(
            socket: &UdpSocket,
            send_bytes: &[u8],
            recv_buf: &mut B,
            timeout: Duration,
        ) -> Result<usize, RequestSendError> {
            socket
                .send(send_bytes)
                .await
                .map_err(RequestSendError::Socket)?;

            tokio::time::timeout(timeout, socket.recv_buf(recv_buf))
                .await
                .map_err(|_| RequestSendError::Timeout)?
                .map_err(RequestSendError::Socket)
        }

        // Use the specified initial timeout and double it on each successive failure, with optional fuzzing.
        // NOTE: Technically, `fuzz_timeout` fuzzes [0.95-1.05] of the initial timeout in PCP, whereas the RFC recommends [0.9-1.1].
        //       However, the approach used allows the types to stay as positive `Duration`s while meeting the max-timeout requirements.
        let mut wait = fuzz_timeout(timeout_config.initial_timeout);
        let mut retries = 0;
        let max_retries = timeout_config.max_retries;
        loop {
            match send_and_recv(socket, send_bytes, recv_buf, wait).await {
                // Return the number of bytes read from the response.
                Ok(n) => return Ok(n),

                // Retry on timeout up to `max_retries` times.
                Err(RequestSendError::Timeout) => {
                    if retries >= max_retries {
                        return Err(RequestSendError::Timeout);
                    }
                    retries += 1;

                    // Both NAT-PMP and PCP have a base scaling of doubling the timeout each retry.
                    wait += wait;

                    // Limit the timeout to the configured maximum.
                    // This was added with the PCP RFC, but is supported here for both protocols.
                    if let Some(max) = timeout_config.max_retry_timeout {
                        if wait > max {
                            wait = max;
                        }
                    }

                    // PCP specifies that fuzzing be done after applying the maximum timeout, to avoid synchronization issues.
                    wait = fuzz_timeout(wait);

                    // Optionally log retry attempts to tracing.
                    #[cfg(feature = "tracing")]
                    tracing::info!("Starting retry {retries}/{max_retries} with timeout {wait:?}");
                }

                // Any other error is returned immediately.
                Err(e) => return Err(e),
            }
        }
    }
}

/// Errors that occur during the respective port mapping protocols.
#[derive(Debug, thiserror::Error)]
pub enum MappingFailure {
    #[error("NAT-PMP({0})")]
    NatPmp(#[from] natpmp::Failure),

    #[error("PCP({0})")]
    Pcp(#[from] pcp::Failure),
}
