//! Bounded destination allowlists for provider connection attempts.
//!
//! This module approves concrete socket addresses only. Callers must connect to
//! the returned addresses directly and must not resolve the hostname again.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};

use cm_core::{
    AuthorizedDestination, ConnectionKind, DestinationError, SessionDestinationAuthorizer,
};
use serde::Deserialize;
use thiserror::Error;
use url::Host;

pub const MAX_CIDRS_PER_PROTOCOL: usize = 128;
pub const MAX_DNS_NAMES_PER_PROTOCOL: usize = 256;
pub const MAX_PORTS_PER_PROTOCOL: usize = 128;
pub const MAX_DNS_ANSWERS: usize = 16;
const MAX_RESOLVER_READS: usize = MAX_DNS_ANSWERS + 1;
const RESOLVER_WORKERS: usize = 2;
const RESOLVER_QUEUE_CAPACITY: usize = 8;
const RESOLVER_IN_FLIGHT_CAPACITY: usize = RESOLVER_WORKERS + RESOLVER_QUEUE_CAPACITY;
const RESOLVER_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum DestinationPolicyError {
    #[error("destination policy is invalid")]
    Invalid,
    #[error("destination is not permitted")]
    Denied,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawDestinationPolicy {
    pub ssh: RawProtocolPolicy,
    pub telnet: RawProtocolPolicy,
    pub rdp: RawRdpPolicy,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawProtocolPolicy {
    pub cidrs: Vec<String>,
    pub dns_names: Vec<String>,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRdpPolicy {
    pub cidrs: Vec<String>,
    pub dns_names: Vec<String>,
    pub ports: Vec<u16>,
    #[serde(default)]
    pub allow_redirects: bool,
}

#[derive(Debug, Clone)]
pub struct DestinationPolicy {
    pub ssh: ProtocolPolicy,
    pub telnet: ProtocolPolicy,
    pub rdp: RdpPolicy,
}

#[derive(Debug, Clone)]
pub struct ProtocolPolicy {
    cidrs: Vec<Cidr>,
    dns_names: HashSet<String>,
    ports: HashSet<u16>,
}

#[derive(Debug, Clone)]
pub struct RdpPolicy {
    protocol: ProtocolPolicy,
    pub allow_redirects: bool,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl DestinationPolicy {
    pub fn parse(raw: RawDestinationPolicy) -> Result<Self, DestinationPolicyError> {
        Ok(Self {
            ssh: ProtocolPolicy::parse(raw.ssh)?,
            telnet: ProtocolPolicy::parse(raw.telnet)?,
            rdp: RdpPolicy {
                protocol: ProtocolPolicy::parse(RawProtocolPolicy {
                    cidrs: raw.rdp.cidrs,
                    dns_names: raw.rdp.dns_names,
                    ports: raw.rdp.ports,
                })?,
                allow_redirects: raw.rdp.allow_redirects,
            },
        })
    }

    /// Resolve and authorize a destination, preserving resolver order while
    /// removing duplicate socket addresses. A literal host ignores `answers`.
    pub fn authorize(
        &self,
        protocol: DestinationProtocol,
        host: &str,
        port: u16,
        answers: &[IpAddr],
    ) -> Result<Vec<SocketAddr>, DestinationPolicyError> {
        match protocol {
            DestinationProtocol::Ssh => self.ssh.authorize(host, port, answers),
            DestinationProtocol::Telnet => self.telnet.authorize(host, port, answers),
            DestinationProtocol::Rdp => self.rdp.protocol.authorize(host, port, answers),
        }
    }

    pub fn rdp_redirects_allowed(&self) -> bool {
        self.rdp.allow_redirects
    }

    fn permits_dns_query(&self, protocol: DestinationProtocol, host: &str, port: u16) -> bool {
        let policy = match protocol {
            DestinationProtocol::Ssh => &self.ssh,
            DestinationProtocol::Telnet => &self.telnet,
            DestinationProtocol::Rdp => &self.rdp.protocol,
        };
        policy.ports.contains(&port) && policy.dns_names.contains(host)
    }
}

/// Fixed-capacity, process-local system DNS worker pool.
///
/// The admission credit stays in the job until the underlying resolver call
/// actually returns, even if its caller has already timed out. This prevents
/// abandoned lookups from creating unbounded replacement work.
struct BoundedDnsResolver {
    sender: SyncSender<DnsJob>,
    credits: Arc<ResolverCredits>,
    timeout: Duration,
}

struct ResolverCredits {
    in_flight: AtomicUsize,
}

struct ResolverCredit(Arc<ResolverCredits>);

struct DnsJob {
    host: String,
    port: u16,
    deadline: Instant,
    result: SyncSender<Result<Vec<IpAddr>, DestinationError>>,
    _credit: ResolverCredit,
}

trait HostResolver: Send + Sync + 'static {
    fn lookup(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, DestinationError>;
}

struct SystemHostResolver;

/// Gateway implementation of the Core destination-authorization port.
///
/// It validates resolved addresses against the configured allowlist and hands
/// the provider only a concrete, bounded set of sockets.
pub struct PolicySessionDestinationAuthorizer {
    policy: DestinationPolicy,
    resolver: BoundedDnsResolver,
}

impl std::fmt::Debug for PolicySessionDestinationAuthorizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicySessionDestinationAuthorizer")
            .finish_non_exhaustive()
    }
}

impl PolicySessionDestinationAuthorizer {
    pub fn new(policy: DestinationPolicy) -> Result<Self, DestinationError> {
        let resolver =
            BoundedDnsResolver::new(Arc::new(SystemHostResolver), RESOLVER_REQUEST_TIMEOUT)?;
        Ok(Self { policy, resolver })
    }

    #[cfg(test)]
    fn with_resolver(
        policy: DestinationPolicy,
        resolver: Arc<dyn HostResolver>,
        timeout: Duration,
    ) -> Result<Self, DestinationError> {
        Ok(Self {
            policy,
            resolver: BoundedDnsResolver::new(resolver, timeout)?,
        })
    }
}

impl SessionDestinationAuthorizer for PolicySessionDestinationAuthorizer {
    fn resolve(
        &self,
        protocol: ConnectionKind,
        host: &str,
        port: u16,
    ) -> Result<AuthorizedDestination, DestinationError> {
        let (normalized_host, literal) = normalized_destination_host(host)?;
        let policy_protocol = match protocol {
            ConnectionKind::Ssh => DestinationProtocol::Ssh,
            ConnectionKind::Telnet => DestinationProtocol::Telnet,
            ConnectionKind::Rdp => DestinationProtocol::Rdp,
            ConnectionKind::LocalTerminal => return Err(DestinationError::Denied),
        };
        let addresses = if literal.is_some() {
            self.policy
                .authorize(policy_protocol, &normalized_host, port, &[])
        } else {
            if !self
                .policy
                .permits_dns_query(policy_protocol, &normalized_host, port)
            {
                return Err(DestinationError::Denied);
            }
            let answers = self.resolver.lookup(&normalized_host, port)?;
            self.policy
                .authorize(policy_protocol, &normalized_host, port, &answers)
        }
        .map_err(map_policy_error)?;
        AuthorizedDestination::new(normalized_host, addresses.into_boxed_slice())
    }
}

impl BoundedDnsResolver {
    fn new(resolver: Arc<dyn HostResolver>, timeout: Duration) -> Result<Self, DestinationError> {
        let (sender, receiver) = mpsc::sync_channel(RESOLVER_QUEUE_CAPACITY);
        let receiver = Arc::new(Mutex::new(receiver));
        for index in 0..RESOLVER_WORKERS {
            let receiver = Arc::clone(&receiver);
            let resolver = Arc::clone(&resolver);
            thread::Builder::new()
                .name(format!("conman-destination-resolver-{index}"))
                .spawn(move || resolver_worker(receiver, resolver))
                .map_err(|_| DestinationError::ResourceLimit)?;
        }
        Ok(Self {
            sender,
            credits: Arc::new(ResolverCredits {
                in_flight: AtomicUsize::new(0),
            }),
            timeout,
        })
    }

    fn lookup(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, DestinationError> {
        let credit = self
            .credits
            .try_acquire()
            .ok_or(DestinationError::ResourceLimit)?;
        let deadline = Instant::now() + self.timeout;
        let (result, receive) = mpsc::sync_channel(1);
        let job = DnsJob {
            host: host.to_owned(),
            port,
            deadline,
            result,
            _credit: credit,
        };
        match self.sender.try_send(job) {
            Ok(()) => {}
            Err(TrySendError::Full(_job)) | Err(TrySendError::Disconnected(_job)) => {
                return Err(DestinationError::ResourceLimit);
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        match receive.recv_timeout(remaining) {
            Ok(result) if Instant::now() < deadline => result,
            Ok(_) => Err(DestinationError::Timeout),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(DestinationError::Timeout),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(DestinationError::ResourceLimit),
        }
    }

    #[cfg(test)]
    fn in_flight(&self) -> usize {
        self.credits.in_flight.load(Ordering::Acquire)
    }
}

impl ResolverCredits {
    fn try_acquire(self: &Arc<Self>) -> Option<ResolverCredit> {
        let mut current = self.in_flight.load(Ordering::Relaxed);
        loop {
            if current >= RESOLVER_IN_FLIGHT_CAPACITY {
                return None;
            }
            match self.in_flight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(ResolverCredit(Arc::clone(self))),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ResolverCredit {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

fn resolver_worker(receiver: Arc<Mutex<Receiver<DnsJob>>>, resolver: Arc<dyn HostResolver>) {
    loop {
        let next = receiver
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .recv();
        let Ok(job) = next else {
            break;
        };
        if Instant::now() >= job.deadline {
            let _ = job.result.try_send(Err(DestinationError::Timeout));
            continue;
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            resolver.lookup(&job.host, job.port)
        }))
        .unwrap_or(Err(DestinationError::Denied))
        .and_then(|addresses| {
            if addresses.is_empty() {
                Err(DestinationError::Denied)
            } else if addresses.len() > MAX_DNS_ANSWERS {
                Err(DestinationError::ResourceLimit)
            } else {
                Ok(addresses)
            }
        });
        let result = if Instant::now() >= job.deadline {
            Err(DestinationError::Timeout)
        } else {
            result
        };
        let _ = job.result.try_send(result);
    }
}

impl HostResolver for SystemHostResolver {
    fn lookup(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, DestinationError> {
        use std::net::ToSocketAddrs;
        let mut answers = Vec::with_capacity(MAX_RESOLVER_READS);
        let mut resolved = (host, port)
            .to_socket_addrs()
            .map_err(|_| DestinationError::Denied)?;
        for _ in 0..MAX_RESOLVER_READS {
            let Some(address) = resolved.next() else {
                break;
            };
            answers.push(address.ip());
        }
        if answers.len() > MAX_DNS_ANSWERS {
            return Err(DestinationError::ResourceLimit);
        }
        if answers.is_empty() {
            return Err(DestinationError::Denied);
        }
        Ok(answers)
    }
}

fn normalized_destination_host(host: &str) -> Result<(String, Option<IpAddr>), DestinationError> {
    if let Some(ip) = parse_literal(host).map_err(map_policy_error)? {
        return Ok((ip.to_string(), Some(ip)));
    }
    let name = canonical_dns_name(host).map_err(map_policy_error)?;
    Ok((name, None))
}

fn map_policy_error(_error: DestinationPolicyError) -> DestinationError {
    DestinationError::Denied
}

#[cfg(test)]
mod authorizer_tests {
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::{
            Arc, Condvar, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };

    use cm_core::{ConnectionKind, DestinationError, SessionDestinationAuthorizer};

    use super::{
        DestinationPolicy, HostResolver, PolicySessionDestinationAuthorizer, RawDestinationPolicy,
        RawProtocolPolicy, RawRdpPolicy,
    };

    struct FixedResolver {
        answers: Vec<IpAddr>,
        calls: AtomicUsize,
    }

    impl FixedResolver {
        fn new(answers: Vec<IpAddr>) -> Self {
            Self {
                answers,
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl HostResolver for FixedResolver {
        fn lookup(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, DestinationError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.answers.clone())
        }
    }

    fn policy(cidrs: &[&str], names: &[&str], ports: &[u16]) -> DestinationPolicy {
        let raw_protocol = || RawProtocolPolicy {
            cidrs: cidrs.iter().map(|value| (*value).to_owned()).collect(),
            dns_names: names.iter().map(|value| (*value).to_owned()).collect(),
            ports: ports.to_vec(),
        };
        DestinationPolicy::parse(RawDestinationPolicy {
            ssh: raw_protocol(),
            telnet: raw_protocol(),
            rdp: RawRdpPolicy {
                cidrs: cidrs.iter().map(|value| (*value).to_owned()).collect(),
                dns_names: names.iter().map(|value| (*value).to_owned()).collect(),
                ports: ports.to_vec(),
                allow_redirects: false,
            },
        })
        .expect("valid policy")
    }

    fn address(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    fn test_authorizer(
        policy: DestinationPolicy,
        resolver: Arc<dyn HostResolver>,
        timeout: Duration,
    ) -> PolicySessionDestinationAuthorizer {
        PolicySessionDestinationAuthorizer::with_resolver(policy, resolver, timeout)
            .expect("spawn bounded resolver")
    }

    #[test]
    fn literal_host_bypasses_dns_and_returns_the_exact_approved_socket() {
        let resolver = Arc::new(FixedResolver::new(vec!["203.0.113.9".parse().unwrap()]));
        let authorizer = test_authorizer(
            policy(&["192.0.2.0/24"], &[], &[22]),
            resolver.clone(),
            Duration::from_secs(1),
        );
        let authorized = authorizer
            .resolve(ConnectionKind::Ssh, "192.0.2.8", 22)
            .expect("literal within policy");
        assert_eq!(authorized.normalized_host(), "192.0.2.8");
        assert_eq!(authorized.addresses(), &["192.0.2.8:22".parse().unwrap()]);
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn successful_dns_authorization_preserves_exact_unique_socket_order() {
        let resolver = Arc::new(FixedResolver::new(vec![address(8), address(9), address(8)]));
        let authorizer = test_authorizer(
            policy(&["192.0.2.0/24"], &["host.example"], &[22]),
            resolver.clone(),
            Duration::from_secs(1),
        );
        let authorized = authorizer
            .resolve(ConnectionKind::Ssh, "host.example", 22)
            .expect("allowlisted DNS answers");
        assert_eq!(authorized.normalized_host(), "host.example");
        assert_eq!(
            authorized.addresses(),
            &[
                "192.0.2.8:22".parse().unwrap(),
                "192.0.2.9:22".parse().unwrap()
            ]
        );
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn resolver_rejects_every_answer_if_any_answer_is_outside_policy() {
        let resolver = Arc::new(FixedResolver::new(vec![
            "192.0.2.8".parse().unwrap(),
            "203.0.113.8".parse().unwrap(),
        ]));
        let authorizer = test_authorizer(
            policy(&["192.0.2.0/24"], &["host.example"], &[22]),
            resolver.clone(),
            Duration::from_secs(1),
        );
        assert_eq!(
            authorizer.resolve(ConnectionKind::Ssh, "host.example", 22),
            Err(DestinationError::Denied)
        );
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn policy_denies_unlisted_hostname_or_port_before_issuing_dns() {
        let resolver = Arc::new(FixedResolver::new(vec![address(8)]));
        let authorizer = test_authorizer(
            policy(&["192.0.2.0/24"], &["host.example"], &[22]),
            resolver.clone(),
            Duration::from_secs(1),
        );
        assert_eq!(
            authorizer.resolve(ConnectionKind::Ssh, "other.example", 22),
            Err(DestinationError::Denied)
        );
        assert_eq!(
            authorizer.resolve(ConnectionKind::Ssh, "host.example", 23),
            Err(DestinationError::Denied)
        );
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn resolver_rejects_seventeenth_answer_without_truncating_to_sixteen() {
        let resolver = Arc::new(FixedResolver::new((1..=17).map(address).collect()));
        let authorizer = test_authorizer(
            policy(&["192.0.2.0/24"], &["host.example"], &[22]),
            resolver,
            Duration::from_secs(1),
        );
        assert_eq!(
            authorizer.resolve(ConnectionKind::Ssh, "host.example", 22),
            Err(DestinationError::ResourceLimit)
        );
    }

    struct BlockingResolver {
        state: Mutex<(usize, bool)>,
        changed: Condvar,
    }

    impl BlockingResolver {
        fn new() -> Self {
            Self {
                state: Mutex::new((0, false)),
                changed: Condvar::new(),
            }
        }

        fn wait_for_workers(&self, expected: usize) {
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut state = self.state.lock().expect("resolver test mutex");
            while state.0 < expected {
                let remaining = deadline.saturating_duration_since(Instant::now());
                assert!(!remaining.is_zero(), "workers did not enter resolver");
                let (next, result) = self
                    .changed
                    .wait_timeout(state, remaining)
                    .expect("resolver test condition");
                state = next;
                assert!(!result.timed_out() || state.0 >= expected);
            }
        }

        fn release(&self) {
            let mut state = self.state.lock().expect("resolver test mutex");
            state.1 = true;
            self.changed.notify_all();
        }
    }

    impl HostResolver for BlockingResolver {
        fn lookup(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, DestinationError> {
            let mut state = self.state.lock().expect("resolver test mutex");
            state.0 += 1;
            self.changed.notify_all();
            while !state.1 {
                state = self.changed.wait(state).expect("resolver release");
            }
            Ok(vec![address(8)])
        }
    }

    #[test]
    fn timed_out_jobs_keep_all_worker_and_queue_credits_until_lookup_returns() {
        let resolver = Arc::new(BlockingResolver::new());
        let authorizer = Arc::new(test_authorizer(
            policy(&["192.0.2.0/24"], &["host.example"], &[22]),
            resolver.clone(),
            // Use generous timeout so freshly spawned worker threads do not
            // expire queued jobs before entering `lookup()` under CI load.
            Duration::from_millis(500),
        ));
        let workers: Vec<_> = (0..2)
            .map(|_| {
                let authorizer = Arc::clone(&authorizer);
                thread::spawn(move || authorizer.resolve(ConnectionKind::Ssh, "host.example", 22))
            })
            .collect();
        resolver.wait_for_workers(2);
        for worker in workers {
            assert_eq!(worker.join().unwrap(), Err(DestinationError::Timeout));
        }
        assert_eq!(authorizer.resolver.in_flight(), 2);

        let queued: Vec<_> = (0..8)
            .map(|_| {
                let authorizer = Arc::clone(&authorizer);
                thread::spawn(move || authorizer.resolve(ConnectionKind::Ssh, "host.example", 22))
            })
            .collect();
        let queue_deadline = Instant::now() + Duration::from_secs(10);
        while authorizer.resolver.in_flight() < 10 && Instant::now() < queue_deadline {
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(authorizer.resolver.in_flight(), 10);
        assert_eq!(
            authorizer.resolve(ConnectionKind::Ssh, "host.example", 22),
            Err(DestinationError::ResourceLimit)
        );
        for waiter in queued {
            assert_eq!(waiter.join().unwrap(), Err(DestinationError::Timeout));
        }
        assert_eq!(authorizer.resolver.in_flight(), 10);

        resolver.release();
        let deadline = Instant::now() + Duration::from_secs(10);
        while authorizer.resolver.in_flight() != 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(authorizer.resolver.in_flight(), 0);
        let calls = resolver.state.lock().expect("resolver test mutex").0;
        assert_eq!(calls, 2, "expired queued lookups must be skipped");
    }

    #[test]
    fn resolver_worker_discards_lookup_that_finishes_after_absolute_deadline() {
        let resolver = Arc::new(BlockingResolver::new());
        let (result, receive) = std::sync::mpsc::sync_channel(1);
        let credits = Arc::new(super::ResolverCredits {
            in_flight: std::sync::atomic::AtomicUsize::new(1),
        });
        let deadline = Instant::now() + Duration::from_millis(500);
        let job = super::DnsJob {
            host: "host.example".to_owned(),
            port: 22,
            deadline,
            result,
            _credit: super::ResolverCredit(credits.clone()),
        };
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let receiver = Arc::new(Mutex::new(receiver));
        let worker_resolver: Arc<dyn HostResolver> = resolver.clone();
        let worker = thread::spawn(move || super::resolver_worker(receiver, worker_resolver));
        sender.send(job).unwrap();
        resolver.wait_for_workers(1);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if !remaining.is_zero() {
            thread::sleep(remaining + Duration::from_millis(5));
        }
        resolver.release();
        assert_eq!(
            receive.recv_timeout(Duration::from_secs(10)).unwrap(),
            Err(DestinationError::Timeout)
        );
        drop(sender);
        worker.join().unwrap();
        assert_eq!(credits.in_flight.load(Ordering::Acquire), 0);
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum DestinationProtocol {
    Ssh,
    Telnet,
    Rdp,
}

impl ProtocolPolicy {
    fn parse(raw: RawProtocolPolicy) -> Result<Self, DestinationPolicyError> {
        if raw.cidrs.len() > MAX_CIDRS_PER_PROTOCOL
            || raw.dns_names.len() > MAX_DNS_NAMES_PER_PROTOCOL
            || raw.ports.len() > MAX_PORTS_PER_PROTOCOL
            || raw.ports.contains(&0)
        {
            return Err(DestinationPolicyError::Invalid);
        }
        let mut cidrs = Vec::with_capacity(raw.cidrs.len());
        for text in raw.cidrs {
            let cidr = Cidr::parse(&text)?;
            if cidrs.contains(&cidr) {
                return Err(DestinationPolicyError::Invalid);
            }
            cidrs.push(cidr);
        }
        let mut dns_names = HashSet::with_capacity(raw.dns_names.len());
        for name in raw.dns_names {
            let canonical = canonical_dns_name(&name)?;
            if !dns_names.insert(canonical) {
                return Err(DestinationPolicyError::Invalid);
            }
        }
        let port_count = raw.ports.len();
        let ports: HashSet<_> = raw.ports.into_iter().collect();
        if ports.len() != port_count {
            return Err(DestinationPolicyError::Invalid);
        }
        Ok(Self {
            cidrs,
            dns_names,
            ports,
        })
    }

    fn authorize(
        &self,
        host: &str,
        port: u16,
        answers: &[IpAddr],
    ) -> Result<Vec<SocketAddr>, DestinationPolicyError> {
        if port == 0 || !self.ports.contains(&port) {
            return Err(DestinationPolicyError::Denied);
        }
        let literal = parse_literal(host)?;
        let addresses = if let Some(ip) = literal {
            vec![normalize_ip(ip)]
        } else {
            let name = canonical_dns_name(host).map_err(|_| DestinationPolicyError::Denied)?;
            if !self.dns_names.contains(&name)
                || answers.is_empty()
                || answers.len() > MAX_DNS_ANSWERS
            {
                return Err(DestinationPolicyError::Denied);
            }
            answers.iter().copied().map(normalize_ip).collect()
        };

        let mut result = Vec::with_capacity(addresses.len());
        let mut seen = HashSet::with_capacity(addresses.len());
        for ip in addresses {
            if !self.address_allowed(ip) {
                return Err(DestinationPolicyError::Denied);
            }
            let addr = SocketAddr::new(ip, port);
            if seen.insert(addr) {
                result.push(addr);
            }
        }
        if result.is_empty() {
            return Err(DestinationPolicyError::Denied);
        }
        Ok(result)
    }

    fn address_allowed(&self, ip: IpAddr) -> bool {
        if ip.is_multicast() || ip == IpAddr::V4(Ipv4Addr::BROADCAST) {
            return false;
        }
        let special = special_range(ip);
        self.cidrs.iter().any(|cidr| {
            if !cidr.contains(ip) {
                return false;
            }
            match special {
                Some(range) => cidr.is_subset_of(range),
                None => true,
            }
        })
    }
}

impl Cidr {
    fn parse(text: &str) -> Result<Self, DestinationPolicyError> {
        let (address, prefix) = text
            .split_once('/')
            .ok_or(DestinationPolicyError::Invalid)?;
        if address.contains('/') || prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(DestinationPolicyError::Invalid);
        }
        let ip = IpAddr::from_str(address).map_err(|_| DestinationPolicyError::Invalid)?;
        let parsed_prefix: u8 = prefix
            .parse()
            .map_err(|_| DestinationPolicyError::Invalid)?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if parsed_prefix > max || !is_network_address(ip, parsed_prefix) {
            return Err(DestinationPolicyError::Invalid);
        }
        Ok(Self {
            network: ip,
            prefix: parsed_prefix,
        })
    }

    fn contains(self, candidate: IpAddr) -> bool {
        match (self.network, candidate) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                let mask = mask_v4(self.prefix);
                u32::from(network) & mask == u32::from(candidate) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                let mask = mask_v6(self.prefix);
                u128::from(network) & mask == u128::from(candidate) & mask
            }
            _ => false,
        }
    }

    fn is_subset_of(self, range: Cidr) -> bool {
        self.prefix >= range.prefix && range.contains(self.network)
    }
}

fn canonical_dns_name(value: &str) -> Result<String, DestinationPolicyError> {
    if value.is_empty() || value.len() > 253 || value.ends_with('.') || value.contains('*') {
        return Err(DestinationPolicyError::Invalid);
    }
    let Host::Domain(domain) = Host::parse(value).map_err(|_| DestinationPolicyError::Invalid)?
    else {
        return Err(DestinationPolicyError::Invalid);
    };
    if domain != value
        || !domain.is_ascii()
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(DestinationPolicyError::Invalid);
    }
    Ok(domain.to_owned())
}

fn parse_literal(value: &str) -> Result<Option<IpAddr>, DestinationPolicyError> {
    if let Ok(ip) = value.parse::<IpAddr>() {
        if let IpAddr::V4(v4) = ip
            && v4.to_string() != value
        {
            return Err(DestinationPolicyError::Denied);
        }
        return Ok(Some(ip));
    }
    if value.parse::<u32>().is_ok() || value.parse::<u128>().is_ok() {
        return Err(DestinationPolicyError::Denied);
    }
    Ok(None)
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

fn special_range(ip: IpAddr) -> Option<Cidr> {
    match ip {
        IpAddr::V4(v4) if v4.is_unspecified() => Some(cidr(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32)),
        IpAddr::V4(v4) if v4.is_loopback() => {
            Some(cidr(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8))
        }
        IpAddr::V4(v4) if v4.is_link_local() => {
            Some(cidr(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16))
        }
        IpAddr::V6(v6) if v6.is_unspecified() => Some(cidr(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 128)),
        IpAddr::V6(v6) if v6.is_loopback() => Some(cidr(IpAddr::V6(Ipv6Addr::LOCALHOST), 128)),
        IpAddr::V6(v6) if v6.is_unicast_link_local() => {
            Some(cidr(IpAddr::V6("fe80::".parse().expect("constant")), 10))
        }
        _ => None,
    }
}

fn cidr(network: IpAddr, prefix: u8) -> Cidr {
    Cidr { network, prefix }
}

fn is_network_address(ip: IpAddr, prefix: u8) -> bool {
    match ip {
        IpAddr::V4(v4) => u32::from(v4) & mask_v4(prefix) == u32::from(v4),
        IpAddr::V6(v6) => u128::from(v6) & mask_v6(prefix) == u128::from(v6),
    }
}

fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}
fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protocol(cidrs: &[&str], names: &[&str], ports: &[u16]) -> ProtocolPolicy {
        ProtocolPolicy::parse(RawProtocolPolicy {
            cidrs: cidrs.iter().map(|value| (*value).to_owned()).collect(),
            dns_names: names.iter().map(|value| (*value).to_owned()).collect(),
            ports: ports.to_vec(),
        })
        .expect("valid policy")
    }

    #[test]
    fn validates_cidr_network_bits_ranges_limits_and_duplicates() {
        for invalid in [
            "10.0.0.1/24",
            "10.0.0.0/33",
            "2001:db8::/129",
            "10.0.0.0",
            "010.0.0.0/8",
        ] {
            let result = ProtocolPolicy::parse(RawProtocolPolicy {
                cidrs: vec![invalid.to_owned()],
                dns_names: vec![],
                ports: vec![22],
            });
            assert!(result.is_err(), "accepted {invalid}");
        }
        assert!(
            ProtocolPolicy::parse(RawProtocolPolicy {
                cidrs: vec!["10.0.0.0/8".into(), "10.0.0.0/8".into()],
                dns_names: vec![],
                ports: vec![22],
            })
            .is_err()
        );
        assert!(
            ProtocolPolicy::parse(RawProtocolPolicy {
                cidrs: vec![],
                dns_names: vec![],
                ports: vec![0],
            })
            .is_err()
        );
    }

    #[test]
    fn validates_exact_canonical_idna_alabels_and_duplicates() {
        for invalid in [
            "Example.com",
            "bücher.example",
            "example.com.",
            "*.example.com",
            "a..example",
        ] {
            assert!(canonical_dns_name(invalid).is_err(), "accepted {invalid}");
        }
        assert_eq!(
            canonical_dns_name("xn--bcher-kva.example").unwrap(),
            "xn--bcher-kva.example"
        );
        assert!(
            ProtocolPolicy::parse(RawProtocolPolicy {
                cidrs: vec![],
                dns_names: vec!["host.example".into(), "host.example".into()],
                ports: vec![22],
            })
            .is_err()
        );
    }

    #[test]
    fn authorizes_only_all_resolved_addresses_and_keeps_order_without_duplicates() {
        let policy = protocol(&["192.0.2.0/24"], &["host.example"], &[22]);
        let addresses = policy
            .authorize(
                "host.example",
                22,
                &[
                    "192.0.2.3".parse().unwrap(),
                    "192.0.2.2".parse().unwrap(),
                    "192.0.2.3".parse().unwrap(),
                ],
            )
            .unwrap();
        assert_eq!(
            addresses,
            vec![
                "192.0.2.3:22".parse().unwrap(),
                "192.0.2.2:22".parse().unwrap()
            ]
        );
        assert_eq!(
            policy.authorize("host.example", 23, &["192.0.2.3".parse().unwrap()]),
            Err(DestinationPolicyError::Denied)
        );
        assert_eq!(
            policy.authorize(
                "host.example",
                22,
                &[
                    "192.0.2.3".parse().unwrap(),
                    "198.51.100.2".parse().unwrap(),
                ]
            ),
            Err(DestinationPolicyError::Denied)
        );
        assert!(
            policy
                .authorize("other.example", 22, &["192.0.2.3".parse().unwrap()])
                .is_err()
        );
        assert!(policy.authorize("host.example", 22, &[]).is_err());
        let too_many: Vec<_> = (0..=MAX_DNS_ANSWERS)
            .map(|n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n as u8)))
            .collect();
        assert!(policy.authorize("host.example", 22, &too_many).is_err());
    }

    #[test]
    fn literal_ignores_resolver_answers_and_ipv4_mapped_results_are_normalized() {
        let policy = protocol(&["192.0.2.0/24"], &["unused.example"], &[22]);
        assert_eq!(
            policy
                .authorize("192.0.2.4", 22, &["198.51.100.1".parse().unwrap()])
                .unwrap(),
            vec!["192.0.2.4:22".parse().unwrap()]
        );
        let mapped = "::ffff:192.0.2.5".parse().unwrap();
        assert_eq!(
            policy.authorize("unused.example", 22, &[mapped]).unwrap(),
            vec!["192.0.2.5:22".parse().unwrap()]
        );
        assert!(policy.authorize("192.000.002.004", 22, &[]).is_err());
        assert!(policy.authorize("3221225988", 22, &[]).is_err());
    }

    #[test]
    fn broad_cidrs_do_not_enable_special_or_multicast_destinations() {
        let broad = protocol(&["0.0.0.0/0", "::/0"], &[], &[3389]);
        for address in [
            "127.0.0.1",
            "169.254.2.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "::",
        ] {
            let result = broad.authorize(address, 3389, &[]);
            assert!(result.is_err(), "accepted special address {address}");
        }
        assert!(broad.authorize("255.255.255.254", 3389, &[]).is_ok());
        let scoped = protocol(&["127.0.0.0/8", "fe80::/10"], &[], &[3389]);
        assert!(scoped.authorize("127.0.0.1", 3389, &[]).is_ok());
        assert!(scoped.authorize("fe80::1", 3389, &[]).is_ok());
    }

    #[test]
    fn rdp_redirects_are_explicit_and_use_the_same_address_policy() {
        let policy = DestinationPolicy::parse(RawDestinationPolicy {
            ssh: RawProtocolPolicy {
                cidrs: vec![],
                dns_names: vec![],
                ports: vec![],
            },
            telnet: RawProtocolPolicy {
                cidrs: vec![],
                dns_names: vec![],
                ports: vec![],
            },
            rdp: RawRdpPolicy {
                cidrs: vec!["192.0.2.0/24".into()],
                dns_names: vec![],
                ports: vec![3389],
                allow_redirects: true,
            },
        })
        .unwrap();
        assert!(policy.rdp_redirects_allowed());
        assert!(
            policy
                .authorize(DestinationProtocol::Rdp, "192.0.2.4", 3389, &[])
                .is_ok()
        );
        assert!(
            policy
                .authorize(DestinationProtocol::Rdp, "192.0.3.4", 3389, &[])
                .is_err()
        );
    }
}
