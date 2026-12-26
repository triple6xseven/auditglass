//! Read-only local socket-table snapshots and optional correlation with
//! operator-supplied DNS observations. No packet capture, traffic decoding,
//! DNS queries, process lookup, remote-host probing, or persistent history.
//!
//! A row is OS socket metadata observed at sampling time, not evidence that
//! traffic flowed, a site was visited, or a connection began at that time.

use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
use serde::{
    Deserialize, Serialize,
    de::{Error as _, MapAccess, SeqAccess, Visitor, value::MapAccessDeserializer},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    marker::PhantomData,
    net::IpAddr,
    time::{SystemTime, UNIX_EPOCH},
};

pub const MAX_CONNECTION_ROWS: usize = 20_000;
pub const MAX_DNS_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_DNS_RECORDS: usize = 20_000;
pub const DNS_WINDOW_MS: u64 = 5 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectionSnapshot {
    pub observed_at_unix_ms: u64,
    pub rows: Vec<ConnectionRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ConnectionRow {
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: Option<String>,
    pub remote_port: Option<u16>,
    pub protocol: &'static str,
    pub state: Option<String>,
}

fn specified_ip(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !matches!(ip, IpAddr::V6(v6)
            if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_unspecified()))
}

fn row(info: ProtocolSocketInfo) -> ConnectionRow {
    match info {
        ProtocolSocketInfo::Tcp(tcp) => {
            let remote = tcp.state != TcpState::Listen
                && specified_ip(tcp.remote_addr)
                && tcp.remote_port != 0;
            ConnectionRow {
                local_ip: tcp.local_addr.to_string(),
                local_port: tcp.local_port,
                remote_ip: remote.then(|| tcp.remote_addr.to_string()),
                remote_port: remote.then_some(tcp.remote_port),
                protocol: "tcp",
                state: Some(tcp.state.to_string()),
            }
        }
        ProtocolSocketInfo::Udp(udp) => ConnectionRow {
            local_ip: udp.local_addr.to_string(),
            local_port: udp.local_port,
            remote_ip: None,
            remote_port: None,
            protocol: "udp",
            state: None,
        },
    }
}

fn collect_rows(
    entries: impl Iterator<Item = Result<ProtocolSocketInfo, &'static str>>,
) -> Result<Vec<ConnectionRow>, &'static str> {
    let mut rows = Vec::new();
    for entry in entries {
        if rows.len() == MAX_CONNECTION_ROWS {
            // Refuse rather than silently presenting a truncated table as
            // complete. No user-supplied address or OS error enters the error.
            return Err("local socket snapshot exceeds the row limit");
        }
        rows.push(row(entry?));
    }
    // Keep distinct OS rows even when their displayed metadata is identical.
    // Stable ordering is independent of OS enumeration order.
    rows.sort();
    Ok(rows)
}

fn unix_ms() -> Result<u64, &'static str> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| d.as_millis().try_into().ok())
        .ok_or("local clock cannot provide a Unix timestamp")
}

#[cfg(target_os = "linux")]
mod proc_tables {
    //! Secondary Linux adapter for environments where the diagnostic netlink
    //! API is unavailable but the standard local proc socket tables are
    //! readable. Fixed kernel paths only, never per-process /proc traversal.

    use super::*;
    use netstat2::{TcpSocketInfo, UdpSocketInfo};
    use std::{
        fs::File,
        io::{BufRead, BufReader, Read},
        net::{Ipv4Addr, Ipv6Addr},
    };

    const MAX_LINE_BYTES: usize = 4096;

    fn endpoint(value: &str, ipv6: bool) -> Option<(IpAddr, u16)> {
        let (address, port) = value.split_once(':')?;
        if address.len() != if ipv6 { 32 } else { 8 }
            || port.len() != 4
            || !address.bytes().all(|b| b.is_ascii_hexdigit())
            || !port.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        let port = u16::from_str_radix(port, 16).ok()?;
        // The kernel formats each native-endian u32 word as eight hex
        // digits. Convert words to their native bytes before constructing
        // network addresses; this also handles IPv6's four-word layout.
        let ip = if ipv6 {
            let mut bytes = [0; 16];
            for i in 0..4 {
                let word = u32::from_str_radix(&address[8 * i..8 * i + 8], 16).ok()?;
                bytes[4 * i..4 * i + 4].copy_from_slice(&word.to_ne_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        } else {
            let word = u32::from_str_radix(address, 16).ok()?;
            IpAddr::V4(Ipv4Addr::from(word.to_ne_bytes()))
        };
        Some((ip, port))
    }

    fn parse_row(line: &str, ipv6: bool, is_tcp: bool) -> Option<ProtocolSocketInfo> {
        let mut fields = line.split_ascii_whitespace();
        let index = fields.next()?.strip_suffix(':')?;
        if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let (local_addr, local_port) = endpoint(fields.next()?, ipv6)?;
        let remote = fields.next()?;
        let state = fields.next()?;
        // Ignore every later column, including user and inode information.
        // For UDP, even a present remote endpoint is intentionally omitted:
        // the desktop's shared contract is local-bind metadata only.
        if is_tcp {
            let (remote_addr, remote_port) = endpoint(remote, ipv6)?;
            if state.len() != 2 || !state.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            Some(ProtocolSocketInfo::Tcp(TcpSocketInfo {
                local_addr,
                local_port,
                remote_addr,
                remote_port,
                state: TcpState::from(u8::from_str_radix(state, 16).ok()?),
            }))
        } else {
            Some(ProtocolSocketInfo::Udp(UdpSocketInfo {
                local_addr,
                local_port,
            }))
        }
    }

    fn line(reader: &mut impl BufRead, buffer: &mut Vec<u8>) -> Result<bool, &'static str> {
        buffer.clear();
        let n = reader
            .take((MAX_LINE_BYTES + 1) as u64)
            .read_until(b'\n', buffer)
            .map_err(|_| "cannot read local proc socket table")?;
        if n == 0 {
            return Ok(false);
        }
        if n > MAX_LINE_BYTES || buffer.last() != Some(&b'\n') {
            return Err("invalid or oversized local proc socket row");
        }
        Ok(true)
    }

    fn table(
        mut reader: impl BufRead,
        ipv6: bool,
        is_tcp: bool,
        rows: &mut Vec<ConnectionRow>,
    ) -> Result<(), &'static str> {
        let mut buffer = Vec::with_capacity(256);
        if !line(&mut reader, &mut buffer)? {
            return Err("local proc socket table has no header");
        }
        let header =
            std::str::from_utf8(&buffer).map_err(|_| "invalid local proc socket table header")?;
        let mut fields = header.split_ascii_whitespace();
        if fields.next() != Some("sl")
            || fields.next() != Some("local_address")
            || !matches!(fields.next(), Some("rem_address" | "remote_address"))
            || fields.next() != Some("st")
        {
            return Err("unsupported local proc socket table layout");
        }
        while line(&mut reader, &mut buffer)? {
            if rows.len() == MAX_CONNECTION_ROWS {
                return Err("local socket snapshot exceeds the row limit");
            }
            let text =
                std::str::from_utf8(&buffer).map_err(|_| "invalid local proc socket row text")?;
            let socket = parse_row(text, ipv6, is_tcp).ok_or("invalid local proc socket row")?;
            rows.push(row(socket));
        }
        Ok(())
    }

    pub(super) fn snapshot_rows() -> Result<Vec<ConnectionRow>, &'static str> {
        let mut rows = Vec::new();
        for (path, ipv6, is_tcp) in [
            ("/proc/net/tcp", false, true),
            ("/proc/net/tcp6", true, true),
            ("/proc/net/udp", false, false),
            ("/proc/net/udp6", true, false),
        ] {
            let file = File::open(path).map_err(|_| "cannot open local proc socket table")?;
            table(BufReader::new(file), ipv6, is_tcp, &mut rows)?;
        }
        rows.sort();
        Ok(rows)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        const HEADER: &str = "sl local_address rem_address st tx_queue rx_queue\n";

        #[test]
        fn kernel_word_layout_ipv4_and_ipv6_and_local_bind_are_preserved() {
            let v4 = format!(
                "{:08X}:01BB",
                u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets())
            );
            let v6 = format!(
                "000000000000000000000000{:08X}:01BB",
                u32::from_ne_bytes([0, 0, 0, 1])
            );
            assert_eq!(
                endpoint(&v4, false),
                Some((Ipv4Addr::LOCALHOST.into(), 443))
            );
            assert_eq!(endpoint(&v6, true), Some((Ipv6Addr::LOCALHOST.into(), 443)));
            let input = format!("{HEADER}1: {v4} {v4} 0A IGNORE-METADATA\n");
            let mut rows = Vec::new();
            table(input.as_bytes(), false, true, &mut rows).unwrap();
            assert_eq!(rows[0].local_ip, "127.0.0.1");
            assert_eq!(rows[0].state.as_deref(), Some("LISTEN"));
            assert!(rows[0].remote_ip.is_none());
            rows.clear();
            table(input.as_bytes(), false, false, &mut rows).unwrap();
            assert_eq!(rows[0].protocol, "udp");
            assert!(rows[0].remote_ip.is_none() && rows[0].state.is_none());
        }

        #[test]
        fn kernel_adapter_rejects_malformed_and_oversized_lines() {
            let mut rows = Vec::new();
            for input in [
                String::new(),
                "unexpected header\n".into(),
                format!("{HEADER}bad-row\n"),
                format!("{HEADER}1: zzzzzzzz:01BB 0100007F:01BB 01\n"),
                format!("{HEADER}{}", "x".repeat(MAX_LINE_BYTES + 1)),
            ] {
                assert!(table(input.as_bytes(), false, true, &mut rows).is_err());
                assert!(rows.is_empty());
            }
        }
    }
}

/// Sample local IPv4/IPv6 TCP and UDP socket metadata. The timestamp marks
/// completion of the sample, not the creation time of any socket. UDP
/// exposes only its local bind in the selected OS adapter.
///
/// On Linux the PID-free netlink iterator avoids enumerating processes; if
/// that API is denied or unsupported, standard local proc socket tables are
/// an independent read-only adapter.
/// On Windows the IPv6-capable adapter retrieves OS socket tables that
/// include PID fields; those fields are ignored and never enter our rows.
/// The application bounds retained rows; OS/adapter table buffers (notably
/// Windows) are allocated inside the adapter and are not controlled here.
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub fn snapshot() -> Result<ConnectionSnapshot, &'static str> {
    let families = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let protocols = ProtocolFlags::TCP | ProtocolFlags::UDP;
    #[cfg(target_os = "linux")]
    let rows = match netstat2::iterate_sockets_info_without_pids(families, protocols) {
        Ok(sockets) => collect_rows(sockets.map(|entry| {
            entry
                .map(|info| info.protocol_socket_info)
                .map_err(|_| "cannot read local socket table")
        }))?,
        Err(netstat2::error::Error::OsError(error))
            if matches!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
            ) =>
        {
            proc_tables::snapshot_rows()?
        }
        Err(_) => return Err("cannot read local socket table"),
    };
    #[cfg(target_os = "windows")]
    let rows = collect_rows(
        netstat2::iterate_sockets_info(families, protocols)
            .map_err(|_| "cannot read local socket table")?
            .map(|entry| {
                entry
                    .map(|info| info.protocol_socket_info)
                    .map_err(|_| "cannot read local socket table")
            }),
    )?;
    Ok(ConnectionSnapshot {
        observed_at_unix_ms: unix_ms()?,
        rows,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn snapshot() -> Result<ConnectionSnapshot, &'static str> {
    Err("local socket snapshot is supported on Windows and Linux only")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DomainEvidence {
    pub remote_ip: String,
    pub candidates: Vec<String>,
    pub state: &'static str,
}

// Derived serde structs also accept positional arrays. Force named object
// form while retaining duplicate field detection in the underlying derive.
struct Object<T>(T);
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(ObjectVisitor(PhantomData))
    }
}

struct Records(Vec<Object<RawRecord>>);
impl<'de> Deserialize<'de> for Records {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct RecordsVisitor;
        impl<'de> Visitor<'de> for RecordsVisitor {
            type Value = Records;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded array of DNS observations")
            }
            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
                let mut records =
                    Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_DNS_RECORDS));
                while let Some(record) = seq.next_element()? {
                    if records.len() == MAX_DNS_RECORDS {
                        return Err(S::Error::custom("DNS observation count exceeds the limit"));
                    }
                    records.push(record);
                }
                Ok(Records(records))
            }
        }
        d.deserialize_seq(RecordsVisitor)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecord {
    ip: String,
    domain: String,
    observed_at_unix_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDns {
    schema: u32,
    records: Records,
}

fn canonical_ip(value: &str) -> Option<IpAddr> {
    let ip: IpAddr = value.parse().ok()?;
    (specified_ip(ip) && ip.to_string() == value).then_some(ip)
}

// Conservative DNS host-name syntax: at least two ASCII LDH labels,
// alphabetic final label (or an ASCII IDNA A-label), no URL, wildcard, or
// other text. Case and a single optional root dot are normalized.
fn canonical_domain(value: &str) -> Option<String> {
    let name = value.strip_suffix('.').unwrap_or(value);
    if name.len() > 253 || !name.is_ascii() {
        return None;
    }
    let (_, tld) = name.rsplit_once('.')?;
    if !(tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
        || tld
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"))
            && tld.len() > 4)
    {
        return None;
    }
    if !name.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

/// Correlate distinct, known TCP remote IPs from the supplied local sample
/// against the user's local DNS JSON. Candidates must be observed in the
/// inclusive five-minute window ending at that sample time. Future/stale
/// observations cannot contribute. Empty candidate sets are unknown; more
/// than one distinct name is ambiguous. Even a single candidate is only an
/// IP/name observation, not proof of a visited site or process attribution.
/// This function performs no DNS or network access.
pub fn correlate_dns(
    input: &str,
    snapshot: &ConnectionSnapshot,
) -> Result<Vec<DomainEvidence>, &'static str> {
    auditglass::scope::validate_artifact(input.as_bytes(), MAX_DNS_BYTES)?;
    if snapshot.rows.len() > MAX_CONNECTION_ROWS {
        return Err("local socket snapshot exceeds the row limit");
    }
    let Object(raw): Object<RawDns> =
        serde_json::from_str(input).map_err(|_| "invalid or oversized local DNS JSON")?;
    if raw.schema != 1 {
        return Err("unsupported local DNS schema");
    }
    let mut candidates: BTreeMap<IpAddr, BTreeSet<String>> = BTreeMap::new();
    for row in &snapshot.rows {
        if row.protocol != "tcp"
            || row.state.as_deref() == Some("LISTEN")
            || !row.remote_port.is_some_and(|port| port > 0)
        {
            continue;
        }
        if let Some(ip) = row.remote_ip.as_deref().and_then(canonical_ip) {
            candidates.entry(ip).or_default();
        }
    }
    let end = snapshot.observed_at_unix_ms;
    let start = end.saturating_sub(DNS_WINDOW_MS);
    for Object(record) in raw.records.0 {
        // Validate the whole import, not only the records that happen to
        // match this sample. An invalid observation does not become evidence.
        let ip = canonical_ip(&record.ip).ok_or("invalid or noncanonical DNS observation IP")?;
        let domain = canonical_domain(&record.domain).ok_or("invalid DNS observation domain")?;
        if (start..=end).contains(&record.observed_at_unix_ms)
            && let Some(names) = candidates.get_mut(&ip)
        {
            names.insert(domain);
        }
    }
    Ok(candidates
        .into_iter()
        .map(|(ip, names)| DomainEvidence {
            remote_ip: ip.to_string(),
            state: match names.len() {
                0 => "unknown",
                1 => "unique-candidate",
                _ => "ambiguous",
            },
            candidates: names.into_iter().collect(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use netstat2::{TcpSocketInfo, UdpSocketInfo};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn tcp(remote: IpAddr, port: u16, state: TcpState) -> ProtocolSocketInfo {
        ProtocolSocketInfo::Tcp(TcpSocketInfo {
            local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 12345,
            remote_addr: remote,
            remote_port: port,
            state,
        })
    }

    #[test]
    fn endpoint_fields_are_never_invented_for_unknown_remotes() {
        let known = row(tcp(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            443,
            TcpState::Established,
        ));
        assert_eq!(known.remote_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(known.remote_port, Some(443));
        for info in [
            tcp(
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                443,
                TcpState::Established,
            ),
            tcp(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, TcpState::Established),
            tcp(IpAddr::V4(Ipv4Addr::LOCALHOST), 443, TcpState::Listen),
            tcp(
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                443,
                TcpState::Established,
            ),
            tcp(
                IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()),
                443,
                TcpState::Established,
            ),
        ] {
            let unknown = row(info);
            assert!(unknown.remote_ip.is_none() && unknown.remote_port.is_none());
        }
        let udp = row(ProtocolSocketInfo::Udp(UdpSocketInfo {
            local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 443,
        }));
        assert_eq!(udp.protocol, "udp");
        assert!(udp.state.is_none() && udp.remote_ip.is_none() && udp.remote_port.is_none());
    }

    #[test]
    fn rows_are_bounded_ordered_and_not_deduplicated() {
        let info = tcp(IpAddr::V4(Ipv4Addr::LOCALHOST), 443, TcpState::Established);
        let rows =
            collect_rows(std::iter::repeat_n(Ok(info.clone()), MAX_CONNECTION_ROWS)).unwrap();
        assert_eq!(rows.len(), MAX_CONNECTION_ROWS);
        assert_eq!(
            collect_rows(std::iter::repeat_n(Ok(info), MAX_CONNECTION_ROWS + 1)),
            Err("local socket snapshot exceeds the row limit")
        );
        let rows = collect_rows([9999, 443, 53].into_iter().map(|port| {
            Ok(tcp(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                port,
                TcpState::Established,
            ))
        }))
        .unwrap();
        assert_eq!(
            rows.iter()
                .map(|r| r.remote_port.unwrap())
                .collect::<Vec<_>>(),
            [53, 443, 9999]
        );
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    fn own_loopback_listener_connection_and_udp_bind_appear_in_socket_snapshot() {
        use std::net::{TcpListener, TcpStream, UdpSocket};
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let server_port = listener.local_addr().unwrap().port();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let client_port = client.local_addr().unwrap().port();
        let (_accepted, _) = listener.accept().unwrap();
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let udp_port = udp.local_addr().unwrap().port();

        let result = snapshot().expect("local OS socket metadata unavailable");
        assert!(result.observed_at_unix_ms > 0);
        // Assert only on synthetic sockets opened by this test; do not print
        // unrelated host socket metadata on failure.
        assert!(result.rows.iter().any(|r| {
            r.local_ip == "127.0.0.1"
                && r.local_port == server_port
                && r.protocol == "tcp"
                && r.state.as_deref() == Some("LISTEN")
                && r.remote_ip.is_none()
                && r.remote_port.is_none()
        }));
        assert!(result.rows.iter().any(|r| {
            r.local_ip == "127.0.0.1"
                && r.local_port == client_port
                && r.protocol == "tcp"
                && r.state.as_deref() == Some("ESTABLISHED")
                && r.remote_ip.as_deref() == Some("127.0.0.1")
                && r.remote_port == Some(server_port)
        }));
        assert!(result.rows.iter().any(|r| {
            r.local_ip == "127.0.0.1"
                && r.local_port == udp_port
                && r.protocol == "udp"
                && r.state.is_none()
                && r.remote_ip.is_none()
                && r.remote_port.is_none()
        }));
        assert!(result.rows.windows(2).all(|pair| pair[0] <= pair[1]));
    }

    fn fixture() -> ConnectionSnapshot {
        let mut rows = ["192.0.2.1", "192.0.2.1", "192.0.2.2", "192.0.2.3"]
            .into_iter()
            .map(|ip| row(tcp(ip.parse().unwrap(), 443, TcpState::Established)))
            .collect::<Vec<_>>();
        let mut not_tcp = row(tcp(
            "192.0.2.4".parse().unwrap(),
            443,
            TcpState::Established,
        ));
        not_tcp.protocol = "udp";
        rows.push(not_tcp);
        rows.push(row(tcp(
            "192.0.2.5".parse().unwrap(),
            443,
            TcpState::Listen,
        )));
        ConnectionSnapshot {
            observed_at_unix_ms: 600_000,
            rows,
        }
    }

    #[test]
    fn dns_window_deduplication_ambiguity_and_unknown_are_explicit() {
        let dns = r#"{"schema":1,"records":[
            {"ip":"192.0.2.1","domain":"Lab.TEST.","observed_at_unix_ms":300000},
            {"ip":"192.0.2.1","domain":"lab.test","observed_at_unix_ms":600000},
            {"ip":"192.0.2.1","domain":"stale.test","observed_at_unix_ms":299999},
            {"ip":"192.0.2.1","domain":"future.test","observed_at_unix_ms":600001},
            {"ip":"192.0.2.2","domain":"second.test","observed_at_unix_ms":400000},
            {"ip":"192.0.2.2","domain":"first.test","observed_at_unix_ms":400001},
            {"ip":"192.0.2.3","domain":"stale.test","observed_at_unix_ms":2},
            {"ip":"192.0.2.4","domain":"udp.test","observed_at_unix_ms":500000},
            {"ip":"192.0.2.5","domain":"listener.test","observed_at_unix_ms":500000}
        ]}"#;
        let result = correlate_dns(dns, &fixture()).unwrap();
        assert_eq!(
            result,
            [
                DomainEvidence {
                    remote_ip: "192.0.2.1".into(),
                    candidates: vec!["lab.test".into()],
                    state: "unique-candidate",
                },
                DomainEvidence {
                    remote_ip: "192.0.2.2".into(),
                    candidates: vec!["first.test".into(), "second.test".into()],
                    state: "ambiguous",
                },
                DomainEvidence {
                    remote_ip: "192.0.2.3".into(),
                    candidates: vec![],
                    state: "unknown",
                },
            ]
        );
    }

    #[test]
    fn strict_dns_schema_and_input_limits_reject_without_echoing_content() {
        let snap = fixture();
        for invalid in [
            r#"{"schema":2,"records":[]}"#,
            r#"{"schema":1,"schema":1,"records":[]}"#,
            r#"{"schema":1,"records":[],"PRIVATE":true}"#,
            r#"[1,[]]"#,
            r#"{"schema":1,"records":[["127.0.0.1","lab.test",123]]}"#,
            r#"{"schema":1,"records":[{"ip":"127.0.0.1","domain":"lab.test","domain":"other.test","observed_at_unix_ms":123}]}"#,
            r#"{"schema":1,"records":[{"ip":"127.0.0.1","domain":"lab.test","observed_at_unix_ms":"123"}]}"#,
            r#"{"schema":1,"records":[{"ip":"127.0.0.1","domain":"lab.test","observed_at_unix_ms":-1}]}"#,
            r#"{"schema":1,"records":[{"ip":"192.0.2.9","domain":"https://PRIVATE.test","observed_at_unix_ms":1}]}"#,
            r#"{"schema":1,"records":[{"ip":"2001:0DB8::1","domain":"lab.test","observed_at_unix_ms":123}]}"#,
            r#"{"schema":1,"records":[{"ip":"0.0.0.0","domain":"lab.test","observed_at_unix_ms":123}]}"#,
            r#"{"schema":1,"records":[{"ip":"127.0.0.01","domain":"lab.test","observed_at_unix_ms":123}]}"#,
            r#"{"schema":1,"records":[{"ip":"127.0.0.1","domain":"PRIVATE..test","observed_at_unix_ms":123}]}"#,
        ] {
            assert!(
                !correlate_dns(invalid, &snap)
                    .unwrap_err()
                    .contains("PRIVATE")
            );
        }
        let empty = r#"{"schema":1,"records":[]}"#;
        assert!(correlate_dns(&(empty.to_owned() + &" ".repeat(MAX_DNS_BYTES)), &snap).is_err());
        let record = r#"{"ip":"127.0.0.1","domain":"lab.test","observed_at_unix_ms":0}"#;
        let json = |n| {
            format!(
                r#"{{"schema":1,"records":[{}]}}"#,
                vec![record; n].join(",")
            )
        };
        assert!(json(MAX_DNS_RECORDS).len() < MAX_DNS_BYTES);
        assert!(correlate_dns(&json(MAX_DNS_RECORDS), &snap).is_ok());
        assert!(correlate_dns(&json(MAX_DNS_RECORDS + 1), &snap).is_err());
    }
}
