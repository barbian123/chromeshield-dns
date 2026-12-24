use jni::objects::{JByteArray, JClass, JObjectArray, JString};
use jni::sys::{jboolean, jint, jlong, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};

const CACHE_MAGIC: &[u8; 8] = b"CSDNS01\0";
const MAX_DNS_LABEL_LEN: usize = 63;
const MAX_DNS_NAME_LEN: usize = 255;
const DNS_PORT: u16 = 53;
const IPV4_PROTO_UDP: u8 = 17;
const DEFAULT_TTL_SECONDS: u32 = 300;

struct DnsState {
    blocked_domains: HashSet<String>,
    whitelist: HashSet<String>,
}

impl DnsState {
    fn new() -> Self {
        Self {
            blocked_domains: HashSet::new(),
            whitelist: HashSet::new(),
        }
    }
}

static STATE: OnceLock<RwLock<DnsState>> = OnceLock::new();
static BLOCKED_QUERY_COUNT: AtomicU64 = AtomicU64::new(0);

fn state() -> &'static RwLock<DnsState> {
    STATE.get_or_init(|| RwLock::new(DnsState::new()))
}

fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_valid_domain_token(token: &str) -> bool {
    if token.is_empty() || token.len() > MAX_DNS_NAME_LEN {
        return false;
    }
    if token == "localhost"
        || token == "localhost.localdomain"
        || token == "local"
        || token == "broadcasthost"
        || token == "ip6-localhost"
        || token == "ip6-loopback"
        || token == "0.0.0.0"
    {
        return false;
    }
    if !token.contains('.') {
        return false;
    }
    token.bytes().all(|b| {
        b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_'
    })
}

fn matches_domain_or_parent(set: &HashSet<String>, domain: &str) -> bool {
    if set.is_empty() || domain.is_empty() {
        return false;
    }
    let mut current = domain;
    loop {
        if set.contains(current) {
            return true;
        }
        match current.find('.') {
            Some(dot_idx) => {
                let next = &current[dot_idx + 1..];
                if !next.contains('.') {
                    return set.contains(next);
                }
                current = next;
            }
            None => return false,
        }
    }
}

fn should_block_domain_internal(domain: &str) -> bool {
    let normalized = normalize_domain(domain);
    if normalized.is_empty() {
        return false;
    }
    let guard = match state().read() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if matches_domain_or_parent(&guard.whitelist, &normalized) {
        return false;
    }
    matches_domain_or_parent(&guard.blocked_domains, &normalized)
}

fn parse_hosts_line(line: &str) -> Option<String> {
    let no_comment = line.split('#').next()?.trim();
    if no_comment.is_empty() {
        return None;
    }
    let mut parts = no_comment.split_whitespace();
    let first = parts.next()?;
    let candidate = if first == "0.0.0.0"
        || first == "127.0.0.1"
        || first == "::"
        || first == "::1"
    {
        parts.next()?
    } else if first.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    } else {
        first
    };

    let normalized = normalize_domain(candidate);
    if is_valid_domain_token(&normalized) {
        Some(normalized)
    } else {
        None
    }
}

fn load_hosts_file_internal(path: &str) -> Result<usize, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let reader = BufReader::with_capacity(64 * 1024, file);
    let mut parsed = HashSet::with_capacity(65_536);

    for line_res in reader.lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => continue,
        };
        if let Some(domain) = parse_hosts_line(&line) {
            parsed.insert(domain);
        }
    }

    let count = parsed.len();
    let mut guard = match state().write() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.blocked_domains = parsed;
    Ok(count)
}

fn save_binary_cache_internal(path: &str) -> Result<(), String> {
    let domains: Vec<String> = {
        let guard = match state().read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.blocked_domains.iter().cloned().collect()
    };

    let target_path = Path::new(path);
    if let Some(parent) = target_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }

    let tmp_path = format!("{}.tmp", path);
    {
        let file = File::create(&tmp_path).map_err(|e| e.to_string())?;
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        writer.write_all(CACHE_MAGIC).map_err(|e| e.to_string())?;
        let count = domains.len() as u32;
        writer
            .write_all(&count.to_le_bytes())
            .map_err(|e| e.to_string())?;

        for domain in &domains {
            let bytes = domain.as_bytes();
            if bytes.len() > u16::MAX as usize {
                continue;
            }
            let len = bytes.len() as u16;
            writer
                .write_all(&len.to_le_bytes())
                .map_err(|e| e.to_string())?;
            writer.write_all(bytes).map_err(|e| e.to_string())?;
        }
        writer.flush().map_err(|e| e.to_string())?;
    }

    fs::rename(&tmp_path, path).map_err(|e| e.to_string())?;
    Ok(())
}

fn load_binary_cache_internal(path: &str) -> Result<usize, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);

    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic).map_err(|e| e.to_string())?;
    if &magic != CACHE_MAGIC {
        return Err("Invalid cache magic header".to_string());
    }

    let mut count_buf = [0u8; 4];
    reader
        .read_exact(&mut count_buf)
        .map_err(|e| e.to_string())?;
    let count = u32::from_le_bytes(count_buf) as usize;

    let mut loaded = HashSet::with_capacity(count.min(1_500_000));
    let mut len_buf = [0u8; 2];

    for _ in 0..count {
        reader.read_exact(&mut len_buf).map_err(|e| e.to_string())?;
        let len = u16::from_le_bytes(len_buf) as usize;
        let mut str_buf = vec![0u8; len];
        reader.read_exact(&mut str_buf).map_err(|e| e.to_string())?;
        if let Ok(domain) = String::from_utf8(str_buf) {
            if !domain.is_empty() {
                loaded.insert(domain);
            }
        }
    }

    let final_count = loaded.len();
    let mut guard = match state().write() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.blocked_domains = loaded;
    Ok(final_count)
}

struct ParsedDnsQuery {
    ihl: usize,
    dns_offset: usize,
    question_end_offset: usize,
    qname: String,
    qtype: u16,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    tx_id: [u8; 2],
    rd_flag: u8,
}

fn parse_dns_qname(dns: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut labels: Vec<String> = Vec::new();
    let mut total_len = 0usize;

    while pos < dns.len() {
        let len = dns[pos] as usize;
        if len == 0 {
            let domain = labels.join(".");
            return Some((normalize_domain(&domain), pos + 1));
        }
        if (len & 0xC0) != 0 || len > MAX_DNS_LABEL_LEN {
            return None;
        }
        pos += 1;
        if pos + len > dns.len() {
            return None;
        }
        total_len += len + 1;
        if total_len > MAX_DNS_NAME_LEN {
            return None;
        }
        let label = std::str::from_utf8(&dns[pos..pos + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }

    None
}

fn parse_ipv4_udp_dns_query(packet: &[u8]) -> Option<ParsedDnsQuery> {
    if packet.len() < 20 + 8 + 12 {
        return None;
    }

    let version = (packet[0] >> 4) & 0x0F;
    if version != 4 {
        return None;
    }

    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 8 + 12 {
        return None;
    }

    if packet[9] != IPV4_PROTO_UDP {
        return None;
    }

    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let effective_len = total_len.min(packet.len());
    if effective_len < ihl + 8 + 12 {
        return None;
    }

    let udp_offset = ihl;
    let src_port = u16::from_be_bytes([packet[udp_offset], packet[udp_offset + 1]]);
    let dst_port = u16::from_be_bytes([packet[udp_offset + 2], packet[udp_offset + 3]]);
    if dst_port != DNS_PORT {
        return None;
    }

    let udp_len = u16::from_be_bytes([packet[udp_offset + 4], packet[udp_offset + 5]]) as usize;
    let dns_offset = udp_offset + 8;
    let dns_end = (udp_offset + udp_len).min(effective_len);
    if dns_end <= dns_offset + 12 {
        return None;
    }

    let dns = &packet[dns_offset..dns_end];
    let flags_hi = dns[2];
    if (flags_hi & 0x80) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
    if qdcount == 0 {
        return None;
    }

    let (qname, after_qname) = parse_dns_qname(dns, 12)?;
    if after_qname + 4 > dns.len() || qname.is_empty() {
        return None;
    }

    let qtype = u16::from_be_bytes([dns[after_qname], dns[after_qname + 1]]);
    let question_end_offset = dns_offset + after_qname + 4;

    let mut src_ip = [0u8; 4];
    let mut dst_ip = [0u8; 4];
    src_ip.copy_from_slice(&packet[12..16]);
    dst_ip.copy_from_slice(&packet[16..20]);

    Some(ParsedDnsQuery {
        ihl,
        dns_offset,
        question_end_offset,
        qname,
        qtype,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        tx_id: [dns[0], dns[1]],
        rd_flag: flags_hi & 0x01,
    })
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_checksum_ipv4(src_ip: [u8; 4], dst_ip: [u8; 4], udp_segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum += u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32;
    sum += u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32;
    sum += u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32;
    sum += u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32;
    sum += IPV4_PROTO_UDP as u32;
    sum += udp_segment.len() as u32;

    let mut chunks = udp_segment.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let result = !(sum as u16);
    if result == 0 {
        0xFFFF
    } else {
        result
    }
}

fn wrap_dns_response_packet(query: &ParsedDnsQuery, dns_payload: &[u8]) -> Vec<u8> {
    let ip_header_len = 20usize;
    let udp_len = 8 + dns_payload.len();
    let total_len = ip_header_len + udp_len;

    let mut out = vec![0u8; total_len];

    out[0] = 0x45;
    out[1] = 0x00;
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[4..6].copy_from_slice(&query.tx_id);
    out[6..8].copy_from_slice(&[0x40, 0x00]);
    out[8] = 64;
    out[9] = IPV4_PROTO_UDP;
    out[10..12].copy_from_slice(&[0x00, 0x00]);
    out[12..16].copy_from_slice(&query.dst_ip);
    out[16..20].copy_from_slice(&query.src_ip);

    let ip_cksum = internet_checksum(&out[0..20]);
    out[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    let udp_start = ip_header_len;
    out[udp_start..udp_start + 2].copy_from_slice(&query.dst_port.to_be_bytes());
    out[udp_start + 2..udp_start + 4].copy_from_slice(&query.src_port.to_be_bytes());
    out[udp_start + 4..udp_start + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    out[udp_start + 6..udp_start + 8].copy_from_slice(&[0x00, 0x00]);

    out[udp_start + 8..].copy_from_slice(dns_payload);

    let udp_cksum = udp_checksum_ipv4(query.dst_ip, query.src_ip, &out[udp_start..]);
    out[udp_start + 6..udp_start + 8].copy_from_slice(&udp_cksum.to_be_bytes());

    let _ = query.ihl;
    out
}

fn build_blocked_dns_payload(packet: &[u8], query: &ParsedDnsQuery, use_zero_ip: bool) -> Vec<u8> {
    let question_slice = &packet[query.dns_offset + 12..query.question_end_offset];
    let mut dns = Vec::with_capacity(12 + question_slice.len() + 16);

    dns.extend_from_slice(&query.tx_id);

    if use_zero_ip && query.qtype == 1 {
        dns.push(0x80 | query.rd_flag);
        dns.push(0x80);
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(question_slice);

        dns.extend_from_slice(&[0xC0, 0x0C]);
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&DEFAULT_TTL_SECONDS.to_be_bytes());
        dns.extend_from_slice(&4u16.to_be_bytes());
        dns.extend_from_slice(&[0, 0, 0, 0]);
    } else if use_zero_ip {
        dns.push(0x80 | query.rd_flag);
        dns.push(0x80);
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(question_slice);
    } else {
        dns.push(0x80 | query.rd_flag);
        dns.push(0x83);
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(question_slice);
    }

    dns
}

#[no_mangle]
pub extern "system" fn Java_com_chromeshield_dns_NativeDnsFilter_nativeLoadHostsFromFile(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jint {
    let path_str: String = match env.get_string(&path) {
        Ok(s) => s.into(),
        Err(_) => return -1,
    };

    match load_hosts_file_internal(&path_str) {
        Ok(count) => count as jint,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_chromeshield_dns_NativeDnsFilter_nativeSaveBinaryCache(
    mut env: JNIEnv,
    _class: JClass,
    cache_path: JString,
) -> jboolean {
    let path_str: String = match env.get_string(&cache_path) {
        Ok(s) => s.into(),
        Err(_) => return JNI_FALSE,
    };

    if save_binary_cache_internal(&path_str).is_ok() {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_com_chromeshield_dns_NativeDnsFilter_nativeLoadBinaryCache(
    mut env: JNIEnv,
    _class: JClass,
    cache_path: JString,
) -> jint {
    let path_str: String = match env.get_string(&cache_path) {
        Ok(s) => s.into(),
        Err(_) => return -1,
    };

    match load_binary_cache_internal(&path_str) {
        Ok(count) => count as jint,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_chromeshield_dns_NativeDnsFilter_nativeSetWhitelist(
    mut env: JNIEnv,
    _class: JClass,
    domains: JObjectArray,
) {
    let len = match env.get_array_length(&domains) {
        Ok(l) => l,
        Err(_) => return,
    };

    let mut new_list = HashSet::with_capacity(len as usize);
    for i in 0..len {
        let obj = match env.get_object_array_element(&domains, i) {
            Ok(o) => o,
            Err(_) => continue,
        };
        let jstr = JString::from(obj);
        if let Ok(java_str) = env.get_string(&jstr) {
            let domain = normalize_domain(&String::from(java_str));
            if !domain.is_empty() {
                new_list.insert(domain);
            }
        }
    }

    let mut guard = match state().write() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.whitelist = new_list;
}

#[no_mangle]
pub extern "system" fn Java_com_chromeshield_dns_NativeDnsFilter_nativeClearWhitelist(
    _env: JNIEnv,
    _class: JClass,
) {
    let mut guard = match state().write() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.whitelist.clear();
}

#[no_mangle]
pub extern "system" fn Java_com_chromeshield_dns_NativeDnsFilter_nativeGetBlockedDomainCount(
    _env: JNIEnv,
    _class: JClass,
) -> jint {
    let guard = match state().read() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.blocked_domains.len() as jint
}

#[no_mangle]
pub extern "system" fn Java_com_chromeshield_dns_NativeDnsFilter_nativeGetBlockedQueryCount(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    BLOCKED_QUERY_COUNT.load(Ordering::Relaxed) as jlong
}

#[no_mangle]
pub extern "system" fn Java_com_chromeshield_dns_NativeDnsFilter_nativeResetBlockedQueryCount(
    _env: JNIEnv,
    _class: JClass,
) {
    BLOCKED_QUERY_COUNT.store(0, Ordering::Relaxed);
}

#[no_mangle]
pub extern "system" fn Java_com_chromeshield_dns_NativeDnsFilter_nativeInspectDnsPacket<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    packet: JByteArray<'local>,
    length: jint,
) -> JString<'local> {
    if length <= 0 {
        return JString::default();
    }
    let bytes = match env.convert_byte_array(&packet) {
        Ok(b) => b,
        Err(_) => return JString::default(),
    };
    let slice_len = (length as usize).min(bytes.len());
    match parse_ipv4_udp_dns_query(&bytes[..slice_len]) {
        Some(query) => env
            .new_string(query.qname)
            .unwrap_or_else(|_| JString::default()),
        None => JString::default(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_chromeshield_dns_NativeDnsFilter_nativeShouldBlockDomain(
    mut env: JNIEnv,
    _class: JClass,
    domain: JString,
) -> jboolean {
    let domain_str: String = match env.get_string(&domain) {
        Ok(s) => s.into(),
        Err(_) => return JNI_FALSE,
    };

    if should_block_domain_internal(&domain_str) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_com_chromeshield_dns_NativeDnsFilter_nativeBuildBlockedResponse<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    packet: JByteArray<'local>,
    length: jint,
    use_zero_ip: jboolean,
) -> JByteArray<'local> {
    if length <= 0 {
        return JByteArray::default();
    }
    let bytes = match env.convert_byte_array(&packet) {
        Ok(b) => b,
        Err(_) => return JByteArray::default(),
    };
    let slice_len = (length as usize).min(bytes.len());
    let slice = &bytes[..slice_len];

    let query = match parse_ipv4_udp_dns_query(slice) {
        Some(q) => q,
        None => return JByteArray::default(),
    };

    let dns_payload = build_blocked_dns_payload(slice, &query, use_zero_ip == JNI_TRUE);
    let response_packet = wrap_dns_response_packet(&query, &dns_payload);

    BLOCKED_QUERY_COUNT.fetch_add(1, Ordering::Relaxed);

    env.byte_array_from_slice(&response_packet)
        .unwrap_or_else(|_| JByteArray::default())
}

#[no_mangle]
pub extern "system" fn Java_com_chromeshield_dns_NativeDnsFilter_nativeWrapUdpPayload<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    query_packet: JByteArray<'local>,
    query_length: jint,
    dns_response: JByteArray<'local>,
    response_length: jint,
) -> JByteArray<'local> {
    if query_length <= 0 || response_length <= 0 {
        return JByteArray::default();
    }

    let query_bytes = match env.convert_byte_array(&query_packet) {
        Ok(b) => b,
        Err(_) => return JByteArray::default(),
    };
    let response_bytes = match env.convert_byte_array(&dns_response) {
        Ok(b) => b,
        Err(_) => return JByteArray::default(),
    };

    let q_len = (query_length as usize).min(query_bytes.len());
    let r_len = (response_length as usize).min(response_bytes.len());

    let query = match parse_ipv4_udp_dns_query(&query_bytes[..q_len]) {
        Some(q) => q,
        None => return JByteArray::default(),
    };

    let wrapped = wrap_dns_response_packet(&query, &response_bytes[..r_len]);
    env.byte_array_from_slice(&wrapped)
        .unwrap_or_else(|_| JByteArray::default())
}
