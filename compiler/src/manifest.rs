//! Deliberately bounded TOML subset for the initial console capability schema.
//! Never ignore unrecognized syntax, settings, sections or duplicate keys.
pub const MAX_MANIFEST_BYTES: usize = 16 * 1024;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Manifest {
    stdout: bool,
    tcp_port: Option<u16>,
    heap_pages: Option<u8>,
}
impl Manifest {
    pub fn parse(source: &str) -> std::result::Result<Self, String> {
        if source.len() > MAX_MANIFEST_BYTES {
            return Err("manifest exceeds 16 KiB limit".into());
        }
        if !source
            .bytes()
            .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        {
            return Err("manifest must contain supported ASCII TOML subset characters".into());
        }
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Table {
            Security,
            Console,
            Inbound,
            Heap,
        }
        let mut table = None;
        let (mut security, mut console, mut default, mut stdout) = (false, false, false, None);
        let (mut inbound, mut tcp_port) = (false, None);
        let (mut heap, mut heap_pages) = (false, None);
        for (index, raw) in source.lines().enumerate() {
            let error = |s: &str| format!("manifest line {}: {s}", index + 1);
            let line = raw
                .split_once('#')
                .map(|(head, _)| head)
                .unwrap_or(raw)
                .trim_matches([' ', '\t']);
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') {
                table = Some(match line {
                    "[security]" => {
                        if security {
                            return Err(error("duplicate [security] table"));
                        }
                        security = true;
                        Table::Security
                    }
                    "[console]" => {
                        if console {
                            return Err(error("duplicate [console] table"));
                        }
                        console = true;
                        Table::Console
                    }
                    "[network.inbound]" => {
                        if inbound {
                            return Err(error("duplicate [network.inbound] table"));
                        }
                        inbound = true;
                        Table::Inbound
                    }
                    "[memory.heap]" => {
                        if heap {
                            return Err(error("duplicate [memory.heap] table"));
                        }
                        heap = true;
                        Table::Heap
                    }
                    _ => return Err(error("unknown or unsupported manifest table")),
                });
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| error("expected supported key = value assignment"))?;
            let key = key.trim_matches([' ', '\t']);
            let value = value.trim_matches([' ', '\t']);
            match (table, key) {
                (Some(Table::Security), "default") => {
                    if default {
                        return Err(error("duplicate security.default"));
                    }
                    if value != "\"deny\"" {
                        return Err(error("security.default must be exactly \"deny\""));
                    }
                    default = true;
                }
                (Some(Table::Console), "stdout") => {
                    if stdout.is_some() {
                        return Err(error("duplicate console.stdout"));
                    }
                    stdout = Some(match value {
                        "true" => true,
                        "false" => false,
                        _ => return Err(error("console.stdout requires true or false")),
                    });
                }
                (Some(Table::Inbound), "tcp") => {
                    if tcp_port.is_some() {
                        return Err(error("duplicate network.inbound.tcp"));
                    }
                    let digits = value
                        .strip_prefix('[')
                        .and_then(|v| v.strip_suffix(']'))
                        .ok_or_else(|| error("tcp requires exactly one approved port in [N]"))?
                        .trim_matches([' ', '\t']);
                    if digits.is_empty()
                        || digits.starts_with('0')
                        || !digits.bytes().all(|b| b.is_ascii_digit())
                    {
                        return Err(error(
                            "tcp requires exactly one canonical decimal port 1..65535",
                        ));
                    }
                    tcp_port = Some(
                        digits
                            .parse::<u16>()
                            .map_err(|_| error("TCP port must be 1..65535"))?,
                    );
                }
                (Some(Table::Heap), "pages") => {
                    if heap_pages.is_some() {
                        return Err(error("duplicate memory.heap.pages"));
                    }
                    heap_pages = Some(
                        value
                            .parse::<u8>()
                            .ok()
                            .filter(|n| (1..=16).contains(n) && n.to_string() == value)
                            .ok_or_else(|| {
                                error("memory.heap.pages requires canonical literal 1..16")
                            })?,
                    );
                }
                _ => return Err(error("unknown or out-of-scope manifest key")),
            }
        }
        if !security || !default {
            return Err("manifest requires [security] with default = \"deny\"".into());
        }
        if inbound && tcp_port.is_none() {
            return Err("[network.inbound] requires tcp=[N]".into());
        }
        if heap && heap_pages.is_none() {
            return Err("[memory.heap] requires pages=1..16".into());
        }
        if heap && inbound {
            return Err("owned heap and inbound network cannot share this profile".into());
        }
        Ok(Self {
            heap_pages,
            stdout: stdout.unwrap_or(false),
            tcp_port,
        })
    }
    pub fn heap_pages_approved(&self) -> Option<u8> {
        self.heap_pages
    }
    pub fn stdout_approved(&self) -> bool {
        self.stdout
    }
    pub fn tcp_port_approved(&self) -> Option<u16> {
        self.tcp_port
    }
    /// Stable semantic encoding, not source formatting. Effective permission
    /// must be reduced by the actual statically checked source import.
    pub fn canonical_policy(&self, effective_stdout: bool) -> String {
        self.canonical_policy_with_listener(effective_stdout, None)
    }
    pub fn canonical_policy_with_listener(
        &self,
        effective_stdout: bool,
        effective_tcp: Option<u16>,
    ) -> String {
        self.canonical_policy_with_limits(effective_stdout, effective_tcp, None)
    }
    pub fn canonical_policy_with_heap(
        &self,
        effective_stdout: bool,
        effective_heap: Option<u8>,
    ) -> String {
        self.canonical_policy_with_limits(effective_stdout, None, effective_heap)
    }
    fn canonical_policy_with_limits(
        &self,
        effective_stdout: bool,
        effective_tcp: Option<u16>,
        effective_heap: Option<u8>,
    ) -> String {
        assert!(
            effective_heap.is_none() || effective_heap == self.heap_pages,
            "effective heap exceeds permission"
        );
        assert!(
            !effective_stdout || self.stdout,
            "effective policy exceeds permission"
        );
        assert!(
            effective_tcp.is_none() || effective_tcp == self.tcp_port,
            "effective listener exceeds permission"
        );
        let mut policy=format!("xeo-capability-v1\nmode=manifest\nsecurity.default=deny\nconsole.stdout.approved={}\nconsole.stdout.effective={}\n",self.stdout,effective_stdout);
        if let Some(port) = self.tcp_port {
            policy.push_str(&format!("network.inbound.tcp.approved={port}\nnetwork.inbound.tcp.effective={}\nnetwork.inbound.bind=127.0.0.1\n",effective_tcp.map(|p|p.to_string()).unwrap_or("none".into())));
        }
        if let Some(pages) = self.heap_pages {
            policy.push_str(&format!("memory.heap.pages.approved={pages}\nmemory.heap.pages.effective={}\nmemory.heap.mapping_bytes={}\nmemory.heap.blocks={}\nmemory.heap.mapping=anonymous-private-rw-nonexec\n",effective_heap.map(|p|p.to_string()).unwrap_or("none".into()),effective_heap.map(|p|p as usize*4096).unwrap_or(0),effective_heap.map(|p|p as usize*4).unwrap_or(0)));
        }
        policy
    }
    /// HTTP has additional bounded receive/send permissions; do not conflate
    /// its effective policy fingerprint with the raw TCP serving profile.
    pub fn canonical_policy_with_http(&self, effective_tcp: u16) -> String {
        let mut policy = self.canonical_policy_with_listener(false, Some(effective_tcp));
        policy.push_str("network.inbound.protocol=http-one-shot-v1\n");
        policy
    }
    pub fn canonical_policy_with_html_asset(&self, effective_tcp: u16) -> String {
        let mut policy = self.canonical_policy_with_listener(false, Some(effective_tcp));
        policy.push_str("network.inbound.protocol=http-asset-one-shot-v1\n");
        policy
    }
    pub fn canonical_policy_with_html_asset_many(&self, effective_tcp: u16, budget: u8) -> String {
        assert!((1..=16).contains(&budget));
        let mut policy = self.canonical_policy_with_listener(false, Some(effective_tcp));
        policy.push_str(&format!("network.inbound.protocol=http-asset-sequential-v1\nnetwork.inbound.connection_budget={budget}\n"));
        policy
    }
    pub fn canonical_policy_with_site(&self, effective_tcp: u16, budget: u8) -> String {
        assert!((1..=16).contains(&budget));
        let mut policy = self.canonical_policy_with_listener(false, Some(effective_tcp));
        policy.push_str(&format!("network.inbound.protocol=http-site-sequential-v1\nnetwork.inbound.connection_budget={budget}\n"));
        policy
    }
}
