//! Deliberately bounded TOML subset for the initial console capability schema.
//! Never ignore unrecognized syntax, settings, sections or duplicate keys.
pub const MAX_MANIFEST_BYTES: usize = 16 * 1024;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Manifest {
    stdout: bool,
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
        }
        let mut table = None;
        let (mut security, mut console, mut default, mut stdout) = (false, false, false, None);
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
                table=Some(match line{
                    "[security]"=>{if security{return Err(error("duplicate [security] table"));} security=true;Table::Security}
                    "[console]"=>{if console{return Err(error("duplicate [console] table"));} console=true;Table::Console}
                    _=>return Err(error("unknown or unsupported table; only [security] and [console] are implemented")),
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
                _ => return Err(error("unknown or out-of-scope manifest key")),
            }
        }
        if !security || !default {
            return Err("manifest requires [security] with default = \"deny\"".into());
        }
        Ok(Self {
            stdout: stdout.unwrap_or(false),
        })
    }
    pub fn stdout_approved(&self) -> bool {
        self.stdout
    }
    /// Stable semantic encoding, not source formatting. Effective permission
    /// must be reduced by the actual statically checked source import.
    pub fn canonical_policy(&self, effective_stdout: bool) -> String {
        assert!(
            !effective_stdout || self.stdout,
            "effective policy exceeds permission"
        );
        format!("xeo-capability-v1\nmode=manifest\nsecurity.default=deny\nconsole.stdout.approved={}\nconsole.stdout.effective={}\n",self.stdout,effective_stdout)
    }
}
