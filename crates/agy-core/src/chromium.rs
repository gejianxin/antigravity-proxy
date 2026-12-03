use crate::config::AppConfig;

const PRIVATE_BYPASS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
    "::1/128",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChromiumProxyArgs {
    pub proxy_server: String,
    pub proxy_bypass_list: String,
}

fn is_safe_bypass_item(item: &str) -> bool {
    !item.is_empty()
        && item.len() <= 253
        && item
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'*' | b':' | b'/' | b'[' | b']' | b'_' | b'-'))
}

pub fn has_existing_proxy_switch(args: &[String]) -> bool {
    args.iter().any(|arg| {
        let lower = arg.to_ascii_lowercase();
        lower == "--proxy-server"
            || lower.starts_with("--proxy-server=")
            || lower == "--proxy-pac-url"
            || lower.starts_with("--proxy-pac-url=")
            || lower == "--no-proxy-server"
    })
}

/// Computes `--proxy-server` and `--proxy-bypass-list` flags for Electron/Chromium
/// renderers so MCP App sandboxes (`*.scf.usercontent.goog`) don't stall for 15s.
/// Returns `Err(reason)` when renderer proxy injection should be skipped.
pub fn compute_chromium_proxy_args(cfg: &AppConfig) -> Result<ChromiumProxyArgs, &'static str> {
    if !cfg.proxy.is_enabled() {
        return Err("proxy.port=0 or host empty (proxy disabled)");
    }
    if cfg.proxy_rules.routing.enabled
        && cfg
            .proxy_rules
            .routing
            .default_action
            .eq_ignore_ascii_case("direct")
    {
        return Err("routing.default_action=direct");
    }
    if cfg.proxy.is_socks5() && cfg.proxy.has_auth() {
        return Err("Chromium --proxy-server does not support SOCKS5 user/pass auth");
    }

    let scheme = if cfg.proxy.is_http() { "http" } else { "socks5" };
    let host = cfg.proxy.host.trim();
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let proxy_server = format!("{scheme}://{formatted_host}:{}", cfg.proxy.port);

    let mut bypass: Vec<String> = vec!["<local>".to_string()];
    if cfg.proxy_rules.routing.enabled && cfg.proxy_rules.routing.use_default_private {
        for cidr in PRIVATE_BYPASS {
            bypass.push((*cidr).to_string());
        }
    }
    if cfg.proxy_rules.routing.enabled {
        for rule in &cfg.proxy_rules.routing.rules {
            if !rule.action.eq_ignore_ascii_case("direct") {
                continue;
            }
            for item in rule
                .domains
                .iter()
                .chain(rule.ip_cidrs_v4.iter())
                .chain(rule.ip_cidrs_v6.iter())
            {
                let trimmed = item.trim();
                if is_safe_bypass_item(trimmed) && !bypass.iter().any(|x| x == trimmed) {
                    bypass.push(trimmed.to_string());
                }
            }
        }
    }

    Ok(ChromiumProxyArgs {
        proxy_server,
        proxy_bypass_list: bypass.join(";"),
    })
}

impl ChromiumProxyArgs {
    pub fn to_cli_flags(&self) -> [String; 2] {
        [
            format!("--proxy-server={}", self.proxy_server),
            format!("--proxy-bypass-list={}", self.proxy_bypass_list),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RouteRule;

    #[test]
    fn computes_socks5_and_bypass_list() {
        let mut cfg = AppConfig::default();
        cfg.proxy.host = "127.0.0.1".into();
        cfg.proxy.port = 7898;
        cfg.proxy.r#type = "socks5".into();
        cfg.proxy_rules.routing.rules.push(RouteRule {
            name: "corp".into(),
            action: "direct".into(),
            domains: vec!["*.corp.internal".into(), "bad;inject".into()],
            ip_cidrs_v4: vec!["100.64.0.0/10".into()],
            ..RouteRule::default()
        });

        let args = compute_chromium_proxy_args(&cfg).unwrap();
        assert_eq!(args.proxy_server, "socks5://127.0.0.1:7898");
        assert!(args.proxy_bypass_list.starts_with("<local>;10.0.0.0/8;"));
        assert!(args.proxy_bypass_list.contains("*.corp.internal"));
        assert!(args.proxy_bypass_list.contains("100.64.0.0/10"));
        assert!(!args.proxy_bypass_list.contains("bad;inject"));
    }

    #[test]
    fn skips_when_disabled_direct_or_socks5_auth() {
        let mut cfg = AppConfig::default();
        cfg.proxy.port = 0;
        assert!(compute_chromium_proxy_args(&cfg).is_err());

        cfg.proxy.port = 7898;
        cfg.proxy.username = "alice".into();
        assert!(compute_chromium_proxy_args(&cfg).is_err());

        // HTTP proxy with auth is still allowed at CLI level (Chromium handles auth via prompt/extension)
        cfg.proxy.r#type = "http".into();
        assert_eq!(
            compute_chromium_proxy_args(&cfg).unwrap().proxy_server,
            "http://127.0.0.1:7898"
        );
    }

    #[test]
    fn detects_existing_chromium_proxy_switches() {
        assert!(has_existing_proxy_switch(&["--proxy-server=http://127.0.0.1:8080".into()]));
        assert!(has_existing_proxy_switch(&["--no-proxy-server".into()]));
        assert!(!has_existing_proxy_switch(&["--remote-debugging-port=9222".into()]));
    }
}
