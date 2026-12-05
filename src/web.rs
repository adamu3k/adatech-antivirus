//! Web protection: URL / phishing analysis and a hosts-file based domain
//! blocklist that works in every browser.

use crate::system;
use anyhow::{Context, Result};

pub const HOSTS_BEGIN: &str = "# >>> ADATECH WEB PROTECTION >>>";
pub const HOSTS_END: &str = "# <<< ADATECH WEB PROTECTION <<<";
const NL: &str = if cfg!(windows) { "\r\n" } else { "\n" };

pub struct UrlVerdict {
    pub host: String,
    pub score: i32,
    pub reasons: Vec<String>,
    pub blocked_by: Option<String>,
}

impl UrlVerdict {
    pub fn level(&self) -> &'static str {
        if self.blocked_by.is_some() || self.score >= 50 {
            "dangerous"
        } else if self.score >= 25 {
            "suspicious"
        } else {
            "clean"
        }
    }
}

/// Returns (host, has_userinfo).
pub fn parse_host(url: &str) -> (String, bool) {
    let u = url.trim();
    let rest = match u.find("://") {
        Some(i) => &u[i + 3..],
        None => u,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let has_userinfo = authority.contains('@');
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(h) = hostport.strip_prefix('[') {
        h.split(']').next().unwrap_or("")
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    (host.trim_end_matches('.').to_lowercase(), has_userinfo)
}

/// Blocklist lookup for a plain list (the scanner uses `Matcher::blocked_domain`).
pub fn domain_blocked(host: &str, list: &[String]) -> Option<String> {
    list.iter().find(|d| host == d.as_str() || host.ends_with(&format!(".{d}"))).cloned()
}

fn registered_domain(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 2 {
        host.to_string()
    } else {
        labels[labels.len() - 2..].join(".")
    }
}

pub fn check_url(url: &str, blocked: &dyn Fn(&str) -> Option<String>) -> UrlVerdict {
    let (host, userinfo) = parse_host(url);
    let lower = url.to_lowercase();
    let mut v = UrlVerdict { host: host.clone(), score: 0, reasons: Vec::new(), blocked_by: None };
    let add = |v: &mut UrlVerdict, w: i32, r: String| {
        v.score += w;
        v.reasons.push(r);
    };

    if let Some(d) = blocked(&host) {
        v.blocked_by = Some(d.clone());
        add(&mut v, 100, format!("Domain is on the blocklist ({d})"));
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        add(&mut v, 25, "Uses a raw IP address instead of a domain name".into());
    }
    if host.contains("xn--") {
        add(&mut v, 20, "Internationalised (punycode) domain - possible look-alike".into());
    }
    if userinfo {
        add(&mut v, 30, "Contains '@' before the host (hides the real destination)".into());
    }
    if host.len() > 50 || host.matches('.').count() >= 5 {
        add(&mut v, 15, "Unusually long or deeply nested host name".into());
    }
    if host.matches('-').count() >= 3 {
        add(&mut v, 10, "Many hyphens in host name".into());
    }
    const TLDS: &[&str] = &[
        "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country", "kim", "work", "rest", "support",
        "loan", "men",
    ];
    if let Some(tld) = host.rsplit('.').next() {
        if TLDS.contains(&tld) {
            add(&mut v, 10, format!("Top-level domain .{tld} is frequently abused"));
        }
    }
    const BRANDS: &[&str] = &[
        "paypal", "apple", "microsoft", "office365", "outlook", "google", "facebook", "instagram", "amazon", "netflix",
        "bankofamerica", "chase", "wellsfargo", "binance", "coinbase", "metamask", "dhl", "fedex", "whatsapp",
    ];
    let reg = registered_domain(&host);
    for b in BRANDS {
        if host.contains(b) && !reg.starts_with(b) {
            add(&mut v, 35, format!("Mentions '{b}' but the site is {reg} (brand impersonation)"));
            break;
        }
    }
    const KEYWORDS: &[&str] = &[
        "login", "verify", "secure", "account", "update", "signin", "wallet", "unlock", "confirm", "password",
    ];
    let kw = KEYWORDS.iter().filter(|k| lower.contains(*k)).count() as i32;
    if kw > 0 {
        add(&mut v, (kw * 5).min(15), format!("{kw} phishing-related keyword(s) in URL"));
    }
    if lower.starts_with("http://") && (lower.contains("login") || lower.contains("password")) {
        add(&mut v, 10, "Login page without HTTPS".into());
    }
    if url.len() > 150 {
        add(&mut v, 5, "Very long URL".into());
    }
    const SHORTENERS: &[&str] = &["bit.ly", "tinyurl.com", "t.co", "is.gd", "goo.gl", "ow.ly", "cutt.ly", "rb.gy"];
    if SHORTENERS.contains(&host.as_str()) {
        add(&mut v, 5, "URL shortener hides the destination".into());
    }
    v
}

pub fn is_valid_domain(d: &str) -> bool {
    d.contains('.')
        && d.len() <= 253
        && d.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
}

/// Parses plain domain lists, hosts-format lists and URL lists.
pub fn parse_domain_list(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with('!') {
            continue;
        }
        let mut parts = t.split_whitespace();
        let first = parts.next().unwrap_or("");
        let candidate = if first.parse::<std::net::IpAddr>().is_ok() {
            parts.next().unwrap_or("").to_string()
        } else if first.contains("://") {
            parse_host(first).0
        } else {
            first.trim_start_matches("*.").to_lowercase()
        };
        if is_valid_domain(&candidate) && candidate != "localhost" {
            out.push(candidate.to_lowercase());
        }
    }
    out.sort();
    out.dedup();
    out
}

fn strip_block(s: &str) -> String {
    let mut out = String::new();
    let mut inb = false;
    for line in s.lines() {
        match line.trim() {
            HOSTS_BEGIN => inb = true,
            HOSTS_END => inb = false,
            _ if !inb => {
                out.push_str(line);
                out.push_str(NL);
            }
            _ => {}
        }
    }
    out
}

pub fn apply_hosts(domains: &[String]) -> Result<usize> {
    let p = system::hosts_path();
    let content = std::fs::read_to_string(&p).unwrap_or_default();
    let mut out = strip_block(&content).trim_end().to_string();
    out.push_str(NL);
    out.push_str(NL);
    out.push_str(HOSTS_BEGIN);
    out.push_str(NL);
    let mut n = 0;
    for d in domains {
        out.push_str(&format!("0.0.0.0 {d}{NL}"));
        n += 1;
    }
    out.push_str(HOSTS_END);
    out.push_str(NL);
    std::fs::write(&p, out).context("could not write the hosts file - run this command as Administrator")?;
    Ok(n)
}

pub fn remove_hosts() -> Result<()> {
    let p = system::hosts_path();
    let content = std::fs::read_to_string(&p)?;
    std::fs::write(&p, strip_block(&content)).context("could not write the hosts file - run as Administrator")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_parsing() {
        assert_eq!(parse_host("https://user@evil.com:8080/x?y").0, "evil.com");
        assert!(parse_host("https://paypal.com@evil.com/").1);
        assert_eq!(parse_host("example.org/path").0, "example.org");
    }

    fn none(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn phishing_scores_high() {
        let v = check_url("http://paypal-account-verify.secure-login.xyz/signin", &none);
        assert_eq!(v.level(), "dangerous", "{:?}", v.reasons);
        let ok = check_url("https://www.paypal.com/", &none);
        assert_eq!(ok.level(), "clean", "{:?}", ok.reasons);
    }

    #[test]
    fn blocklist_matches_subdomains() {
        let list = vec!["bad.example".to_string()];
        let f = |h: &str| domain_blocked(h, &list);
        assert!(check_url("https://cdn.bad.example/a", &f).blocked_by.is_some());
        assert!(check_url("https://notbad.example/a", &f).blocked_by.is_none());
    }

    #[test]
    fn domain_list_formats() {
        let l = parse_domain_list("# c\n0.0.0.0 a.com\nhttps://b.org/x\n*.c.net\nnot_a_domain\n");
        assert_eq!(l, vec!["a.com", "b.org", "c.net"]);
    }
}
