//! Conjuntos de domínios, parser de listas (hosts / adblock / puro) e o filtro bloqueia/libera.

use std::collections::HashSet;

/// Conjunto de domínios. `contains` também casa subdomínios: se `example.com` está no conjunto,
/// `ads.example.com` casa.
#[derive(Debug, Default, Clone)]
pub struct DomainSet {
    set: HashSet<String>,
}

impl DomainSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, domain: &str) {
        if let Some(d) = normalize(domain) {
            self.set.insert(d);
        }
    }

    pub fn remove(&mut self, domain: &str) {
        if let Some(d) = normalize(domain) {
            self.set.remove(&d);
        }
    }

    pub fn extend<I: IntoIterator<Item = String>>(&mut self, items: I) {
        for d in items {
            self.insert(&d);
        }
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// Verdadeiro se o domínio ou algum domínio pai está no conjunto.
    pub fn contains(&self, domain: &str) -> bool {
        let Some(d) = normalize(domain) else { return false };
        let mut rest = d.as_str();
        loop {
            if self.set.contains(rest) {
                return true;
            }
            match rest.find('.') {
                Some(i) => rest = &rest[i + 1..],
                None => return false,
            }
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &String> {
        self.set.iter()
    }
}

/// Minúsculas, sem ponto final, sem espaços. `None` se não parece domínio.
pub fn normalize(domain: &str) -> Option<String> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || d.len() > 253 || !d.contains('.') {
        return None;
    }
    let ok = d
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
    if !ok || d.starts_with('.') || d.contains("..") {
        return None;
    }
    // IP puro não é domínio
    if d.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    Some(d)
}

const IGNORE: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "0.0.0.0",
];

/// Lê uma lista de bloqueio em qualquer dos formatos comuns:
/// `0.0.0.0 dominio`, `127.0.0.1 dominio`, `||dominio^`, ou `dominio` puro. Comentários
/// (`#`, `!`) e lixo são ignorados.
pub fn parse_list(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('[') {
            continue;
        }
        let candidate = if let Some(rest) = line.strip_prefix("||") {
            // formato adblock: só regras de domínio simples
            let end = rest.find(|c| c == '^' || c == '$' || c == '/').unwrap_or(rest.len());
            let tail = &rest[end..];
            if !(tail.is_empty() || tail == "^") {
                continue; // regras com modificadores ($third-party etc.) ou caminho não são de DNS
            }
            &rest[..end]
        } else if line.starts_with("@@") {
            continue;
        } else {
            let mut parts = line.split_whitespace();
            let first = parts.next().unwrap_or("");
            match parts.next() {
                Some(second) => {
                    if first.parse::<std::net::IpAddr>().is_ok() {
                        second
                    } else {
                        continue;
                    }
                }
                None => first,
            }
        };
        if IGNORE.contains(&candidate) {
            continue;
        }
        if let Some(d) = normalize(candidate) {
            out.push(d);
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Blocked,
    Allowed,
}

/// Filtro de DNS: bloqueia o que está em `block`, exceto o que está em `allow`
/// (liberado sempre vence, inclusive pai/filho).
#[derive(Debug, Default, Clone)]
pub struct Filter {
    pub block: DomainSet,
    pub allow: DomainSet,
}

impl Filter {
    pub fn new(block: DomainSet, allow: DomainSet) -> Self {
        Self { block, allow }
    }

    pub fn decide(&self, domain: &str) -> Verdict {
        // `contains` casa o próprio domínio e os pais: liberar `site.com` libera os filhos,
        // e liberar um filho vence o pai bloqueado.
        if self.allow.contains(domain) {
            return Verdict::Allowed;
        }
        if self.block.contains(domain) {
            Verdict::Blocked
        } else {
            Verdict::Allowed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subdomain_of_blocked_is_blocked() {
        let mut b = DomainSet::new();
        b.insert("example.com");
        let f = Filter::new(b, DomainSet::new());
        assert_eq!(f.decide("ads.example.com"), Verdict::Blocked);
        assert_eq!(f.decide("EXAMPLE.com."), Verdict::Blocked);
        assert_eq!(f.decide("notexample.com"), Verdict::Allowed);
    }

    #[test]
    fn allow_beats_block_parent_and_child() {
        let mut b = DomainSet::new();
        b.insert("tracker.net");
        b.insert("cdn.good.com");
        let mut a = DomainSet::new();
        a.insert("safe.tracker.net"); // filho liberado de um pai bloqueado
        a.insert("good.com"); // pai liberado de um filho bloqueado
        let f = Filter::new(b, a);
        assert_eq!(f.decide("safe.tracker.net"), Verdict::Allowed);
        assert_eq!(f.decide("x.safe.tracker.net"), Verdict::Allowed);
        assert_eq!(f.decide("tracker.net"), Verdict::Blocked);
        assert_eq!(f.decide("cdn.good.com"), Verdict::Allowed);
    }

    #[test]
    fn parses_hosts_adblock_and_plain() {
        let text = "# comentario\n0.0.0.0 a.com\n127.0.0.1   b.com # fim\n||c.com^\nd.com\n\
                    127.0.0.1 localhost\n! adblock comment\n||e.com^$third-party\n@@||f.com^\n\
                    lixo sem sentido aqui\n::1 ip6-localhost\n1.2.3.4\n0.0.0.0 0.0.0.0\nG.COM.\n";
        let got = parse_list(text);
        assert_eq!(got, vec!["a.com", "b.com", "c.com", "d.com", "g.com"]);
    }
}

/// Veredito do filtro web completo (separa ameaça de anúncio pros contadores).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebVerdict {
    Allow,
    Threat,
    Ad,
}

/// Filtro web: listas de ameaças, listas de anúncios, bloqueios e liberações do usuário.
/// Liberado sempre vence; bloqueio do usuário conta como ameaça.
#[derive(Debug, Default, Clone)]
pub struct WebFilter {
    pub threats: DomainSet,
    pub ads: DomainSet,
    pub user_block: DomainSet,
    pub allow: DomainSet,
}

impl WebFilter {
    pub fn decide(&self, domain: &str) -> WebVerdict {
        if self.allow.contains(domain) {
            WebVerdict::Allow
        } else if self.threats.contains(domain) || self.user_block.contains(domain) {
            WebVerdict::Threat
        } else if self.ads.contains(domain) {
            WebVerdict::Ad
        } else {
            WebVerdict::Allow
        }
    }

    pub fn total(&self) -> usize {
        self.threats.len() + self.ads.len() + self.user_block.len()
    }
}

#[cfg(test)]
mod web_tests {
    use super::*;

    #[test]
    fn web_filter_separates_threat_and_ad_and_allow_wins() {
        let mut f = WebFilter::default();
        f.threats.insert("phish.com");
        f.ads.insert("doubleclick.net");
        f.ads.insert("phish.com");
        f.user_block.insert("chato.com");
        f.allow.insert("ok.doubleclick.net");
        assert_eq!(f.decide("login.phish.com"), WebVerdict::Threat);
        assert_eq!(f.decide("ad.doubleclick.net"), WebVerdict::Ad);
        assert_eq!(f.decide("ok.doubleclick.net"), WebVerdict::Allow);
        assert_eq!(f.decide("chato.com"), WebVerdict::Threat);
        assert_eq!(f.decide("google.com"), WebVerdict::Allow);
    }
}
