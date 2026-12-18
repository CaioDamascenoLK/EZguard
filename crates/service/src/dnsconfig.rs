//! Aponta o DNS das placas de rede pro EZguard e devolve o original.
//!
//! Regra de ouro: a internet nunca pode quebrar. Por isso:
//! - o DNS original é salvo em `state.json` ANTES de trocar;
//! - além do 127.0.0.1, fica um DNS público como secundário: se o EZguard morrer, o Windows cai
//!   nele sozinho em vez de ficar sem internet;
//! - ao iniciar, se o estado diz que trocamos e o proxy não subir, restauramos.

use crate::engine::Engine;
use crate::{elog, util};

pub const LOCAL_V4: &str = "127.0.0.1";
pub const LOCAL_V6: &str = "::1";
pub const FALLBACK_V6: &str = "2606:4700:4700::1111";

#[derive(Debug, Clone)]
pub struct AdapterDns {
    pub alias: String,
    pub family: String, // "IPv4" ou "IPv6"
    /// Servidores configurados à mão; vazio = automático (DHCP/roteador).
    pub static_servers: Vec<String>,
    /// Servidores em uso agora.
    pub current: Vec<String>,
}

fn adapters() -> Result<Vec<AdapterDns>, String> {
    let script = r#"Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object {
  $a=$_.Name; $i=$_.ifIndex; $g=$_.InterfaceGuid
  $r4=(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$g" -ErrorAction SilentlyContinue).NameServer
  $r6=(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$g" -ErrorAction SilentlyContinue).NameServer
  foreach($f in 'IPv4','IPv6'){
    $cur=@((Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily $f -ErrorAction SilentlyContinue).ServerAddresses)
    $st= if($f -eq 'IPv4'){$r4}else{$r6}
    [pscustomobject]@{a=$a;f=$f;s=[string]$st;c=@($cur)}
  }
} | ConvertTo-Json -Compress -Depth 3"#;
    let text = util::powershell(script)?;
    let v: serde_json::Value = serde_json::from_str(text.trim()).unwrap_or(serde_json::Value::Null);
    let items = match v {
        serde_json::Value::Array(a) => a,
        o @ serde_json::Value::Object(_) => vec![o],
        _ => vec![],
    };
    Ok(items
        .into_iter()
        .filter_map(|i| {
            let split = |s: &str| -> Vec<String> {
                s.split([',', ' ']).map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect()
            };
            Some(AdapterDns {
                alias: i["a"].as_str()?.to_string(),
                family: i["f"].as_str()?.to_string(),
                static_servers: split(i["s"].as_str().unwrap_or("")),
                current: i["c"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                    .unwrap_or_default(),
            })
        })
        .collect())
}

fn is_ours(servers: &[String]) -> bool {
    servers.first().map(|s| s == LOCAL_V4 || s == LOCAL_V6).unwrap_or(false)
}

fn key(a: &AdapterDns) -> String {
    format!("{}|{}", a.alias, a.family)
}

/// Aponta todas as placas ativas pro EZguard. Pode ser chamada várias vezes (só mexe no que falta).
pub fn hijack(engine: &Engine, with_v6: bool) -> Result<usize, String> {
    if !cfg!(windows) {
        return Ok(0);
    }
    let list = adapters()?;
    let upstream = engine.state.lock().unwrap().upstream_dns.clone();
    let mut changed = 0;
    let mut aliases: Vec<String> = Vec::new();
    {
        let mut s = engine.state.lock().unwrap();
        for a in &list {
            if is_ours(&a.current) {
                continue;
            }
            // nunca salva "nós mesmos" como original
            if !is_ours(&a.static_servers) {
                s.dns_original.insert(key(a), a.static_servers.clone());
            }
            if !aliases.contains(&a.alias) {
                aliases.push(a.alias.clone());
            }
        }
        if !aliases.is_empty() {
            s.dns_hijacked = true;
        }
    }
    engine.save_now(); // salva o original ANTES de trocar
    for alias in aliases {
        let mut servers = vec![util::ps_quote(LOCAL_V4), util::ps_quote(&upstream)];
        if with_v6 {
            servers.push(util::ps_quote(LOCAL_V6));
            servers.push(util::ps_quote(FALLBACK_V6));
        }
        let cmd = format!(
            "Set-DnsClientServerAddress -InterfaceAlias {} -ServerAddresses ({})",
            util::ps_quote(&alias),
            servers.join(",")
        );
        match util::powershell(&cmd) {
            Ok(_) => changed += 1,
            Err(e) => elog!("não deu pra trocar o DNS de {alias}: {e}"),
        }
    }
    if changed > 0 {
        let _ = util::powershell("Clear-DnsClientCache");
        elog!("DNS apontado pro EZguard em {changed} placa(s)");
    }
    Ok(changed)
}

/// Devolve o DNS original de todas as placas que o EZguard mexeu.
pub fn restore(engine: &Engine) {
    if !cfg!(windows) {
        engine.state.lock().unwrap().dns_hijacked = false;
        return;
    }
    let originals = engine.state.lock().unwrap().dns_original.clone();
    let mut by_alias: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for (k, servers) in &originals {
        let alias = k.rsplit_once('|').map(|(a, _)| a.to_string()).unwrap_or_else(|| k.clone());
        by_alias.entry(alias).or_default().extend(servers.iter().cloned());
    }
    // placas que estão com o nosso DNS mas não estão no mapa (ex.: estado perdido) voltam pro automático
    if let Ok(list) = adapters() {
        for a in list {
            if is_ours(&a.current) {
                by_alias.entry(a.alias).or_default();
            }
        }
    }
    for (alias, servers) in by_alias {
        let q = util::ps_quote(&alias);
        let mut cmd = format!("Set-DnsClientServerAddress -InterfaceAlias {q} -ResetServerAddresses");
        if !servers.is_empty() {
            let list: Vec<String> = servers.iter().map(|s| util::ps_quote(s)).collect();
            cmd.push_str(&format!(
                "; Set-DnsClientServerAddress -InterfaceAlias {q} -ServerAddresses ({})",
                list.join(",")
            ));
        }
        if let Err(e) = util::powershell(&cmd) {
            elog!("falha ao restaurar DNS de {alias}: {e}");
        }
    }
    let _ = util::powershell("Clear-DnsClientCache");
    {
        let mut s = engine.state.lock().unwrap();
        s.dns_original.clear();
        s.dns_hijacked = false;
    }
    engine.save_now();
    elog!("DNS original restaurado");
}
