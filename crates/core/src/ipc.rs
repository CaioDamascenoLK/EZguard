//! Protocolo entre o app e o serviço: uma mensagem JSON por linha no named pipe `\\.\pipe\ezguard`.

use crate::scanner::ScanResult;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const PIPE_NAME: &str = r"\\.\pipe\ezguard";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupKind {
    RunKey,
    StartupFolder,
    Task,
    Service,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupEntry {
    /// Identificador estável (tipo + local + nome).
    pub id: String,
    pub kind: StartupKind,
    pub name: String,
    pub command: String,
    /// Onde mora: chave do registro, pasta, caminho da tarefa ou nome do serviço.
    pub location: String,
    pub enabled: bool,
}

impl StartupEntry {
    pub fn make_id(kind: &StartupKind, location: &str, name: &str) -> String {
        format!("{kind:?}|{location}|{name}").to_ascii_lowercase()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    Status,
    Scan { path: PathBuf },
    QuickScan,
    CancelScan,
    ListStartup,
    SetStartup { id: String, enabled: bool },
    RemoveStartup { id: String },
    ListQuarantine,
    RestoreQuarantine { id: String },
    DeleteQuarantine { id: String },
    /// Arquivo suspeito que o usuário mandou pra quarentena pelo aviso.
    QuarantineFile { path: PathBuf },
    /// Usuário disse "permitir" num aviso: não avisa mais desse arquivo.
    TrustFile { path: PathBuf },
    ListLists,
    SetList { id: String, enabled: bool },
    RecentDns,
    AllowDomain { domain: String },
    BlockDomain { domain: String },
    ForgetDomain { domain: String },
    SetWebProtection { on: bool },
    SetGameMode { on: bool },
    SetProcessProtection { on: bool },
    UpdateNow,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub data: serde_json::Value,
}

impl Response {
    pub fn ok(data: impl Serialize) -> Self {
        Response { ok: true, error: None, data: serde_json::to_value(data).unwrap_or_default() }
    }
    pub fn err(msg: impl Into<String>) -> Self {
        Response { ok: false, error: Some(msg.into()), data: serde_json::Value::Null }
    }
}

/// Mensagens que o serviço empurra pro app sem ninguém pedir.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    Threat { path: PathBuf, name: String, action: String },
    Suspicious { path: PathBuf, reasons: Vec<String> },
    NewStartup { entry: StartupEntry, verdict: Option<ScanResult> },
    ScanProgress { scanned: u64, found: u64, current: String },
    ScanDone { scanned: u64, found: u64, seconds: u64, cancelled: bool },
    /// Site perigoso bloqueado (avisado no máximo uma vez a cada 10 min por domínio).
    SiteBlocked { domain: String },
    StatsChanged,
    Updated { signatures: usize, domains: usize },
}

/// O que vai no fio: ou a resposta de um pedido (com o mesmo `id`), ou um evento.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Wire {
    Reply { id: u64, reply: Response },
    Push { event: Event },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub id: u64,
    pub req: Request,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_json_shape() {
        let r = Request::Scan { path: PathBuf::from("C:/x") };
        assert_eq!(serde_json::to_string(&r).unwrap(), r#"{"type":"scan","path":"C:/x"}"#);
        let e: Envelope = serde_json::from_str(r#"{"id":3,"req":{"type":"set_game_mode","on":true}}"#).unwrap();
        assert_eq!(e.req, Request::SetGameMode { on: true });
    }

    #[test]
    fn wire_round_trip() {
        let w = Wire::Push { event: Event::StatsChanged };
        let s = serde_json::to_string(&w).unwrap();
        assert_eq!(serde_json::from_str::<Wire>(&s).unwrap(), w);
        let w = Wire::Reply { id: 9, reply: Response::ok(42) };
        let s = serde_json::to_string(&w).unwrap();
        assert_eq!(serde_json::from_str::<Wire>(&s).unwrap(), w);
    }
}
