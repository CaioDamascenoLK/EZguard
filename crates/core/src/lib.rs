//! EZguard core: toda a lógica do antivírus que não depende do Windows.

pub mod catalog;
pub mod dns;
pub mod domains;
pub mod heuristics;
pub mod ipc;
pub mod quarantine;
pub mod scanner;
pub mod sigdb;
pub mod state;
