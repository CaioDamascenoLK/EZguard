// Sem janela de console no Windows em release.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! App do EZguard: janela bonita + ícone na bandeja + avisos. Toda a proteção mora no serviço;
//! o app só conversa com ele pelo pipe `\\.\pipe\ezguard`.

use ezguard_core::ipc::{Event, Response, Wire};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_notification::NotificationExt;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

#[derive(Default)]
struct Client {
    tx: Mutex<Option<mpsc::Sender<String>>>,
    pending: Mutex<HashMap<u64, oneshot::Sender<Response>>>,
    next: AtomicU64,
    connected: AtomicBool,
}

async fn connect() -> std::io::Result<Box<dyn Stream>> {
    #[cfg(windows)]
    {
        let c = tokio::net::windows::named_pipe::ClientOptions::new().open(ezguard_core::ipc::PIPE_NAME)?;
        Ok(Box::new(c))
    }
    #[cfg(not(windows))]
    {
        let c = tokio::net::TcpStream::connect("127.0.0.1:47811").await?;
        Ok(Box::new(c))
    }
}

/// Mantém a conexão com o serviço viva pra sempre (reconecta sozinho).
async fn connection_loop(app: AppHandle, client: Arc<Client>) {
    loop {
        let stream = match connect().await {
            Ok(s) => s,
            Err(_) => {
                set_connected(&app, &client, false);
                tokio::time::sleep(Duration::from_millis(1500)).await;
                continue;
            }
        };
        let (rd, mut wr) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<String>(64);
        *client.tx.lock().unwrap() = Some(tx);
        set_connected(&app, &client, true);

        let writer = tauri::async_runtime::spawn(async move {
            while let Some(line) = rx.recv().await {
                if wr.write_all(line.as_bytes()).await.is_err() || wr.write_all(b"\n").await.is_err() {
                    break;
                }
                let _ = wr.flush().await;
            }
        });

        let mut lines = BufReader::new(rd).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            match serde_json::from_str::<Wire>(&line) {
                Ok(Wire::Reply { id, reply }) => {
                    if let Some(w) = client.pending.lock().unwrap().remove(&id) {
                        let _ = w.send(reply);
                    }
                }
                Ok(Wire::Push { event }) => on_event(&app, event),
                Err(_) => {}
            }
        }
        writer.abort();
        *client.tx.lock().unwrap() = None;
        client.pending.lock().unwrap().clear();
        set_connected(&app, &client, false);
        tokio::time::sleep(Duration::from_millis(800)).await;
    }
}

fn set_connected(app: &AppHandle, client: &Client, on: bool) {
    if client.connected.swap(on, Ordering::SeqCst) != on {
        let _ = app.emit("ezguard://conn", on);
    }
}

fn file_name(p: &std::path::Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| p.to_string_lossy().to_string())
}

fn notify(app: &AppHandle, title: &str, body: &str) {
    let _ = app.notification().builder().title(title).body(body).show();
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn on_event(app: &AppHandle, ev: Event) {
    match &ev {
        Event::Threat { path, name, action } => {
            notify(app, "🛡️ Ameaça bloqueada", &format!("{name} em {}: {action}", file_name(path)));
        }
        Event::Suspicious { path, .. } => {
            notify(app, "⚠️ Arquivo suspeito", &format!("{}: abra o EZguard pra decidir", file_name(path)));
            show_main(app);
        }
        Event::NewStartup { entry, .. } => {
            notify(app, "Novo programa na inicialização", &format!("\"{}\" quer iniciar com o Windows", entry.name));
            show_main(app);
        }
        Event::SiteBlocked { domain } => {
            notify(app, "🛑 Site perigoso bloqueado", domain);
        }
        _ => {}
    }
    let _ = app.emit("ezguard://event", serde_json::to_value(&ev).unwrap_or(Value::Null));
}

/// Manda um pedido pro serviço e espera a resposta.
#[tauri::command]
async fn call(client: State<'_, Arc<Client>>, req: Value) -> Result<Value, String> {
    let id = client.next.fetch_add(1, Ordering::Relaxed) + 1;
    let tx = client.tx.lock().unwrap().clone().ok_or("serviço do EZguard desligado")?;
    let (wtx, wrx) = oneshot::channel();
    client.pending.lock().unwrap().insert(id, wtx);
    let line = serde_json::to_string(&json!({ "id": id, "req": req })).map_err(|e| e.to_string())?;
    tx.send(line).await.map_err(|_| "conexão caiu".to_string())?;
    match tokio::time::timeout(Duration::from_secs(120), wrx).await {
        Ok(Ok(r)) if r.ok => Ok(r.data),
        Ok(Ok(r)) => Err(r.error.unwrap_or_else(|| "erro".into())),
        _ => {
            client.pending.lock().unwrap().remove(&id);
            Err("o serviço não respondeu".into())
        }
    }
}

#[tauri::command]
fn connected(client: State<'_, Arc<Client>>) -> bool {
    client.connected.load(Ordering::SeqCst)
}

#[tauri::command]
async fn pick_folder(app: AppHandle) -> Option<String> {
    app.dialog().file().blocking_pick_folder().map(|p| p.to_string())
}

#[tauri::command]
async fn pick_file(app: AppHandle) -> Option<String> {
    app.dialog().file().blocking_pick_file().map(|p| p.to_string())
}

#[tauri::command]
fn open_path(path: String) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer.exe").arg(format!("/select,{path}")).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
}

async fn quick_call(client: &Arc<Client>, req: Value) -> Option<Value> {
    let tx = client.tx.lock().unwrap().clone()?;
    let id = client.next.fetch_add(1, Ordering::Relaxed) + 1;
    let (wtx, wrx) = oneshot::channel();
    client.pending.lock().unwrap().insert(id, wtx);
    tx.send(serde_json::to_string(&json!({ "id": id, "req": req })).ok()?).await.ok()?;
    let r = tokio::time::timeout(Duration::from_secs(10), wrx).await.ok()?.ok()?;
    r.ok.then_some(r.data)
}

fn main() {
    let client = Arc::new(Client::default());
    let start_hidden = std::env::args().any(|a| a == "--tray");

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_main(app)))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(client.clone())
        .invoke_handler(tauri::generate_handler![call, connected, pick_folder, pick_file, open_path])
        .setup(move |app| {
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(connection_loop(handle.clone(), client.clone()));

            // bandeja
            let open = MenuItem::with_id(app, "open", "Abrir EZguard", true, None::<&str>)?;
            let scan = MenuItem::with_id(app, "scan", "Scan rápido", true, None::<&str>)?;
            let game = CheckMenuItem::with_id(app, "game", "Modo jogo", true, false, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Fechar a janela do EZguard", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let menu = Menu::with_items(app, &[&open, &scan, &game, &sep, &quit])?;
            let game_item = game.clone();
            let c2 = client.clone();
            TrayIconBuilder::with_id("tray")
                .icon(app.default_window_icon().cloned().expect("ícone"))
                .tooltip("EZguard: protegido")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(move |app, e| match e.id.as_ref() {
                    "open" => show_main(app),
                    "scan" => {
                        let c = c2.clone();
                        let app = app.clone();
                        tauri::async_runtime::spawn(async move {
                            if quick_call(&c, json!({"type": "quick_scan"})).await.is_some() {
                                notify(&app, "Scan rápido começou", "Eu aviso se achar alguma coisa.");
                            }
                        });
                    }
                    "game" => {
                        let on = game_item.is_checked().unwrap_or(false);
                        let c = c2.clone();
                        tauri::async_runtime::spawn(async move {
                            quick_call(&c, json!({"type": "set_game_mode", "on": on})).await;
                        });
                    }
                    // a proteção continua no serviço; isso só fecha o app da bandeja
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, e| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                        show_main(tray.app_handle());
                    }
                })
                .build(app)?;

            // mantém o "Modo jogo" da bandeja igual ao do serviço
            let c3 = client.clone();
            let game_sync = game.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    if let Some(s) = quick_call(&c3, json!({"type": "status"})).await {
                        let _ = game_sync.set_checked(s["game_mode"].as_bool().unwrap_or(false));
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            });

            if let Some(w) = app.get_webview_window("main") {
                if !start_hidden {
                    let _ = w.show();
                }
                let h2 = handle.clone();
                w.on_window_event(move |e| match e {
                    // fechar = esconder na bandeja
                    WindowEvent::CloseRequested { api, .. } => {
                        api.prevent_close();
                        if let Some(w) = h2.get_webview_window("main") {
                            let _ = w.hide();
                        }
                    }
                    WindowEvent::DragDrop(tauri::DragDropEvent::Drop { paths, .. }) => {
                        let list: Vec<String> = paths.iter().map(|p| p.to_string_lossy().to_string()).collect();
                        let _ = h2.emit("ezguard://drop", list);
                    }
                    _ => {}
                });
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("erro ao abrir o EZguard");
}
