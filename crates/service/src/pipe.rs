//! Servidor de comandos pro app: named pipe `\\.\pipe\ezguard` (no Linux, TCP 127.0.0.1:47811
//! só pra desenvolvimento). Uma mensagem JSON por linha.
//!
//! Autodefesa: no Windows só aceita comandos de programas instalados na mesma pasta do serviço,
//! pra um vírus não conseguir mandar o EZguard confiar nele ou desligar a proteção.

use crate::engine::Engine;
use crate::elog;
use ezguard_core::ipc::{Envelope, Response, Wire};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

pub async fn serve_client<S>(engine: Arc<Engine>, stream: S, authorized: bool)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (rd, mut wr) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<String>(256);

    // escritor único
    let writer = tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            if wr.write_all(line.as_bytes()).await.is_err() || wr.write_all(b"\n").await.is_err() {
                break;
            }
            let _ = wr.flush().await;
        }
    });

    // eventos empurrados
    let mut events = engine.events.subscribe();
    let tx_ev = tx.clone();
    let pusher = tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(event) => {
                    let s = serde_json::to_string(&Wire::Push { event }).unwrap_or_default();
                    if tx_ev.send(s).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
    });

    let mut lines = BufReader::new(rd).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if line.trim().is_empty() {
            continue;
        }
        let env: Envelope = match serde_json::from_str(&line) {
            Ok(e) => e,
            Err(e) => {
                let w = Wire::Reply { id: 0, reply: Response::err(format!("pedido inválido: {e}")) };
                let _ = tx.send(serde_json::to_string(&w).unwrap_or_default()).await;
                continue;
            }
        };
        let reply = if authorized {
            engine.handle(env.req).await
        } else {
            Response::err("programa não autorizado a controlar o EZguard")
        };
        let w = Wire::Reply { id: env.id, reply };
        if tx.send(serde_json::to_string(&w).unwrap_or_default()).await.is_err() {
            break;
        }
    }
    pusher.abort();
    drop(tx);
    let _ = writer.await;
}

#[cfg(not(windows))]
pub async fn serve(engine: Arc<Engine>) {
    let l = match tokio::net::TcpListener::bind("127.0.0.1:47811").await {
        Ok(l) => l,
        Err(e) => {
            elog!("não deu pra abrir a porta de comandos: {e}");
            return;
        }
    };
    elog!("comandos em 127.0.0.1:47811 (modo desenvolvimento)");
    while let Ok((s, _)) = l.accept().await {
        tokio::spawn(serve_client(engine.clone(), s, true));
    }
}

#[cfg(windows)]
pub async fn serve(engine: Arc<Engine>) {
    use ezguard_core::ipc::PIPE_NAME;
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

    fn create(first: bool) -> std::io::Result<NamedPipeServer> {
        // SYSTEM e administradores: tudo; usuários logados: ler e escrever
        let sddl: Vec<u16> = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)\0".encode_utf16().collect();
        unsafe {
            use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
            use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
            let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
            let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, std::ptr::null_mut());
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            // o descritor fica alocado de propósito (é pequeno e usado a cada nova instância)
            ServerOptions::new()
                .first_pipe_instance(first)
                .create_with_security_attributes_raw(PIPE_NAME, &mut sa as *mut _ as *mut core::ffi::c_void)
        }
    }

    let mut server = match create(true) {
        Ok(s) => s,
        Err(e) => {
            elog!("não deu pra criar o pipe de comandos: {e}");
            return;
        }
    };
    elog!("comandos em {PIPE_NAME}");
    loop {
        if server.connect().await.is_err() {
            continue;
        }
        let client = server;
        server = match create(false) {
            Ok(s) => s,
            Err(e) => {
                elog!("pipe: {e}");
                return;
            }
        };
        let authorized = client_is_ours(&client);
        if !authorized {
            elog!("pipe: cliente de fora da pasta do EZguard recusado");
        }
        tokio::spawn(serve_client(engine.clone(), client, authorized));
    }
}

/// O programa do outro lado do pipe está instalado na mesma pasta do serviço?
#[cfg(windows)]
fn client_is_ours(pipe: &tokio::net::windows::named_pipe::NamedPipeServer) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};

    if cfg!(debug_assertions) {
        return true;
    }
    unsafe {
        let mut pid: u32 = 0;
        if GetNamedPipeClientProcessId(pipe.as_raw_handle() as _, &mut pid) == 0 {
            return false;
        }
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok == 0 {
            return false;
        }
        let path = std::path::PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
        let dir = path.parent().map(|p| p.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        dir == crate::util::install_dir().to_string_lossy().to_ascii_lowercase()
    }
}
